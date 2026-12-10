//! Package-manager helpers: detection, file ownership, and checksum verification.
//!
//! Used to tell vendor files (installed and untouched by dpkg/rpm) apart from
//! files an attacker dropped or modified.

use std::cell::RefCell;
use std::collections::HashMap;
use std::path::Path;
use std::process::{Command, Stdio};

/// Which package manager the box uses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PkgManager {
    /// RPM-based (RHEL, Fedora, Rocky).
    Rpm,
    /// dpkg-based (Debian, Ubuntu).
    Dpkg,
    /// Neither found; ownership checks cannot run.
    Unknown,
}

/// Detect the system package manager by probing for its binary.
pub fn detect_package_manager() -> PkgManager {
    if Path::new("/usr/bin/rpm").exists() || Path::new("/bin/rpm").exists() {
        PkgManager::Rpm
    } else if Path::new("/usr/bin/dpkg").exists() {
        PkgManager::Dpkg
    } else {
        PkgManager::Unknown
    }
}

/// Return true if the file at `path_str` is registered with the package manager.
///
/// `Unknown` returns true: when we cannot check, assume OK.
pub fn is_package_owned(path_str: &str, pm: PkgManager) -> bool {
    match pm {
        PkgManager::Unknown => true,
        _ => owning_package(path_str, pm).is_some(),
    }
}

/// Name of the package that owns `path_str`, or `None` if unowned or unknown.
pub fn owning_package(path_str: &str, pm: PkgManager) -> Option<String> {
    match pm {
        PkgManager::Rpm => {
            let out = Command::new("rpm")
                .args(["-qf", "--qf", "%{NAME}\n", path_str])
                .stderr(Stdio::null())
                .output()
                .ok()?;
            if !out.status.success() {
                return None;
            }
            let stdout = String::from_utf8_lossy(&out.stdout);
            let name = stdout.lines().next()?.trim();
            if name.is_empty() || name.contains("not owned") {
                None
            } else {
                Some(name.to_string())
            }
        }
        PkgManager::Dpkg => {
            // On merged-/usr systems a file packaged as /bin/x is reached as
            // /usr/bin/x (canonicalize gives the latter), and dpkg only knows
            // the packaged path. Try the other spelling too.
            let mut candidates = vec![path_str.to_string()];
            for (a, b) in [
                ("/usr/bin/", "/bin/"),
                ("/usr/sbin/", "/sbin/"),
                ("/usr/lib/", "/lib/"),
                ("/usr/lib64/", "/lib64/"),
            ] {
                if let Some(rest) = path_str.strip_prefix(a) {
                    candidates.push(format!("{b}{rest}"));
                } else if let Some(rest) = path_str.strip_prefix(b) {
                    candidates.push(format!("{a}{rest}"));
                }
            }
            candidates.into_iter().find_map(|p| {
                let out = Command::new("dpkg")
                    .args(["-S", &p])
                    .stderr(Stdio::null())
                    .output()
                    .ok()?;
                if !out.status.success() {
                    return None;
                }
                parse_dpkg_search(&String::from_utf8_lossy(&out.stdout))
            })
        }
        PkgManager::Unknown => None,
    }
}

/// The subset of `paths` that no package owns.
///
/// dpkg answers every path in one `dpkg -S` call, which matters when checking
/// a hundred kernel modules: one call per path reloads the whole database each
/// time. rpm is fast per path and its batch output cannot be matched back to
/// paths reliably, so it is queried one path at a time. `Unknown` returns
/// nothing, matching [`is_package_owned`]'s "assume owned".
pub fn unowned_paths(paths: &[String], pm: PkgManager) -> Vec<String> {
    match pm {
        PkgManager::Unknown => Vec::new(),
        PkgManager::Rpm => paths
            .iter()
            .filter(|p| owning_package(p, pm).is_none())
            .cloned()
            .collect(),
        PkgManager::Dpkg => {
            if paths.is_empty() {
                return Vec::new();
            }
            // On a merged-/usr system dpkg may record `/lib/x` for a file found at
            // `/usr/lib/x` (or the reverse), so both spellings are asked about.
            let mut query: Vec<String> = paths.to_vec();
            query.extend(paths.iter().filter_map(|p| usr_merge_alias(p)));
            // dpkg exits 1 when any path is unowned; the owned ones are still printed.
            let Ok(out) = Command::new("dpkg")
                .arg("-S")
                .args(&query)
                .stderr(Stdio::null())
                .output()
            else {
                return Vec::new();
            };
            let stdout = String::from_utf8_lossy(&out.stdout);
            let owned = dpkg_owned_paths(&stdout);
            paths
                .iter()
                .filter(|p| {
                    !owned.contains(p.as_str())
                        && usr_merge_alias(p).is_none_or(|a| !owned.contains(a.as_str()))
                })
                .cloned()
                .collect()
        }
    }
}

/// The other spelling of `path` on a merged-/usr system: `/usr/lib/x` for
/// `/lib/x` and the reverse, likewise for `bin`, `sbin` and `lib64`.
pub fn usr_merge_alias(path: &str) -> Option<String> {
    const MERGED: &[&str] = &["/bin/", "/sbin/", "/lib/", "/lib64/"];
    if let Some(rest) = path.strip_prefix("/usr") {
        MERGED
            .iter()
            .any(|d| rest.starts_with(d))
            .then(|| rest.to_string())
    } else {
        MERGED
            .iter()
            .any(|d| path.starts_with(d))
            .then(|| format!("/usr{path}"))
    }
}

/// Paths named in `dpkg -S` output as owned (`pkg[, pkg2]: /path`), skipping
/// diversion lines.
fn dpkg_owned_paths(stdout: &str) -> std::collections::HashSet<&str> {
    stdout
        .lines()
        .filter(|l| !l.starts_with("diversion "))
        .filter_map(|l| l.split_once(": ").map(|(_, path)| path.trim()))
        .collect()
}

/// Parse `dpkg -S` output (`pkg[, pkg2]: /path`), skipping diversion lines.
fn parse_dpkg_search(stdout: &str) -> Option<String> {
    stdout
        .lines()
        .filter(|l| !l.starts_with("diversion "))
        .find_map(|l| {
            let (pkgs, _) = l.split_once(": ")?;
            let first = pkgs.split(',').next()?.trim();
            // strip ":amd64"-style arch qualifiers
            let name = first.split(':').next()?.trim();
            (!name.is_empty()).then(|| name.to_string())
        })
}

/// True if a verify output line (`rpm -V` / `dpkg --verify`) reports a
/// checksum mismatch for `path`.
fn verify_output_flags_path(output: &str, path: &str) -> bool {
    output.lines().any(|line| {
        let line = line.trim_end();
        let Some(flags) = line.split_whitespace().next() else {
            return false;
        };
        // Compare the tail, not the last whitespace token: paths may contain
        // spaces. The character before the path must be whitespace.
        let Some(prefix) = line.strip_suffix(path) else {
            return false;
        };
        // What precedes the path must be exactly the flag field plus an
        // optional one-letter attribute (`c`, `d`, `g`, ...).
        let mut head = prefix.split_whitespace();
        let whole = prefix.ends_with(char::is_whitespace)
            && head.next() == Some(flags)
            && head.next().is_none_or(|a| a.len() == 1)
            && head.next().is_none();
        whole && (flags.chars().nth(2) == Some('5') || flags == "missing")
    })
}

/// Caches per-package verify output so scanning a big vendor tree only runs
/// `dpkg --verify` / `rpm -V` once per package.
pub struct PkgVerifier {
    /// Package manager this verifier targets.
    pm: PkgManager,
    /// Per-package verify output, cached to avoid repeat invocations.
    cache: RefCell<HashMap<String, Option<String>>>,
}

impl PkgVerifier {
    /// Build a verifier for the detected system package manager.
    pub fn new() -> Self {
        Self::with_manager(detect_package_manager())
    }

    /// Build a verifier for an explicit package manager.
    pub fn with_manager(pm: PkgManager) -> Self {
        Self {
            pm,
            cache: RefCell::new(HashMap::new()),
        }
    }

    /// True only when `path` is owned by a package AND its checksum still
    /// matches the package database. Unknown package manager, unowned files,
    /// and modified files all return false.
    pub fn is_pristine(&self, path: &Path) -> bool {
        if self.pm == PkgManager::Unknown {
            return false;
        }
        // Resolve symlinks (e.g. /var/lib/roundcube -> /usr/share/roundcube)
        // so the package database lookup sees the real path.
        let real = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
        let path_str = real.to_string_lossy().to_string();
        let Some(pkg) = owning_package(&path_str, self.pm) else {
            return false;
        };
        let mut cache = self.cache.borrow_mut();
        let output = cache
            .entry(pkg.clone())
            .or_insert_with(|| self.verify(&pkg));
        // A verify that could not run proves nothing: fail closed.
        output
            .as_deref()
            .is_some_and(|out| !verify_output_flags_path(out, &path_str))
    }

    /// Run the package manager's verify command for one package. `None` when
    /// the command could not be run.
    fn verify(&self, pkg: &str) -> Option<String> {
        let (bin, args): (&str, Vec<&str>) = match self.pm {
            PkgManager::Rpm => ("rpm", vec!["-V", pkg]),
            PkgManager::Dpkg => ("dpkg", vec!["--verify", pkg]),
            PkgManager::Unknown => return None,
        };
        Command::new(bin)
            .args(&args)
            .stderr(Stdio::null())
            .output()
            .ok()
            .map(|o| String::from_utf8_lossy(&o.stdout).to_string())
    }
}

impl Default for PkgVerifier {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_dpkg_search_with_arch_and_multiple_pkgs() {
        assert_eq!(
            parse_dpkg_search("roundcube-core: /usr/share/roundcube/index.php\n"),
            Some("roundcube-core".into())
        );
        assert_eq!(
            parse_dpkg_search("libc6:amd64, libc6-dev:amd64: /usr/lib/x\n"),
            Some("libc6".into())
        );
        assert_eq!(
            parse_dpkg_search("diversion by foo from: /x\ndiversion by foo to: /y\nbar: /x\n"),
            Some("bar".into())
        );
    }

    #[test]
    fn dpkg_batch_output_yields_owned_paths() {
        let out = "linux-modules-6.8.0-45-generic: /lib/modules/6.8.0-45-generic/kernel/fs/overlay/overlay.ko.zst\n\
                   diversion by foo from: /lib/x\n\
                   libc6:amd64, libc6-dev:amd64: /usr/lib/y\n";
        let owned = dpkg_owned_paths(out);
        assert!(owned.contains("/lib/modules/6.8.0-45-generic/kernel/fs/overlay/overlay.ko.zst"));
        assert!(owned.contains("/usr/lib/y"));
        assert!(!owned.contains("/lib/x"));
    }

    #[test]
    fn merged_usr_aliases_go_both_ways() {
        assert_eq!(
            usr_merge_alias("/usr/lib/x86_64-linux-gnu/security/pam_unix.so").as_deref(),
            Some("/lib/x86_64-linux-gnu/security/pam_unix.so")
        );
        assert_eq!(
            usr_merge_alias("/sbin/init").as_deref(),
            Some("/usr/sbin/init")
        );
        assert_eq!(usr_merge_alias("/usr/share/doc"), None);
        assert_eq!(usr_merge_alias("/etc/passwd"), None);
    }

    #[test]
    fn unknown_package_manager_reports_nothing_unowned() {
        assert!(unowned_paths(&["/x".to_string()], PkgManager::Unknown).is_empty());
    }

    #[test]
    fn verify_output_detects_checksum_mismatch_only_for_that_path() {
        let out = "??5?????? c /etc/roundcube/config.inc.php\n??5??????   /usr/share/roundcube/index.php\n";
        assert!(verify_output_flags_path(
            out,
            "/usr/share/roundcube/index.php"
        ));
        assert!(!verify_output_flags_path(
            out,
            "/usr/share/roundcube/program/x.php"
        ));
        let rpm = "S.5....T.    /usr/share/roundcubemail/index.php\n.M.......  c /etc/foo\n";
        assert!(verify_output_flags_path(
            rpm,
            "/usr/share/roundcubemail/index.php"
        ));
        assert!(!verify_output_flags_path(rpm, "/etc/foo"));
    }

    #[test]
    fn paths_with_spaces_are_matched_whole() {
        let out = "..5......   /var/www/html/my shop/index.php\n";
        assert!(verify_output_flags_path(
            out,
            "/var/www/html/my shop/index.php"
        ));
        assert!(!verify_output_flags_path(out, "shop/index.php"));
    }

    #[test]
    fn unknown_manager_is_never_pristine() {
        let v = PkgVerifier::with_manager(PkgManager::Unknown);
        assert!(!v.is_pristine(Path::new("/bin/sh")));
    }
}
