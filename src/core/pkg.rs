//! Package-manager helpers: detection, file ownership, and checksum verification.
//!
//! Used to tell vendor files (installed and untouched by dpkg/rpm) apart from
//! files an attacker dropped or modified.

use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::SystemTime;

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

/// dpkg's per-package control files (`<pkg>.md5sums`, `<pkg>.conffiles`).
const DPKG_INFO: &str = "/var/lib/dpkg/info";

/// A dpkg control file of `pkg`: `<pkg>.<ext>`, else the multi-arch
/// `<pkg>:<arch>.<ext>`.
fn dpkg_info_file(pkg: &str, ext: &str) -> Option<std::path::PathBuf> {
    let exact = Path::new(DPKG_INFO).join(format!("{pkg}.{ext}"));
    if exact.exists() {
        return Some(exact);
    }
    let (prefix, suffix) = (format!("{pkg}:"), format!(".{ext}"));
    std::fs::read_dir(DPKG_INFO)
        .ok()?
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .find(|n| n.starts_with(&prefix) && n.ends_with(&suffix))
        .map(|n| Path::new(DPKG_INFO).join(n))
}

/// Whether dpkg holds a checksum for `path`: the package ships `md5sums`,
/// or `path` is one of its conffiles (hashed in the status file instead).
/// Without either, `dpkg --verify` has nothing to compare and silently
/// passes every file, so a package built without checksums proves nothing.
pub fn dpkg_checksum_vouches(md5sums: &str, conffiles: &str, path: &str) -> bool {
    !md5sums.trim().is_empty()
        || conffiles
            .lines()
            .filter_map(|l| l.split_whitespace().next())
            .any(|c| c == path)
}

/// Packages installed from a local file rather than a configured
/// repository, per `apt list --installed` (`[installed,local]`: no source
/// serves the installed version). `None` when the answer cannot be trusted:
/// no packages listed, or most of them "local", which means the package
/// lists are missing (an image with `/var/lib/apt/lists` emptied), not that
/// most packages came from files.
pub fn parse_apt_list_local(output: &str) -> Option<HashSet<String>> {
    let mut total = 0usize;
    let mut local = HashSet::new();
    for line in output.lines() {
        let Some((name, rest)) = line.split_once('/') else {
            continue;
        };
        if !rest.contains("[installed") {
            continue;
        }
        total += 1;
        if rest.contains("local]") {
            local.insert(name.to_string());
        }
    }
    (total > 0 && local.len() * 2 <= total).then_some(local)
}

/// Packages with no signature at all, from `rpm -qa` lines of
/// `NAME SIG|SIG|...`. Distro RPMs are signed; one built on the spot is
/// not. `gpg-pubkey` entries (the imported keys themselves) are skipped.
/// `None` under the same majority rule as [`parse_apt_list_local`].
pub fn parse_rpm_unsigned(output: &str) -> Option<HashSet<String>> {
    let mut total = 0usize;
    let mut unsigned = HashSet::new();
    for line in output.lines() {
        let Some((name, sigs)) = line.trim().split_once(' ') else {
            continue;
        };
        if name == "gpg-pubkey" {
            continue;
        }
        total += 1;
        if sigs.split('|').all(|s| s.trim() == "(none)") {
            unsigned.insert(name.to_string());
        }
    }
    (total > 0 && unsigned.len() * 2 <= total).then_some(unsigned)
}

/// Files that change whenever a package is installed or removed, or where
/// packages can come from changes (`apt update` rewrites the lists, which
/// decides what `apt list` calls local). rpm's database moved to
/// `/usr/lib/sysimage/rpm` on newer releases, so both places are watched.
fn package_db_files(pm: PkgManager) -> &'static [&'static str] {
    match pm {
        PkgManager::Dpkg => &["/var/lib/dpkg/status", "/var/lib/apt/lists"],
        PkgManager::Rpm => &[
            "/var/lib/rpm/rpmdb.sqlite",
            "/var/lib/rpm/Packages",
            "/usr/lib/sysimage/rpm/rpmdb.sqlite",
            "/usr/lib/sysimage/rpm/Packages",
        ],
        PkgManager::Unknown => &[],
    }
}

/// Modification times of [`package_db_files`]: when any differs from the
/// last look, the installed packages may have changed.
fn package_db_stamp(pm: PkgManager) -> Vec<Option<SystemTime>> {
    package_db_files(pm)
        .iter()
        .map(|p| std::fs::metadata(p).and_then(|m| m.modified()).ok())
        .collect()
}

/// What [`untrusted_packages`] keeps between calls: for which package
/// manager and database state the set was computed, and the set.
type UntrustedCache = Option<(
    PkgManager,
    Vec<Option<SystemTime>>,
    Option<Arc<HashSet<String>>>,
)>;

/// The cached set when `pm` and `stamp` match what it was computed for,
/// else a fresh one from `compute`, which then replaces the cache.
fn cached_or_refreshed(
    cache: &Mutex<UntrustedCache>,
    pm: PkgManager,
    stamp: Vec<Option<SystemTime>>,
    compute: impl FnOnce() -> Option<HashSet<String>>,
) -> Option<Arc<HashSet<String>>> {
    let mut cache = cache.lock().unwrap_or_else(|e| e.into_inner());
    if let Some((cached_pm, cached_stamp, set)) = cache.as_ref()
        && *cached_pm == pm
        && *cached_stamp == stamp
    {
        return set.clone();
    }
    let set = compute().map(Arc::new);
    *cache = Some((pm, stamp, set.clone()));
    set
}

/// Packages that did not come from a configured, signed source. `None` when
/// the package manager cannot tell.
///
/// Recomputed whenever the package database changes, not once per process:
/// the TUI stays open for hours, and a `.deb` the red team installs while it
/// runs must stop counting as trusted on the next scan. Between changes a
/// check costs a few `stat` calls.
fn untrusted_packages(pm: PkgManager) -> Option<Arc<HashSet<String>>> {
    static CACHE: Mutex<UntrustedCache> = Mutex::new(None);
    cached_or_refreshed(&CACHE, pm, package_db_stamp(pm), || {
        let run = |bin: &str, args: &[&str]| {
            Command::new(bin)
                .args(args)
                .stderr(Stdio::null())
                .output()
                .ok()
                .filter(|o| o.status.success())
                .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
        };
        match pm {
            PkgManager::Dpkg => {
                run("apt", &["list", "--installed"]).and_then(|o| parse_apt_list_local(&o))
            }
            PkgManager::Rpm => run(
                "rpm",
                &[
                    "-qa",
                    "--qf",
                    "%{NAME} %{RSAHEADER:pgpsig}|%{DSAHEADER:pgpsig}|%{SIGPGP:pgpsig}|%{SIGGPG:pgpsig}\\n",
                ],
            )
            .and_then(|o| parse_rpm_unsigned(&o)),
            PkgManager::Unknown => None,
        }
    })
}

/// Caches per-package verify output so scanning a big vendor tree only runs
/// `dpkg --verify` / `rpm -V` once per package.
pub struct PkgVerifier {
    /// Package manager this verifier targets.
    pm: PkgManager,
    /// Per-package verify output, cached to avoid repeat invocations.
    cache: RefCell<HashMap<String, Option<String>>>,
    /// Per-package `md5sums` text and conffile list (dpkg only).
    checksums: RefCell<HashMap<String, (String, String)>>,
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
            checksums: RefCell::new(HashMap::new()),
        }
    }

    /// True only when `path` is owned by a package that came from a
    /// configured source, the package database holds a checksum for it, AND
    /// that checksum still matches. Otherwise false: unknown package manager,
    /// unowned or modified files, files of a package installed from a local
    /// `.deb`/unsigned `.rpm` (an attacker's own package owns and matches
    /// its own files), and files of a dpkg package that ships no checksums.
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
        if untrusted_packages(self.pm).is_some_and(|u| u.contains(&pkg)) {
            return false;
        }
        if self.pm == PkgManager::Dpkg && !self.dpkg_vouches(&pkg, &path_str) {
            return false;
        }
        let mut cache = self.cache.borrow_mut();
        let output = cache
            .entry(pkg.clone())
            .or_insert_with(|| self.verify(&pkg));
        // A verify that could not run proves nothing: fail closed.
        output
            .as_deref()
            .is_some_and(|out| !verify_output_flags_path(out, &path_str))
    }

    /// [`dpkg_checksum_vouches`] for `path` of `pkg`, reading its control
    /// files once per package.
    fn dpkg_vouches(&self, pkg: &str, path: &str) -> bool {
        let mut checksums = self.checksums.borrow_mut();
        let (md5sums, conffiles) = checksums.entry(pkg.to_string()).or_insert_with(|| {
            let read = |ext| {
                dpkg_info_file(pkg, ext)
                    .and_then(|f| std::fs::read_to_string(f).ok())
                    .unwrap_or_default()
            };
            (read("md5sums"), read("conffiles"))
        });
        dpkg_checksum_vouches(md5sums, conffiles, path)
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

    #[test]
    fn the_untrusted_set_is_recomputed_only_when_the_package_db_changes() {
        use std::cell::Cell;
        let cache = Mutex::new(None);
        let runs = Cell::new(0);
        let t0 = SystemTime::UNIX_EPOCH;
        let t1 = t0 + std::time::Duration::from_secs(1);
        let compute = |names: &[&str]| {
            runs.set(runs.get() + 1);
            Some(names.iter().map(|s| s.to_string()).collect())
        };
        let first = cached_or_refreshed(&cache, PkgManager::Dpkg, vec![Some(t0)], || compute(&[]));
        assert!(first.unwrap().is_empty());
        // Same database state: the cached answer, no second `apt list`.
        cached_or_refreshed(&cache, PkgManager::Dpkg, vec![Some(t0)], || compute(&["x"]));
        assert_eq!(runs.get(), 1);
        // `dpkg -i evil.deb` mid-run rewrites the status file.
        let after = cached_or_refreshed(&cache, PkgManager::Dpkg, vec![Some(t1)], || {
            compute(&["evil-helper"])
        });
        assert_eq!(runs.get(), 2);
        assert!(after.unwrap().contains("evil-helper"));
        // A different package manager never reuses the other's answer.
        cached_or_refreshed(&cache, PkgManager::Rpm, vec![Some(t1)], || compute(&[]));
        assert_eq!(runs.get(), 3);
    }

    #[test]
    fn a_package_without_checksums_vouches_only_for_its_conffiles() {
        let md5 = "d41d8cd98f00b204e9800998ecf8427e  usr/bin/tool\n";
        let conf = "/etc/tool.conf\n/etc/old.conf remove-on-upgrade\n";
        assert!(dpkg_checksum_vouches(md5, "", "/usr/bin/tool"));
        // `dpkg -i` of a .deb built without md5sums: nothing to compare.
        assert!(!dpkg_checksum_vouches("", "", "/usr/bin/tool"));
        assert!(!dpkg_checksum_vouches("  \n", conf, "/usr/bin/tool"));
        // Conffiles are hashed in the status file, md5sums or not.
        assert!(dpkg_checksum_vouches("", conf, "/etc/tool.conf"));
        assert!(dpkg_checksum_vouches("", conf, "/etc/old.conf"));
    }

    #[test]
    fn locally_installed_debs_are_picked_out_of_apt_list() {
        let out = "Listing... Done\n\
                   bash/noble,now 5.2.21-2ubuntu4 amd64 [installed]\n\
                   libc6/noble-updates,now 2.39-0ubuntu8.3 amd64 [installed,automatic]\n\
                   openssl/noble-updates 3.0.13-0ubuntu3.5 amd64 [installed,upgradable to: 3.0.13-0ubuntu3.6]\n\
                   evil-helper/now 1.0 all [installed,local]\n";
        let local = parse_apt_list_local(out).unwrap();
        assert_eq!(local.len(), 1);
        assert!(local.contains("evil-helper"));
        // Every package "local" means the package lists are gone, not that
        // the whole box was built from .deb files: provenance is unknown.
        let wiped = "a/now 1 all [installed,local]\nb/now 1 all [installed,local]\nc/now 1 all [installed]\n";
        assert!(parse_apt_list_local(wiped).is_none());
        assert!(parse_apt_list_local("Listing... Done\n").is_none());
    }

    #[test]
    fn unsigned_rpms_are_picked_out_and_pubkeys_skipped() {
        let out = "bash RSA/SHA256, Mon 01 Jan 2026, Key ID 199e2f91fd431d51|(none)|(none)|(none)\n\
                   openssh-server RSA/SHA256, Mon 01 Jan 2026, Key ID 199e2f91fd431d51|(none)|(none)|(none)\n\
                   glibc (none)|DSA/SHA1, Key ID 199e2f91fd431d51|(none)|(none)\n\
                   gpg-pubkey (none)|(none)|(none)|(none)\n\
                   evil-helper (none)|(none)|(none)|(none)\n";
        let unsigned = parse_rpm_unsigned(out).unwrap();
        assert_eq!(
            unsigned.into_iter().collect::<Vec<_>>(),
            vec!["evil-helper"]
        );
    }
}
