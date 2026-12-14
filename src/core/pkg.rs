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

/// apt-get options that wait up to two minutes for the dpkg lock instead of
/// failing at once. unattended-upgrades holds the lock for minutes after a
/// fresh boot, which is exactly when hardening runs. Needs apt 1.9.11+
/// (Ubuntu 20.04, Debian 11); older apt ignores the unknown option.
pub const APT_LOCK_WAIT: [&str; 2] = ["-o", "DPkg::Lock::Timeout=120"];

/// One line of `rpm -V` or `dpkg --verify` output:
/// `<flags> [<attr>] <path>`, e.g. `??5?????? c /etc/x` or `missing   /usr/bin/a b`.
#[derive(Debug, PartialEq, Eq)]
pub struct VerifyLine<'a> {
    /// The flag field (`S.5....T.`, `??5??????`) or `missing`.
    pub flags: &'a str,
    /// One-letter file attribute: `c` conffile, `d` doc, `g` ghost, ...
    pub attr: Option<char>,
    /// The file, which may contain spaces.
    pub path: &'a str,
}

impl VerifyLine<'_> {
    /// Whether the file's checksum differs from the package's.
    pub fn checksum_changed(&self) -> bool {
        self.flags.chars().nth(2) == Some('5')
    }

    /// Whether the file is gone.
    pub fn missing(&self) -> bool {
        self.flags == "missing"
    }
}

/// Split a verify output line. The path is everything after the flag field
/// and the optional attribute, not the last whitespace token, because paths
/// may contain spaces. `None` for lines with no absolute path.
pub fn parse_verify_line(line: &str) -> Option<VerifyLine<'_>> {
    let line = line.trim_end();
    let flags = line.split_whitespace().next()?;
    let rest = line.trim_start()[flags.len()..].trim_start();
    let (attr, path) = match rest.split_once(char::is_whitespace) {
        Some((a, p)) if a.chars().count() == 1 && !a.starts_with('/') => {
            (a.chars().next(), p.trim_start())
        }
        _ => (None, rest),
    };
    path.starts_with('/')
        .then_some(VerifyLine { flags, attr, path })
}

/// True if a verify output line (`rpm -V` / `dpkg --verify`) reports a
/// checksum mismatch or a missing file for `path`. On a merged-/usr system
/// the package database may spell the path `/lib/x` while the file was found
/// as `/usr/lib/x` (or the reverse), so both spellings count: otherwise a
/// modified file reached through its other name would pass as pristine.
fn verify_output_flags_path(output: &str, path: &str) -> bool {
    let alias = usr_merge_alias(path);
    output.lines().filter_map(parse_verify_line).any(|v| {
        (v.path == path || alias.as_deref() == Some(v.path))
            && (v.checksum_changed() || v.missing())
    })
}

/// Map each path in `dpkg -S` output to its first owning package, with any
/// `:arch` qualifier stripped. Diversion lines are skipped.
fn dpkg_owner_map(stdout: &str) -> HashMap<String, String> {
    stdout
        .lines()
        .filter(|l| !l.starts_with("diversion "))
        .filter_map(|l| {
            let (pkgs, path) = l.split_once(": ")?;
            let name = pkgs.split(',').next()?.trim().split(':').next()?.trim();
            (!name.is_empty()).then(|| (path.trim().to_string(), name.to_string()))
        })
        .collect()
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

/// Answers "is this file exactly what its package installed?", caching both
/// ownership lookups and per-package verify output so scanning a big vendor
/// tree only runs `dpkg --verify` / `rpm -V` once per package.
///
/// This is the check every detector should use when it trusts a file because
/// it is packaged. Ownership alone (`is_package_owned`) is not enough: a
/// trojaned `pam_unix.so` is still owned by `libpam-modules`. It also
/// fails closed for packages that cannot vouch for their files: ones
/// installed from a local `.deb` or an unsigned `.rpm`, and dpkg packages
/// that ship no checksums.
pub struct PkgVerifier {
    /// Package manager this verifier targets.
    pm: PkgManager,
    /// Per-package verify output, cached to avoid repeat invocations.
    cache: RefCell<HashMap<String, Option<String>>>,
    /// Owning package per canonical path (`None` when unowned).
    owners: RefCell<HashMap<String, Option<String>>>,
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
            owners: RefCell::new(HashMap::new()),
            checksums: RefCell::new(HashMap::new()),
        }
    }

    /// Look up the owners of many paths at once so later [`Self::is_pristine`]
    /// and [`Self::owner`] calls need no further process per path. dpkg
    /// answers every path in one `dpkg -S`, which matters for a hundred kernel
    /// modules or PAM modules; rpm is fast per path and is left to the lazy
    /// lookup.
    pub fn prime<P: AsRef<Path>>(&self, paths: &[P]) {
        if self.pm != PkgManager::Dpkg || paths.is_empty() {
            return;
        }
        let real: Vec<String> = paths.iter().map(|p| canonical_string(p.as_ref())).collect();
        let mut query = real.clone();
        query.extend(real.iter().filter_map(|p| usr_merge_alias(p)));
        // dpkg exits 1 when any path is unowned; the owned ones are still printed.
        let Ok(out) = Command::new("dpkg")
            .arg("-S")
            .args(&query)
            .stderr(Stdio::null())
            .output()
        else {
            return;
        };
        let map = dpkg_owner_map(&String::from_utf8_lossy(&out.stdout));
        let mut owners = self.owners.borrow_mut();
        for p in real {
            let owner = map
                .get(&p)
                .or_else(|| usr_merge_alias(&p).and_then(|a| map.get(&a)))
                .cloned();
            owners.insert(p, owner);
        }
    }

    /// The package manager this verifier asks.
    pub fn manager(&self) -> PkgManager {
        self.pm
    }

    /// The package that owns `path` (symlinks resolved), or `None` when no
    /// package does or the package manager is unknown.
    pub fn owner(&self, path: &Path) -> Option<String> {
        self.owner_of(&canonical_string(path))
    }

    /// Cached ownership lookup on an already canonical path.
    fn owner_of(&self, path_str: &str) -> Option<String> {
        if let Some(hit) = self.owners.borrow().get(path_str) {
            return hit.clone();
        }
        let owner = owning_package(path_str, self.pm);
        self.owners
            .borrow_mut()
            .insert(path_str.to_string(), owner.clone());
        owner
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
        let path_str = canonical_string(path);
        let Some(pkg) = self.owner_of(&path_str) else {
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

/// `path` with symlinks resolved, as a string; the path itself when it cannot
/// be resolved (for example, it no longer exists).
fn canonical_string(path: &Path) -> String {
    std::fs::canonicalize(path)
        .unwrap_or_else(|_| path.to_path_buf())
        .to_string_lossy()
        .into_owned()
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
    fn verify_lines_split_into_flags_attr_and_path() {
        assert_eq!(
            parse_verify_line("??5?????? c /etc/my app/x.conf"),
            Some(VerifyLine {
                flags: "??5??????",
                attr: Some('c'),
                path: "/etc/my app/x.conf"
            })
        );
        let v = parse_verify_line("missing     /usr/lib/a b c").unwrap();
        assert!(v.missing() && v.attr.is_none());
        assert_eq!(v.path, "/usr/lib/a b c");
        assert_eq!(parse_verify_line("S.5....T.  d relative"), None);
        assert_eq!(parse_verify_line(""), None);
    }

    #[test]
    fn verify_output_matches_the_merged_usr_alias() {
        let out = "??5??????   /lib/x86_64-linux-gnu/security/pam_unix.so\n";
        assert!(verify_output_flags_path(
            out,
            "/usr/lib/x86_64-linux-gnu/security/pam_unix.so"
        ));
        assert!(!verify_output_flags_path(
            out,
            "/usr/lib/x86_64-linux-gnu/security/pam_deny.so"
        ));
    }

    #[test]
    fn dpkg_owner_map_takes_the_first_package_without_arch() {
        let out = "libpam-modules:amd64: /lib/x86_64-linux-gnu/security/pam_unix.so\n\
                   diversion by x from: /y\n\
                   base-files, other: /etc/update-motd.d/00-header\n";
        let map = dpkg_owner_map(out);
        assert_eq!(
            map["/lib/x86_64-linux-gnu/security/pam_unix.so"],
            "libpam-modules"
        );
        assert_eq!(map["/etc/update-motd.d/00-header"], "base-files");
        assert_eq!(map.len(), 2);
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
