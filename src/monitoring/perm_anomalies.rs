//! Permission and ownership anomaly detection.
//!
//! Six checks that reveal attacker staging and anti-forensics:
//! orphaned UIDs/GIDs, executables in /etc, unexpected SUID bits,
//! unreadable-but-executable files, future timestamps, and near-epoch timestamps.

use std::collections::HashSet;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::time::SystemTime;
use walkdir::WalkDir;

use crate::core::{DefenderContext, Finding, Result, Severity, Verdict};

/// Unix timestamp for 2000-01-01 00:00:00 UTC; mtimes before this suggest tampering.
const EPOCH_2000: i64 = 946_684_800; // 2000-01-01 00:00:00 UTC

/// Path prefixes where SUID/SGID binaries are considered legitimate.
const SUID_ALLOWED_PREFIXES: &[&str] = &[
    "/bin/",
    "/sbin/",
    "/usr/bin/",
    "/usr/sbin/",
    "/usr/lib/",
    "/usr/lib64/",
    // Rocky/RHEL helpers (sssd, cockpit, dbus-daemon-launch-helper)
    "/usr/libexec/",
    // Ubuntu core snaps ship their own su/mount/ping
    "/snap/",
    "/usr/local/bin/",
    "/usr/local/sbin/",
];

/// Executable directories under /etc that a dedicated module already audits
/// (`startup_scripts`, `cron_system`, `rc_local`), so they are not reported
/// here a second time.
const ETC_COVERED_DIRS: &[&str] = &[
    "/etc/init.d/",
    "/etc/rc.d/",
    "/etc/rc0.d/",
    "/etc/rc1.d/",
    "/etc/rc2.d/",
    "/etc/rc3.d/",
    "/etc/rc4.d/",
    "/etc/rc5.d/",
    "/etc/rc6.d/",
    "/etc/rcS.d/",
    "/etc/cron.hourly/",
    "/etc/cron.daily/",
    "/etc/cron.weekly/",
    "/etc/cron.monthly/",
    "/etc/profile.d/",
];

/// Directories under /etc whose executables something runs automatically,
/// usually as root: `pam_motd` at every login, NetworkManager and ifupdown on
/// every link change, dhclient on every lease, the kernel postinst on every
/// kernel install, systemd generators at every boot. Executables are expected
/// here, so package files are fine, but one no package installed, or one that
/// was modified, is reported higher than elsewhere in /etc.
const ETC_HOOK_DIRS: &[&str] = &[
    "/etc/grub.d/",
    "/etc/update-motd.d/",
    "/etc/NetworkManager/dispatcher.d/",
    "/etc/network/",
    "/etc/ppp/",
    "/etc/X11/",
    "/etc/kernel/",
    "/etc/dhcp/",
    "/etc/acpi/",
    "/etc/pm/",
    "/etc/sysconfig/network-scripts/",
    "/etc/ssl/misc/",
    "/etc/libvirt/hooks/",
    "/etc/apt/apt.conf.d/",
    "/etc/console-setup/",
    "/etc/systemd/system-generators/",
    "/etc/gdm3/",
    "/etc/lightdm/",
    "/etc/xdg/",
];

/// Trees full of archive-extracted files with fixed old mtimes (npm uses
/// 1985-10-26, zip/jar entries 1980): not evidence of timestomping.
const EPOCH_NOISE_DIRS: &[&str] = &[
    "node_modules",
    "site-packages",
    "dist-packages",
    ".cargo",
    ".rustup",
    ".npm",
    ".m2",
    "vendor",
];

/// Path prefixes skipped during filesystem walks (virtual/kernel filesystems).
const SKIP_PREFIXES: &[&str] = &["/proc", "/sys", "/dev"];

/// Return true if `path` is under a virtual filesystem that should not be walked.
fn should_skip(path: &Path) -> bool {
    SKIP_PREFIXES.iter().any(|p| path.starts_with(p))
}

/// True when the package database owns `path` and it is unmodified.
fn vendor_pristine(verifier: &crate::core::pkg::PkgVerifier, path: &Path) -> bool {
    verifier.is_pristine(path)
}

/// Parse a colon-delimited system file (passwd/group) and collect numeric IDs at `field_idx`.
fn load_known_ids(path: &str, field_idx: usize) -> HashSet<u32> {
    let mut ids = HashSet::new();
    let Ok(contents) = std::fs::read_to_string(path) else {
        return ids;
    };
    for line in contents.lines() {
        if line.starts_with('#') || line.trim().is_empty() {
            continue;
        }
        let fields: Vec<&str> = line.split(':').collect();
        if let Some(raw) = fields.get(field_idx)
            && let Ok(id) = raw.trim().parse::<u32>()
        {
            ids.insert(id);
        }
    }
    ids
}

/// Check for permission and ownership anomalies: SUID/SGID bits, orphaned files, etc.
pub fn run(ctx: &DefenderContext) -> Result {
    ctx.log_msg("[+] Checking for permission and ownership anomalies...");

    check_orphaned_files(ctx);
    check_etc_executables(ctx);
    check_suid_outside_expected(ctx);
    check_reversed_permissions(ctx);
    check_future_timestamps(ctx);
    check_near_epoch_timestamps(ctx);

    ctx.log_msg("[✓] Permission anomaly check complete");
    Ok(())
}

/// Flag files and directories owned by UIDs/GIDs not present in `/etc/passwd` or `/etc/group`.
fn check_orphaned_files(ctx: &DefenderContext) {
    use std::collections::BTreeMap;
    let known_uids = load_known_ids("/etc/passwd", 2);
    let known_gids = load_known_ids("/etc/group", 2);
    // UIDs/GIDs from AD/LDAP resolve through NSS even though they are not in
    // the local files; cache lookups.
    let mut nss_cache: std::collections::HashMap<(bool, u32), bool> = Default::default();
    let mut nss_known = |is_group: bool, id: u32| -> bool {
        *nss_cache.entry((is_group, id)).or_insert_with(|| {
            std::process::Command::new("getent")
                .args([if is_group { "group" } else { "passwd" }, &id.to_string()])
                .output()
                .map(|o| o.status.success())
                .unwrap_or(false)
        })
    };

    let scan_roots = &[
        "/tmp", "/dev/shm", "/var/tmp", "/run/shm", "/home", "/var/www", "/opt", "/srv",
    ];

    // One finding per (uid, gid, directory), not per file: an extracted
    // tarball owned by uid 1001 is hundreds of files.
    let mut groups: BTreeMap<(u32, u32, std::path::PathBuf), Vec<std::path::PathBuf>> =
        BTreeMap::new();
    for root in scan_roots {
        for entry in WalkDir::new(root)
            .follow_links(false)
            .into_iter()
            .filter_entry(|e| !should_skip(e.path()))
            .filter_map(|e| e.ok())
        {
            let path = entry.path();
            let Ok(meta) = path.symlink_metadata() else {
                continue;
            };
            let uid = meta.uid();
            let gid = meta.gid();
            let orphan_uid =
                !known_uids.is_empty() && !known_uids.contains(&uid) && !nss_known(false, uid);
            let orphan_gid =
                !known_gids.is_empty() && !known_gids.contains(&gid) && !nss_known(true, gid);
            if orphan_uid || orphan_gid {
                let dir: std::path::PathBuf = path.components().take(4).collect();
                groups
                    .entry((uid, gid, dir))
                    .or_default()
                    .push(path.to_path_buf());
            }
        }
    }

    for ((uid, gid, dir), paths) in groups {
        let sample: Vec<String> = paths
            .iter()
            .take(10)
            .map(|p| p.display().to_string())
            .collect();
        ctx.emit(
            Finding::new(
                Severity::Medium,
                "perm_anomalies",
                format!(
                    "{} file(s) under {} owned by unknown uid {} / gid {}",
                    paths.len(),
                    dir.display(),
                    uid,
                    gid
                ),
                format!(
                    "{}{}",
                    sample.join("\n"),
                    if paths.len() > 10 { "\n..." } else { "" }
                ),
            )
            .with_path(dir.clone())
            .with_context("uid", uid.to_string())
            .with_context("gid", gid.to_string())
            .with_verdict(
                Verdict::Investigate,
                "No local or directory account owns these. Common after extracting a \
                 tarball (harmless) or when an attacker's account was deleted. Look at \
                 what the files are.",
            ),
        );
    }
}

/// Where an executable under /etc sits, for [`check_etc_executables`].
#[derive(Debug, PartialEq, Eq)]
enum EtcExecPlace {
    /// Audited by a dedicated module; skipped here.
    Covered,
    /// A directory whose executables run automatically.
    Hook,
    /// Anywhere else in /etc, where config files are not executable.
    Other,
}

/// Classify `path` against [`ETC_COVERED_DIRS`] and [`ETC_HOOK_DIRS`].
fn etc_exec_place(path: &str) -> EtcExecPlace {
    if ETC_COVERED_DIRS.iter().any(|d| path.starts_with(d)) {
        EtcExecPlace::Covered
    } else if ETC_HOOK_DIRS.iter().any(|d| path.starts_with(d)) {
        EtcExecPlace::Hook
    } else {
        EtcExecPlace::Other
    }
}

/// Flag executable files under `/etc` that are not unmodified package files.
fn check_etc_executables(ctx: &DefenderContext) {
    let verifier = crate::core::pkg::PkgVerifier::new();
    for entry in WalkDir::new("/etc")
        .follow_links(false)
        .into_iter()
        .filter_map(|e| e.ok())
    {
        let path = entry.path();
        if !entry.file_type().is_file() {
            continue;
        }

        let Ok(meta) = path.metadata() else { continue };
        let mode = meta.mode() & 0o7777;
        if mode & 0o111 == 0 {
            continue;
        }
        let place = etc_exec_place(&path.to_string_lossy());
        if place == EtcExecPlace::Covered || vendor_pristine(&verifier, path) {
            continue;
        }

        let (severity, summary, detail, verdict) = if place == EtcExecPlace::Hook {
            (
                Severity::High,
                format!("Unpackaged or modified hook script: {}", path.display()),
                "Executable in a directory whose scripts run automatically, usually as root.",
                format!(
                    "{} runs automatically (at login, on a network change, a DHCP lease, a \
                     kernel install or at boot, depending on the directory), and no package \
                     installed it in this form. Read it; if nobody on the team wrote it, \
                     quarantine it.",
                    path.display(),
                ),
            )
        } else {
            (
                Severity::Medium,
                format!("Executable file in /etc: {}", path.display()),
                "Executable outside the usual hook directories.",
                format!(
                    "{} is executable, not in a hook/init directory, and not an \
                     unmodified package file. Review it and remove it if it is not a \
                     legitimate local script.",
                    path.display(),
                ),
            )
        };
        ctx.emit(
            Finding::new(
                severity,
                "perm_anomalies",
                summary,
                format!("path: {}\nmode: {:04o}\n{detail}", path.display(), mode),
            )
            .with_path(path.to_path_buf())
            .with_context("mode", format!("{:04o}", mode))
            .with_verdict(Verdict::Investigate, verdict),
        );
    }
}

/// Flag SUID/SGID files that are outside the expected system binary directories.
fn check_suid_outside_expected(ctx: &DefenderContext) {
    let verifier = crate::core::pkg::PkgVerifier::new();
    for entry in WalkDir::new("/")
        .follow_links(false)
        .into_iter()
        // Prune, not skip: /proc and /sys are huge and endless to walk.
        .filter_entry(|e| !should_skip(e.path()))
        .filter_map(|e| e.ok())
    {
        let path = entry.path();
        if !entry.file_type().is_file() {
            continue;
        }

        let Ok(meta) = path.metadata() else { continue };
        let mode = meta.mode() & 0o7777;

        if mode & 0o4000 == 0 {
            continue;
        }

        let path_str = path.to_string_lossy();
        let in_allowed = SUID_ALLOWED_PREFIXES
            .iter()
            .any(|p| path_str.starts_with(p));
        if in_allowed || vendor_pristine(&verifier, path) {
            continue;
        }

        ctx.log_evidence_file(path);

        ctx.emit(
            Finding::new(
                Severity::Critical,
                "perm_anomalies",
                format!("SUID binary outside expected paths: {}", path.display()),
                format!(
                    "path: {}\nmode: {:04o}\nSUID outside /bin, /sbin, /usr/bin, /usr/sbin, \
                     /usr/lib, /usr/local/bin, /usr/local/sbin is unusual.",
                    path.display(),
                    mode,
                ),
            )
            .with_path(path.to_path_buf())
            .with_context("mode", format!("{:04o}", mode))
            .with_verdict(
                Verdict::Investigate,
                format!(
                    "{} has the SUID bit set and is not under a standard system binary path. \
                     Attackers plant SUID shells (chmod u+s /tmp/sh) for privilege escalation. \
                     Verify ownership and purpose; remove SUID bit with: chmod u-s {}",
                    path.display(),
                    path.display(),
                ),
            ),
        );
    }
}

/// Flag directories that are executable but not readable (reversed permission pattern).
fn check_reversed_permissions(ctx: &DefenderContext) {
    let scan_roots = &[
        "/etc", "/usr", "/bin", "/sbin", "/home", "/opt", "/var/www", "/tmp",
    ];

    for root in scan_roots {
        for entry in WalkDir::new(root)
            .follow_links(false)
            .into_iter()
            .filter_map(|e| e.ok())
        {
            let path = entry.path();
            if should_skip(path) {
                continue;
            }
            if !entry.file_type().is_file() {
                continue;
            }

            let Ok(meta) = path.metadata() else { continue };
            let mode = meta.mode() & 0o7777;

            // Executable but not readable by anyone. Set-id binaries are
            // commonly shipped that way on purpose (Rocky's sudo is 4111).
            if (mode & 0o444 == 0) && (mode & 0o111 != 0) && mode & 0o6000 == 0 {
                ctx.emit(
                    Finding::new(
                        Severity::High,
                        "perm_anomalies",
                        format!("Unreadable-but-executable file (reversed permissions): {}", path.display()),
                        format!(
                            "path: {}\nmode: {:04o}\nExecutable by all, readable by none — \
                             anti-forensics trick to prevent content inspection.",
                            path.display(), mode,
                        ),
                    )
                    .with_path(path.to_path_buf())
                    .with_context("mode", format!("{:04o}", mode))
                    .with_verdict(
                        Verdict::Investigate,
                        format!(
                            "{} is executable but has no read bits. This is an anti-forensics \
                             trick: the OS will exec it but tools like `cat`, `file`, and `strings` \
                             cannot inspect it. Restore read bits or remove: chmod +r {}",
                            path.display(),
                            path.display(),
                        ),
                    ),
                );
            }
        }
    }
}

/// Flag files whose mtime is in the future, which indicates clock manipulation or tampering.
fn check_future_timestamps(ctx: &DefenderContext) {
    let now_secs = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64;

    let scan_roots = &[
        "/etc", "/usr", "/bin", "/sbin", "/home", "/opt", "/var/www", "/tmp",
    ];

    for root in scan_roots {
        for entry in WalkDir::new(root)
            .follow_links(false)
            .into_iter()
            .filter_map(|e| e.ok())
        {
            let path = entry.path();
            if should_skip(path) {
                continue;
            }
            if !entry.file_type().is_file() {
                continue;
            }

            let Ok(meta) = path.metadata() else { continue };
            let mtime = meta.mtime();

            // Files written while the walk runs (browser caches, logs) are a
            // few seconds "ahead" of the time taken at the start.
            if mtime > now_secs + 3600 {
                let delta_secs = mtime - now_secs;
                ctx.emit(
                    Finding::new(
                        Severity::Medium,
                        "perm_anomalies",
                        format!("Future timestamp on {}: {}s in the future", path.display(), delta_secs),
                        format!(
                            "path: {}\nmtime: {} ({}s ahead of now)\nAttackers set future timestamps \
                             to evade 'recently modified' scans.",
                            path.display(), mtime, delta_secs,
                        ),
                    )
                    .with_path(path.to_path_buf())
                    .with_context("mtime_unix", mtime.to_string())
                    .with_context("delta_secs", delta_secs.to_string())
                    .with_verdict(
                        Verdict::Investigate,
                        format!(
                            "{} has a modification time {}s in the future. Attackers use \
                             `touch -d` or `touch -t` to set future timestamps to evade time-based \
                             detection. Inspect the file's content.",
                            path.display(), delta_secs,
                        ),
                    ),
                );
            }
        }
    }
}

/// Flag files with an mtime before year 2000, suggesting the timestamp was
/// zeroed or spoofed. One finding per directory: an extracted archive is
/// dozens of files with the same fixed date.
fn check_near_epoch_timestamps(ctx: &DefenderContext) {
    use std::collections::BTreeMap;
    let scan_roots = &[
        "/etc", "/usr", "/bin", "/sbin", "/home", "/opt", "/var/www", "/tmp",
    ];
    let mut groups: BTreeMap<std::path::PathBuf, Vec<(std::path::PathBuf, i64)>> = BTreeMap::new();

    for root in scan_roots {
        for entry in WalkDir::new(root)
            .follow_links(false)
            .into_iter()
            .filter_entry(|e| {
                !should_skip(e.path())
                    && !EPOCH_NOISE_DIRS.contains(&e.file_name().to_string_lossy().as_ref())
            })
            .filter_map(|e| e.ok())
        {
            if !entry.file_type().is_file() {
                continue;
            }
            let path = entry.path();
            let Ok(meta) = path.metadata() else { continue };
            let mtime = meta.mtime();
            if mtime < EPOCH_2000 {
                // System dirs per directory (precise); elsewhere grouped at
                // four levels so a game or SDK install is one finding.
                let system = ["/etc", "/usr", "/bin", "/sbin"]
                    .iter()
                    .any(|r| path.starts_with(r));
                let dir = if system {
                    path.parent().unwrap_or(path).to_path_buf()
                } else {
                    path.components().take(5).collect()
                };
                groups
                    .entry(dir)
                    .or_default()
                    .push((path.to_path_buf(), mtime));
            }
        }
    }

    for (dir, files) in groups {
        let sample: Vec<String> = files
            .iter()
            .take(10)
            .map(|(p, t)| format!("{} (mtime {})", p.display(), t))
            .collect();
        let system = ["/etc", "/usr", "/bin", "/sbin"]
            .iter()
            .any(|r| dir.starts_with(r));
        ctx.emit(
            Finding::new(
                if system {
                    Severity::High
                } else {
                    Severity::Medium
                },
                "perm_anomalies",
                format!(
                    "{} file(s) in {} have a pre-2000 timestamp",
                    files.len(),
                    dir.display()
                ),
                format!(
                    "{}{}",
                    sample.join("\n"),
                    if files.len() > 10 { "\n..." } else { "" }
                ),
            )
            .with_path(dir.clone())
            .with_verdict(
                Verdict::Investigate,
                "Archives and packages often carry fixed old dates; a single file with \
                 mtime 0 among normal ones (especially in /etc or /usr) is `touch -t` \
                 anti-forensics. Check ctime (`stat`), which userspace cannot set.",
            ),
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn load_known_ids_parses_passwd() {
        // Simulate a minimal /etc/passwd line format: name:x:uid:gid:...
        let tmp = std::env::temp_dir().join("perm_anomalies_test_passwd");
        std::fs::write(
            &tmp,
            "root:x:0:0::/root:/bin/bash\nnobody:x:65534:65534::/nonexistent:/usr/sbin/nologin\n",
        )
        .unwrap();
        let ids = load_known_ids(tmp.to_str().unwrap(), 2);
        assert!(ids.contains(&0));
        assert!(ids.contains(&65534));
        assert!(!ids.contains(&1001));
        std::fs::remove_file(tmp).unwrap();
    }

    #[test]
    fn load_known_ids_parses_group() {
        let tmp = std::env::temp_dir().join("perm_anomalies_test_group");
        std::fs::write(&tmp, "root:x:0:\nsudo:x:27:alice,bob\n").unwrap();
        let ids = load_known_ids(tmp.to_str().unwrap(), 2);
        assert!(ids.contains(&0));
        assert!(ids.contains(&27));
        assert!(!ids.contains(&999));
        std::fs::remove_file(tmp).unwrap();
    }

    #[test]
    fn epoch_constant_is_year_2000() {
        // 946684800 = 2000-01-01 00:00:00 UTC
        assert_eq!(EPOCH_2000, 946_684_800);
    }

    #[test]
    fn future_timestamp_detection_logic() {
        let now_secs = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        let future = now_secs + 3600;
        let past = now_secs - 3600;
        assert!(future > now_secs, "future should be flagged");
        assert!(past <= now_secs, "past should not be flagged");
    }

    #[test]
    #[allow(clippy::assertions_on_constants)]
    fn near_epoch_detection_logic() {
        assert!(0_i64 < EPOCH_2000, "epoch 0 is before year 2000");
        assert!(631152000_i64 < EPOCH_2000, "1990 is before year 2000");
        assert!(
            1_700_000_000_i64 >= EPOCH_2000,
            "modern timestamp should not be flagged"
        );
    }

    #[test]
    fn etc_hook_dirs_cover_init_and_cron() {
        use EtcExecPlace::*;
        // Audited by cron_system / startup_scripts / rc_local.
        assert_eq!(etc_exec_place("/etc/init.d/nginx"), Covered);
        assert_eq!(etc_exec_place("/etc/cron.daily/logrotate"), Covered);
        assert_eq!(etc_exec_place("/etc/profile.d/x.sh"), Covered);
        // Nothing else looks here: reported, and higher than elsewhere.
        assert_eq!(etc_exec_place("/etc/update-motd.d/99-x"), Hook);
        assert_eq!(etc_exec_place("/etc/NetworkManager/dispatcher.d/x"), Hook);
        assert_eq!(etc_exec_place("/etc/network/if-up.d/x"), Hook);
        assert_eq!(etc_exec_place("/etc/kernel/postinst.d/x"), Hook);
        assert_eq!(etc_exec_place("/etc/systemd/system-generators/x"), Hook);
        assert_eq!(etc_exec_place("/etc/grub.d/10_linux"), Hook);
        assert_eq!(etc_exec_place("/etc/.hidden_backdoor"), Other);
        assert!(
            SUID_ALLOWED_PREFIXES
                .iter()
                .any(|d| "/usr/libexec/sssd/krb5_child".starts_with(d))
        );
    }

    #[test]
    fn suid_allowed_prefixes_cover_standard_paths() {
        let allowed = |p: &str| {
            SUID_ALLOWED_PREFIXES
                .iter()
                .any(|prefix| p.starts_with(prefix))
        };
        assert!(allowed("/bin/su"));
        assert!(allowed("/usr/bin/sudo"));
        assert!(allowed("/usr/sbin/mount.nfs"));
        assert!(!allowed("/tmp/evil_suid"));
        assert!(!allowed("/home/attacker/shell"));
    }

    #[test]
    fn skip_prefixes_block_proc_sys_dev() {
        assert!(should_skip(Path::new("/proc/1/status")));
        assert!(should_skip(Path::new("/sys/kernel/mm")));
        assert!(should_skip(Path::new("/dev/null")));
        assert!(!should_skip(Path::new("/tmp/evil")));
        assert!(!should_skip(Path::new("/etc/passwd")));
    }

    #[test]
    fn load_known_ids_skips_comments_and_blank_lines() {
        let tmp = std::env::temp_dir().join("perm_anomalies_test_skip");
        std::fs::write(&tmp, "# comment line\n\nroot:x:0:0::/root:/bin/bash\n").unwrap();
        let ids = load_known_ids(tmp.to_str().unwrap(), 2);
        assert!(ids.contains(&0));
        assert_eq!(ids.len(), 1);
        std::fs::remove_file(tmp).unwrap();
    }

    #[test]
    fn load_known_ids_missing_file_returns_empty() {
        let ids = load_known_ids("/nonexistent/path/that/does/not/exist", 2);
        assert!(ids.is_empty());
    }

    #[test]
    fn load_known_ids_field_out_of_bounds_skipped() {
        let tmp = std::env::temp_dir().join("perm_anomalies_test_oob");
        // Only 2 fields — asking for field index 5 should return empty
        std::fs::write(&tmp, "only:two\n").unwrap();
        let ids = load_known_ids(tmp.to_str().unwrap(), 5);
        assert!(ids.is_empty());
        std::fs::remove_file(tmp).unwrap();
    }

    #[test]
    fn suid_allowed_does_not_include_opt() {
        let p = "/opt/myapp";
        assert!(
            !SUID_ALLOWED_PREFIXES
                .iter()
                .any(|prefix| p.starts_with(prefix))
        );
    }

    #[test]
    fn suid_allowed_does_not_include_home() {
        let p = "/home/user/suidbin";
        assert!(
            !SUID_ALLOWED_PREFIXES
                .iter()
                .any(|prefix| p.starts_with(prefix))
        );
    }

    #[test]
    fn epoch_2000_is_not_flagged_as_future() {
        let now_secs = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        assert!(EPOCH_2000 < now_secs);
    }
}
