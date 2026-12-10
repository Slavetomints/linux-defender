//! Detect bind mounts and overlay mounts used to hide or shadow files.
//!
//! Attackers use bind mounts to shadow `/etc/passwd`, `/bin/ls`, or other
//! system files without modifying the underlying filesystem.  OverlayFS is
//! used by container runtimes and can be misused to hide modifications to the
//! lower layer.  tmpfs mounts over system paths wipe the real content from the
//! kernel's view while leaving the disk untouched.
//!
//! Parsing `/proc/mounts` requires no external commands and works even when
//! the `mount` binary is itself replaced.

use crate::core::{DefenderContext, Finding, Result, Severity, Verdict};

// ── System path detection ─────────────────────────────────────────────────────

/// Prefixes that constitute "system paths" — a bind/tmpfs mount over these is
/// suspicious.
const SYSTEM_PREFIXES: &[&str] = &[
    "/etc/", "/bin/", "/sbin/", "/usr/", "/lib/", "/lib64/", "/boot/",
];

/// Return true if `path` is a sensitive system directory that should not be bind-mounted over.
fn is_system_path(path: &str) -> bool {
    // Exact matches for the directory itself (e.g. "/etc").
    let exact = ["/etc", "/bin", "/sbin", "/usr", "/lib", "/lib64", "/boot"];
    if exact.contains(&path) {
        return true;
    }
    SYSTEM_PREFIXES
        .iter()
        .any(|prefix| path.starts_with(prefix))
}

/// Return true if the device string looks like a well-known legitimate device.
fn is_known_device(device: &str) -> bool {
    // Block devices
    if device.starts_with("/dev/sd")
        || device.starts_with("/dev/vd")
        || device.starts_with("/dev/hd")
        || device.starts_with("/dev/nvme")
        || device.starts_with("/dev/xvd")
        || device.starts_with("/dev/mapper/")
        || device.starts_with("/dev/loop")
        || device.starts_with("/dev/md")
    {
        return true;
    }
    // Pseudo-filesystems with well-known devices.
    let known_pseudo = [
        "proc",
        "sysfs",
        "devtmpfs",
        "devpts",
        "tmpfs",
        "cgroup",
        "cgroup2",
        "pstore",
        "efivarfs",
        "securityfs",
        "configfs",
        "debugfs",
        "tracefs",
        "fusectl",
        "hugetlbfs",
        "mqueue",
        "bpf",
        "overlay", // legitimate container use
        "none",    // some pseudo-fs use "none"
    ];
    if known_pseudo.contains(&device) {
        return true;
    }
    // Bind-mount source paths are paths, not devices — they are handled
    // separately by the bind-mount check.
    if device.starts_with('/') {
        return false;
    }
    // Anything else (NFS, CIFS, autofs, ...) is unknown.
    false
}

// ── Mount line parser ─────────────────────────────────────────────────────────

/// Fields extracted from one line of `/proc/mounts`.
#[derive(Debug, PartialEq)]
pub struct MountEntry {
    /// Source device or path (field 1).
    pub device: String,
    /// Mount point (field 2).
    pub mountpoint: String,
    /// Filesystem type (field 3).
    pub fstype: String,
    /// Mount options (field 4).
    pub options: String,
}

/// Parse a single `/proc/mounts` line into a `MountEntry`.
/// Returns `None` for blank lines or lines with fewer than 4 fields.
pub fn parse_mount_line(line: &str) -> Option<MountEntry> {
    let line = line.trim();
    if line.is_empty() || line.starts_with('#') {
        return None;
    }
    let mut parts = line.splitn(6, ' ');
    let device = parts.next()?.to_string();
    let mountpoint = parts.next()?.to_string();
    let fstype = parts.next()?.to_string();
    let options = parts.next().unwrap_or("").to_string();
    Some(MountEntry {
        device,
        mountpoint,
        fstype,
        options,
    })
}

/// Undo the octal escapes the kernel uses in mount paths (`\040` = space).
fn unescape_mount_path(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'\\'
            && i + 3 < b.len()
            && let Ok(v) = u8::from_str_radix(&s[i + 1..i + 4], 8)
        {
            out.push(v);
            i += 4;
            continue;
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Parse one `/proc/self/mountinfo` line.
///
/// `/proc/mounts` never says `bind`: the kernel does not keep that flag. A
/// bind mount shows up in mountinfo as a mount whose *root* (field 4, the
/// directory of the source filesystem that is mounted) is not `/`. Such
/// entries get `bind` added to `options` and the source directory as
/// `device`, so [`classify_mount`] can judge them. Btrfs subvolumes also have
/// a non-`/` root and are not bind mounts; they are recognised by their
/// `subvol=` super option.
pub fn parse_mountinfo_line(line: &str) -> Option<MountEntry> {
    let (pre, post) = line.split_once(" - ")?;
    let pre: Vec<&str> = pre.split_whitespace().collect();
    let post: Vec<&str> = post.split_whitespace().collect();
    if pre.len() < 6 || post.len() < 2 {
        return None;
    }
    let root = unescape_mount_path(pre[3]);
    let mountpoint = unescape_mount_path(pre[4]);
    let mut options = pre[5].to_string();
    let fstype = post[0].to_string();
    let source = unescape_mount_path(post[1]);
    let super_opts = post.get(2).copied().unwrap_or("");
    // A subvolume mount shows the subvolume itself as its root. A bind mount
    // of something inside it shows `<subvol>/<path>` with the same `subvol=`
    // option, so only an exact match is a plain subvolume mount (a prefix
    // test also let `/@home` pass for `subvol=/@`).
    let btrfs_subvol = fstype == "btrfs"
        && super_opts
            .split(',')
            .any(|o| o.strip_prefix("subvol=") == Some(root.as_str()));
    let is_bind = root != "/" && !btrfs_subvol;
    let device = if is_bind {
        options.push_str(",bind");
        root
    } else {
        source
    };
    Some(MountEntry {
        device,
        mountpoint,
        fstype,
        options,
    })
}

// ── Analysis ──────────────────────────────────────────────────────────────────

/// Classify a single mount entry and return a finding if it is suspicious.
pub fn classify_mount(entry: &MountEntry) -> Option<(Severity, String)> {
    // 1. bind mount: device is a path, options contain "bind", and source ≠ target
    //    where either touches a system path.
    let is_bind = entry.options.split(',').any(|o| o.trim() == "bind") || entry.fstype == "bind";

    if is_bind && entry.device != entry.mountpoint {
        let src_system = is_system_path(&entry.device);
        let dst_system = is_system_path(&entry.mountpoint);
        if src_system || dst_system {
            return Some((
                Severity::Critical,
                format!(
                    "bind mount shadowing system path: {} → {} (options: {})",
                    entry.device, entry.mountpoint, entry.options
                ),
            ));
        }
    }

    // 2. overlay filesystem — can hide lower-layer modifications.
    if entry.fstype == "overlay" || entry.fstype == "overlayfs" {
        return Some((
            Severity::High,
            format!(
                "OverlayFS mount at {} (device: {}, options: {})",
                entry.mountpoint, entry.device, entry.options
            ),
        ));
    }

    // 3. tmpfs over a system path.
    if entry.fstype == "tmpfs" && is_system_path(&entry.mountpoint) {
        return Some((
            Severity::Critical,
            format!(
                "tmpfs mounted over system path {} — real files are hidden",
                entry.mountpoint
            ),
        ));
    }

    // 4. Unusual device (not a known pseudo-fs or block device).
    if !is_known_device(&entry.device) && entry.device.starts_with('/') {
        // A path-based device that is NOT a bind mount is unusual (e.g. a
        // foreign image or loop-backed path the kernel didn't normalise).
        if !is_bind {
            return Some((
                Severity::Medium,
                format!(
                    "mount from unusual device {:?} at {} (type: {})",
                    entry.device, entry.mountpoint, entry.fstype
                ),
            ));
        }
    }

    None
}

// ── Entry point ───────────────────────────────────────────────────────────────

/// Scan `/proc/mounts` for suspicious bind mounts, overlay mounts, and
/// tmpfs mounts over system paths.
pub fn run(ctx: &DefenderContext) -> Result {
    let mountinfo = match std::fs::read_to_string("/proc/self/mountinfo") {
        Ok(c) => c,
        Err(e) => {
            ctx.log_msg(&format!(
                "[-] bind_mounts: could not read /proc/self/mountinfo: {}",
                e
            ));
            return Ok(());
        }
    };

    for line in mountinfo.lines() {
        let Some(entry) = parse_mountinfo_line(line) else {
            continue;
        };
        let Some((severity, description)) = classify_mount(&entry) else {
            continue;
        };

        let finding = Finding::new(
            severity,
            "bind_mounts",
            description.clone(),
            format!("Suspicious mount detected.\n  mountinfo: {}", line),
        )
        .with_path(std::path::PathBuf::from(&entry.mountpoint))
        .with_context("mountinfo", line.to_string())
        .with_verdict(
            Verdict::Investigate,
            format!(
                "Inspect this mount manually with `findmnt {}` and `lsof +D {}`. \
                Do NOT unmount without confirming it will not break a running service.",
                entry.mountpoint, entry.mountpoint
            ),
        );

        ctx.emit(finding);
    }

    Ok(())
}

// ── Tests ─────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    // ── parse_mount_line ──────────────────────────────────────────────────────

    #[test]
    fn parse_valid_line() {
        let entry =
            parse_mount_line("sysfs /sys sysfs rw,nosuid,nodev,noexec,relatime 0 0").unwrap();
        assert_eq!(entry.device, "sysfs");
        assert_eq!(entry.mountpoint, "/sys");
        assert_eq!(entry.fstype, "sysfs");
    }

    #[test]
    fn parse_blank_line_returns_none() {
        assert!(parse_mount_line("").is_none());
        assert!(parse_mount_line("   ").is_none());
    }

    #[test]
    fn parse_comment_line_returns_none() {
        assert!(parse_mount_line("# this is a comment").is_none());
    }

    #[test]
    fn parse_options_field() {
        let entry = parse_mount_line("/dev/sda1 / ext4 rw,relatime,errors=remount-ro 0 1").unwrap();
        assert_eq!(entry.options, "rw,relatime,errors=remount-ro");
    }

    // ── classify_mount: bind detection ───────────────────────────────────────

    #[test]
    fn bind_mount_over_etc_is_critical() {
        let entry = MountEntry {
            device: "/tmp/fake_etc".to_string(),
            mountpoint: "/etc".to_string(),
            fstype: "none".to_string(),
            options: "rw,bind".to_string(),
        };
        let result = classify_mount(&entry);
        assert!(result.is_some());
        let (sev, _) = result.unwrap();
        assert_eq!(sev, Severity::Critical);
    }

    #[test]
    fn bind_mount_over_etc_passwd_is_critical() {
        let entry = MountEntry {
            device: "/tmp/fake_passwd".to_string(),
            mountpoint: "/etc/passwd".to_string(),
            fstype: "none".to_string(),
            options: "bind".to_string(),
        };
        let (sev, msg) = classify_mount(&entry).unwrap();
        assert_eq!(sev, Severity::Critical);
        assert!(msg.contains("bind mount shadowing system path"));
    }

    #[test]
    fn bind_mount_non_system_is_clean() {
        let entry = MountEntry {
            device: "/data/backup".to_string(),
            mountpoint: "/mnt/backup".to_string(),
            fstype: "none".to_string(),
            options: "rw,bind".to_string(),
        };
        // Neither source nor target is a system path.
        assert!(classify_mount(&entry).is_none());
    }

    // ── classify_mount: overlay detection ────────────────────────────────────

    #[test]
    fn overlay_mount_is_high() {
        let entry = MountEntry {
            device:     "overlay".to_string(),
            mountpoint: "/var/lib/docker/overlay2/abc/merged".to_string(),
            fstype:     "overlay".to_string(),
            options:    "rw,lowerdir=/var/lib/docker/overlay2/abc/lower,upperdir=/var/lib/docker/overlay2/abc/upper".to_string(),
        };
        let (sev, _) = classify_mount(&entry).unwrap();
        assert_eq!(sev, Severity::High);
    }

    // ── classify_mount: tmpfs over system path ────────────────────────────────

    #[test]
    fn tmpfs_over_etc_is_critical() {
        let entry = MountEntry {
            device: "tmpfs".to_string(),
            mountpoint: "/etc".to_string(),
            fstype: "tmpfs".to_string(),
            options: "rw".to_string(),
        };
        let (sev, msg) = classify_mount(&entry).unwrap();
        assert_eq!(sev, Severity::Critical);
        assert!(msg.contains("tmpfs mounted over system path"));
    }

    #[test]
    fn tmpfs_over_usr_is_critical() {
        let entry = MountEntry {
            device: "tmpfs".to_string(),
            mountpoint: "/usr/bin".to_string(),
            fstype: "tmpfs".to_string(),
            options: "rw,noexec".to_string(),
        };
        let (sev, _) = classify_mount(&entry).unwrap();
        assert_eq!(sev, Severity::Critical);
    }

    #[test]
    fn tmpfs_over_tmp_is_clean() {
        // tmpfs on /tmp is completely normal.
        let entry = MountEntry {
            device: "tmpfs".to_string(),
            mountpoint: "/tmp".to_string(),
            fstype: "tmpfs".to_string(),
            options: "rw,nosuid,nodev".to_string(),
        };
        assert!(classify_mount(&entry).is_none());
    }

    // ── mountinfo ─────────────────────────────────────────────────────────────

    #[test]
    fn bind_mount_over_passwd_is_seen_in_mountinfo() {
        let line = "512 29 253:0 /tmp/fake_passwd /etc/passwd rw,relatime shared:1 - ext4 /dev/mapper/rl-root rw";
        let e = parse_mountinfo_line(line).unwrap();
        assert!(e.options.contains("bind"));
        assert_eq!(e.device, "/tmp/fake_passwd");
        let (sev, _) = classify_mount(&e).unwrap();
        assert_eq!(sev, Severity::Critical);
    }

    #[test]
    fn ordinary_and_btrfs_subvolume_mounts_are_not_binds() {
        let root = "29 1 253:0 / / rw,relatime shared:1 - xfs /dev/mapper/rl-root rw";
        assert!(!parse_mountinfo_line(root).unwrap().options.contains("bind"));
        let btrfs = "30 1 0:31 /root / rw shared:1 - btrfs /dev/sda2 rw,subvol=/root";
        let e = parse_mountinfo_line(btrfs).unwrap();
        assert!(!e.options.contains("bind"));
        assert!(classify_mount(&e).is_none());
    }

    #[test]
    fn btrfs_bind_mounts_inside_a_subvolume_are_still_binds() {
        // `mount --bind /tmp/fake_passwd /etc/passwd` on root-on-btrfs.
        let shadow = "40 30 0:31 /root/tmp/fake_passwd /etc/passwd rw shared:1 - btrfs /dev/sda2 rw,subvol=/root";
        let e = parse_mountinfo_line(shadow).unwrap();
        assert!(e.options.contains("bind"));
        assert_eq!(e.device, "/root/tmp/fake_passwd");
        // `/@home` is its own subvolume, not a path inside `/@`.
        let other = "41 30 0:31 /@home /home rw - btrfs /dev/sda2 rw,subvol=/@";
        assert!(
            parse_mountinfo_line(other)
                .unwrap()
                .options
                .contains("bind")
        );
    }

    #[test]
    fn escaped_spaces_in_paths_are_decoded() {
        assert_eq!(unescape_mount_path("/mnt/my\\040disk"), "/mnt/my disk");
    }

    // ── is_system_path ────────────────────────────────────────────────────────

    #[test]
    fn system_path_exact_matches() {
        assert!(is_system_path("/etc"));
        assert!(is_system_path("/bin"));
        assert!(is_system_path("/usr"));
    }

    #[test]
    fn system_path_prefix_matches() {
        assert!(is_system_path("/etc/passwd"));
        assert!(is_system_path("/usr/bin/ls"));
        assert!(is_system_path("/lib64/ld-linux.so.2"));
    }

    #[test]
    fn non_system_paths() {
        assert!(!is_system_path("/tmp"));
        assert!(!is_system_path("/home/user"));
        assert!(!is_system_path("/var/www"));
        assert!(!is_system_path("/mnt/data"));
    }
}
