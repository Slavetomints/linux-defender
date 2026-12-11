//! Attacker tool detection.
//!
//! Primary signal is behavioral, not name-based: an unpackaged compiled
//! executable staged in a volatile/world-writable directory is flagged by its
//! LOCATION, so renamed tooling (e.g. `chisel` -> `kworkerd`) is still caught.
//! The known-tool name list is only a fast-path enrichment on top of that, not
//! the thing coverage depends on. Also covers executables in hidden home dirs
//! and double-extension files.

use std::os::unix::fs::PermissionsExt;
use walkdir::WalkDir;

use crate::core::pkg::{PkgManager, detect_package_manager, is_package_owned};
use crate::core::scan::suspicious_matches;
use crate::core::{DefenderContext, Finding, Result, Severity, Verdict};

/// Directories where a compiled executable is *always* out of place: world-writable
/// or volatile tmpfs/spool locations no package ever installs an ELF binary into.
const VOLATILE_DIRS: &[&str] = &["/tmp", "/dev/shm", "/var/tmp", "/run/shm", "/run"];

/// True if `path` lives under a volatile/world-writable directory where no
/// legitimate compiled executable should ever reside.
fn is_volatile_path(path: &std::path::Path) -> bool {
    let p = path.to_string_lossy();
    VOLATILE_DIRS
        .iter()
        .any(|d| p.starts_with(&format!("{}/", d)))
}

/// Filenames (or substrings) that indicate attacker tooling.
const KNOWN_TOOL_NAMES: &[&str] = &[
    "nc",
    "ncat",
    "netcat",
    "socat",
    "chisel",
    "pspy",
    "pspy32",
    "pspy64",
    "ligolo",
    "ligolo-ng",
    "frp",
    "frps",
    "frpc",
    "fscan",
    "nmap",
    "masscan",
    "mimikatz",
    "meterpreter",
    "msf",
    "msfvenom",
    "cobalt",
    "sliver",
    "havoc",
    "mythic",
    "empire",
    "sqlmap",
    "hydra",
    "john",
    "hashcat",
    "proxychains",
    "revsocks",
    "stowaway",
    "goproxy",
    "ngrok",
    "bore",
    "rathole",
];

/// The known tool `fname` is, if any: the part of the name before the first
/// `-`, `_` or `.` must equal a tool name (`pspy64-linux`, `chisel_1.9.1`,
/// `nc.traditional`). A substring test made `nc` match `sync`,
/// `libncurses.list` and `launcher-script.sh`.
fn known_tool_match(fname: &str) -> Option<&'static str> {
    let lower = fname.to_lowercase();
    let head = lower.split(['-', '_', '.']).next().unwrap_or(&lower);
    KNOWN_TOOL_NAMES.iter().copied().find(|t| *t == head)
}

/// First bytes of a file (enough for magic numbers and a shebang).
fn read_head(path: &std::path::Path, n: u64) -> Option<Vec<u8>> {
    use std::io::Read;
    let mut out = Vec::new();
    crate::core::scan::open_nonblocking(path)
        .ok()
        .filter(|(_, m)| m.is_file())
        .map(|(f, _)| f)?
        .take(n)
        .read_to_end(&mut out)
        .ok()?;
    Some(out)
}

/// Package/runtime stores full of legitimately unpackaged binaries
/// (flatpak, snap, container layers). Not a place to judge files one by one.
fn is_content_store(path: &std::path::Path) -> bool {
    [
        "/var/lib/flatpak",
        "/var/lib/snapd",
        "/var/lib/docker",
        "/var/lib/containers",
        "/var/lib/containerd",
    ]
    .iter()
    .any(|d| path.starts_with(d))
}

/// The first `depth` components of `path` (`/var/lib/foo/x/y` → `/var/lib/foo`).
fn group_dir(path: &std::path::Path, depth: usize) -> std::path::PathBuf {
    path.components().take(depth + 1).collect()
}

/// One finding per directory: count plus the first few paths. Returns the
/// number of findings emitted.
fn emit_grouped(
    ctx: &DefenderContext,
    grouped: &std::collections::BTreeMap<std::path::PathBuf, Vec<std::path::PathBuf>>,
    what: &str,
    advice: &str,
) -> u32 {
    let mut n = 0;
    for (dir, paths) in grouped {
        n += 1;
        let sample: Vec<String> = paths
            .iter()
            .take(15)
            .map(|p| p.display().to_string())
            .collect();
        ctx.emit(
            Finding::new(
                Severity::Medium,
                "attacker_tools",
                format!("{} {} under {}", paths.len(), what, dir.display()),
                format!(
                    "{}{}",
                    sample.join("\n"),
                    if paths.len() > sample.len() {
                        format!("\n... and {} more", paths.len() - sample.len())
                    } else {
                        String::new()
                    }
                ),
            )
            .with_path(dir.clone())
            .with_context("count", paths.len().to_string())
            .with_verdict(Verdict::Investigate, advice.to_string()),
        );
    }
    n
}

/// Directories scanned for known tool names.
const TOOL_SCAN_DIRS: &[&str] = &[
    "/tmp", "/dev/shm", "/var/tmp", "/run/shm", "/opt", "/var/lib",
];

/// Hidden subdirectories under a home dir that may hide executables.
const HIDDEN_HOME_DIRS: &[&str] = &[".local/bin", ".config", ".cache", ".local/lib"];

/// Double-extension combinations that are clearly attacker staging.
const DOUBLE_EXTENSIONS: &[&str] = &[
    ".sh.sh", ".py.py", ".pl.pl", ".rb.rb", ".php.php", ".sh.py", ".sh.pl", ".sh.rb", ".py.sh",
    ".tar.sh", ".gz.sh", ".zip.sh", ".jpg.sh", ".png.sh", ".pdf.sh",
];

/// Archive-like second-to-last extensions that become suspicious when paired
/// with an executable last extension.
const ARCHIVE_EXTS: &[&str] = &[".tar", ".gz", ".zip", ".bz2"];

/// Executable last-extensions that complete a suspicious double-extension.
const EXEC_EXTS: &[&str] = &[".sh", ".py", ".pl", ".rb", ".exe", ".elf"];

/// Directories scanned for double-extension files.
const DOUBLE_EXT_SCAN_DIRS: &[&str] = &[
    "/tmp", "/dev/shm", "/var/tmp", "/run/shm", "/home", "/var/www", "/opt",
];

/// Scan for known attacker tools and suspicious executables on the host.
pub fn run(ctx: &DefenderContext) -> Result {
    scan_known_tools(ctx);
    scan_hidden_home_executables(ctx);
    scan_double_extensions(ctx);
    Ok(())
}

// ─── Check 1: known tool names in temp dirs ───────────────────────────────────

/// Check temp directories for executables matching known attacker tool names.
fn scan_known_tools(ctx: &DefenderContext) {
    ctx.log_msg("[+] Scanning temp dirs for staged attacker tools...");
    let mut count = 0u32;
    let mut grouped: std::collections::BTreeMap<std::path::PathBuf, Vec<std::path::PathBuf>> =
        Default::default();
    // Used to tell vendor binaries (e.g. Splunk under /opt) from dropped tooling.
    let pm = detect_package_manager();

    // Also include per-user hidden dirs
    let mut dirs: Vec<String> = TOOL_SCAN_DIRS.iter().map(|s| s.to_string()).collect();
    if let Ok(contents) = std::fs::read_to_string("/etc/passwd") {
        for line in contents.lines() {
            let fields: Vec<&str> = line.split(':').collect();
            if fields.len() < 6 {
                continue;
            }
            let home = fields[5];
            dirs.push(format!("{}/.local/bin", home));
            dirs.push(format!("{}/.cache", home));
            dirs.push(format!("{}/.config", home));
        }
    }

    for dir in &dirs {
        for entry in WalkDir::new(dir)
            .follow_links(false)
            .into_iter()
            // Never descend into flatpak/snap/container stores.
            .filter_entry(|e| !is_content_store(e.path()))
            .flatten()
        {
            let path = entry.path();
            if !path.is_file() {
                continue;
            }
            let fname = path
                .file_name()
                .map(|n| n.to_string_lossy().to_lowercase())
                .unwrap_or_default();

            // A name match only counts for something that can run: an ELF
            // or an executable file. A `nmap.txt` note is not a tool.
            let Ok(meta) = path.metadata() else { continue };
            let executable = meta.permissions().mode() & 0o111 != 0;
            let head = read_head(path, 512).unwrap_or_default();
            let runnable = executable || head.starts_with(b"\x7fELF");
            let matched = known_tool_match(&fname).filter(|_| runnable);
            if let Some(tool) = matched {
                ctx.log_msg(&format!(
                    "[!] Known attacker tool found: {}",
                    path.display()
                ));
                ctx.log_evidence_file(path);
                count += 1;
                ctx.emit(
                    Finding::new(
                        Severity::Critical,
                        "attacker_tools",
                        format!("Known attacker tool '{}' found: {}", tool, path.display()),
                        format!(
                            "path: {}\nmatched tool: {}\nfilename: {}",
                            path.display(),
                            tool,
                            fname
                        ),
                    )
                    .with_path(path.to_path_buf())
                    .with_context("path", path.display().to_string())
                    .with_context("matched tool", tool.to_string())
                    .with_context("filename", fname.to_string())
                    .with_verdict(
                        Verdict::Remove,
                        format!(
                            "Known attacker tool '{}' found in staging directory. \
                             This is almost certainly red team tooling. Remove the file \
                             and investigate what process placed it here.",
                            tool
                        ),
                    ),
                );
            } else {
                // Behavioral pass: for executable scripts that don't match a known name,
                // check the filename and content for suspicious patterns.
                // Skip compiled binaries (ELF magic 0x7f 'E' 'L' 'F') -- their string
                // tables would produce false positives from embedded library names.
                if !executable {
                    continue;
                }
                let raw = head;
                if raw.starts_with(b"\x7fELF") {
                    // A compiled executable in a staging dir is a TTP on its own: no
                    // legit reason for an ELF to sit in a world-writable/volatile dir,
                    // and renamed tooling (chisel -> kworkerd) evades the name list.
                    // Content scanning is useless on a binary, so judge by LOCATION:
                    //  - volatile dir (/tmp, /dev/shm, ...): always suspicious
                    //  - semi-persistent (/opt, /var/lib, ~/.cache): only if unpackaged
                    let path_str = path.to_string_lossy().to_string();
                    let volatile = is_volatile_path(path);
                    if !volatile && is_content_store(path) {
                        continue;
                    }
                    if !volatile {
                        // Outside /tmp an unpackaged binary is often a vendor
                        // app (/opt/splunk, ~/.cache tools). Grouped per
                        // directory below so 5000 flatpak files do not bury
                        // the one implant.
                        if pm == PkgManager::Unknown || !is_package_owned(&path_str, pm) {
                            grouped
                                .entry(group_dir(path, 3))
                                .or_default()
                                .push(path.to_path_buf());
                        }
                        continue;
                    }
                    let packaged =
                        !volatile && pm != PkgManager::Unknown && is_package_owned(&path_str, pm);
                    if packaged {
                        continue; // vendor binary (e.g. Splunk), legitimately installed
                    }
                    let severity = if volatile {
                        Severity::Critical
                    } else {
                        Severity::High
                    };
                    count += 1;
                    ctx.log_evidence_file(path);
                    ctx.emit(
                        Finding::new(
                            severity,
                            "attacker_tools",
                            format!(
                                "Unpackaged executable binary staged in {}: {}",
                                if volatile { "volatile dir" } else { "non-standard dir" },
                                path.display()
                            ),
                            format!(
                                "path: {}\ntype: ELF executable\nvolatile_dir: {}\npackage_owned: {}\n\
                                 reason: compiled executables do not belong in staging/volatile \
                                 directories; renamed red-team tooling is caught here by location, \
                                 not by filename",
                                path.display(),
                                volatile,
                                !volatile && is_package_owned(&path_str, pm),
                            ),
                        )
                        .with_path(path.to_path_buf())
                        .with_context("path", path_str)
                        .with_context("type", "ELF executable")
                        .with_verdict(
                            Verdict::Investigate,
                            "An executable binary is staged outside the package-managed tree. \
                             Identify the process that dropped it (check parent, mtime, open FDs) \
                             and remove it if it is not a known-good local build.".to_string(),
                        ),
                    );
                    continue;
                }
                let snippet = String::from_utf8_lossy(&raw[..raw.len().min(512)]).into_owned();
                let hits: Vec<&'static str> = suspicious_matches(&fname)
                    .into_iter()
                    .chain(suspicious_matches(&snippet))
                    .collect::<std::collections::BTreeSet<_>>()
                    .into_iter()
                    .collect();
                if !hits.is_empty() {
                    count += 1;
                    ctx.log_evidence_file(path);
                    ctx.emit(
                        Finding::new(
                            Severity::High,
                            "attacker_tools",
                            format!("Suspicious executable in staging dir: {}", path.display()),
                            format!(
                                "path: {}\npatterns: {}\nfilename: {}",
                                path.display(),
                                hits.join(", "),
                                fname,
                            ),
                        )
                        .with_path(path.to_path_buf())
                        .with_context("patterns", hits.join(", "))
                        .with_verdict(
                            Verdict::Investigate,
                            format!(
                                "Executable in staging directory matches behavioral patterns [{}]. \
                                 Inspect and remove if malicious.",
                                hits.join(", ")
                            ),
                        ),
                    );
                }
            }
        }
    }

    count += emit_grouped(
        ctx,
        &grouped,
        "unpackaged executable(s)",
        "Unpackaged ELF executables outside the package-managed tree. Usually a vendor \
         app; occasionally renamed tooling. Check the newest ones (ls -lt) and anything \
         you do not recognise.",
    );
    ctx.log_msg(&format!("[✓] Known-tool scan: {} hit(s)", count));
}

// ─── Check 2: executables in hidden home directories ─────────────────────────

/// Check hidden directories under `/home` and `/root` for executable files.
fn scan_hidden_home_executables(ctx: &DefenderContext) {
    ctx.log_msg("[+] Scanning hidden home directories for executables...");
    let mut count = 0u32;
    let mut hidden: std::collections::BTreeMap<std::path::PathBuf, Vec<std::path::PathBuf>> =
        Default::default();

    let home_dirs: Vec<String> = parse_home_dirs_from_passwd();

    for home in &home_dirs {
        for subdir in HIDDEN_HOME_DIRS {
            let target = std::path::PathBuf::from(home).join(subdir);
            if !target.exists() {
                continue;
            }

            for entry in WalkDir::new(&target)
                .follow_links(false)
                .into_iter()
                .flatten()
            {
                let path = entry.path();
                if !path.is_file() {
                    continue;
                }
                let Ok(meta) = path.metadata() else { continue };
                if meta.permissions().mode() & 0o111 == 0 {
                    continue;
                }
                // Group by home/subdir/<next dir> (one finding per tool dir).
                let depth = std::path::Path::new(home).components().count() + 1;
                hidden
                    .entry(group_dir(path, depth))
                    .or_default()
                    .push(path.to_path_buf());
            }
        }
    }
    count += emit_grouped(
        ctx,
        &hidden,
        "executable(s) in a hidden home directory",
        "Tools installed per user (pip --user, npm, language servers) live here, and so do \
         dropped implants. Check anything recent or unfamiliar.",
    );

    ctx.log_msg(&format!("[✓] Hidden home exec scan: {} hit(s)", count));
}

/// Read `/etc/passwd` and return the home directory path for every account.
fn parse_home_dirs_from_passwd() -> Vec<String> {
    let Ok(contents) = std::fs::read_to_string("/etc/passwd") else {
        return vec![];
    };
    contents
        .lines()
        .filter_map(|line| {
            let fields: Vec<&str> = line.split(':').collect();
            if fields.len() >= 6 {
                Some(fields[5].to_string())
            } else {
                None
            }
        })
        .filter(|h| !h.is_empty() && h != "/")
        .collect()
}

// ─── Check 3: double-extension files ─────────────────────────────────────────

/// Scan writable directories for files with misleading double extensions (e.g. `payload.sh.pdf`).
fn scan_double_extensions(ctx: &DefenderContext) {
    ctx.log_msg("[+] Scanning for double-extension files...");
    let mut count = 0u32;

    for dir in DOUBLE_EXT_SCAN_DIRS {
        for entry in WalkDir::new(dir).follow_links(false).into_iter().flatten() {
            let path = entry.path();
            if !path.is_file() {
                continue;
            }
            let fname = match path.file_name() {
                Some(n) => n.to_string_lossy().to_lowercase(),
                None => continue,
            };

            if !fname.contains('.') {
                continue;
            }

            let reason = classify_double_ext(&fname);
            if let Some(reason) = reason {
                count += 1;
                ctx.emit(
                    Finding::new(
                        Severity::High,
                        "attacker_tools",
                        format!("Double-extension file: {}", path.display()),
                        format!(
                            "path: {}\nfilename: {}\nreason: {}",
                            path.display(),
                            fname,
                            reason
                        ),
                    )
                    .with_path(path.to_path_buf())
                    .with_context("path", path.display().to_string())
                    .with_context("filename", fname.to_string())
                    .with_context("reason", reason.to_string())
                    .with_verdict(
                        Verdict::Investigate,
                        format!(
                            "File '{}' has a double extension that suggests disguised \
                             attacker staging. Archive+exec combos are a common way to \
                             trick users or bypass naive extension checks. Inspect the \
                             file contents and remove if malicious.",
                            path.display()
                        ),
                    ),
                );
            }
        }
    }

    ctx.log_msg(&format!("[✓] Double-extension scan: {} hit(s)", count));
}

/// Returns Some(reason) if the filename matches a suspicious double-extension pattern.
fn classify_double_ext(fname: &str) -> Option<&'static str> {
    // Explicit known-bad combos first
    for &combo in DOUBLE_EXTENSIONS {
        if fname.ends_with(combo) {
            return Some("known double-extension combo");
        }
    }

    // Archive + exec combo: find the last two dot-separated extensions
    let parts: Vec<&str> = fname.rsplitn(3, '.').collect();
    // rsplitn gives: [last_ext, second_to_last_ext, rest...]
    if parts.len() >= 2 {
        let last = format!(".{}", parts[0]);
        let second_last = format!(".{}", parts[1]);
        if ARCHIVE_EXTS.contains(&second_last.as_str()) && EXEC_EXTS.contains(&last.as_str()) {
            return Some("archive+exec extension combo");
        }
    }

    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tool_name_exact_match() {
        assert_eq!(known_tool_match("nmap"), Some("nmap"));
        assert_eq!(known_tool_match("chisel_1.9.1_linux_amd64"), Some("chisel"));
        assert_eq!(known_tool_match("nc.traditional"), Some("nc"));
    }

    #[test]
    fn substrings_of_ordinary_names_do_not_match() {
        for n in [
            "sync",
            "libncurses.list",
            "launcher-script.sh",
            "function.php",
            "frpc_notes",
        ] {
            assert_ne!(known_tool_match(n), Some("nc"), "{n}");
        }
        assert_eq!(known_tool_match("sync"), None);
        assert_eq!(known_tool_match("libncurses.list"), None);
    }

    #[test]
    fn tool_name_case_insensitive_partial() {
        // e.g. "PSPY64-linux" should match "pspy64"
        assert_eq!(known_tool_match("PSPY64-linux"), Some("pspy64"));
    }

    #[test]
    fn volatile_path_classification() {
        use std::path::Path;
        assert!(is_volatile_path(Path::new("/tmp/kworkerd")));
        assert!(is_volatile_path(Path::new("/dev/shm/.x")));
        assert!(is_volatile_path(Path::new("/var/tmp/implant")));
        // Not volatile: judged by package ownership instead.
        assert!(!is_volatile_path(Path::new("/opt/splunk/bin/splunk")));
        assert!(!is_volatile_path(Path::new("/var/lib/foo/bar")));
        // Must not match a dir that merely shares a prefix.
        assert!(!is_volatile_path(Path::new("/tmpfoo/bar")));
    }

    #[test]
    fn tool_name_no_false_positive() {
        // "script.sh" should not match any tool name
        assert!(known_tool_match("script.sh").is_none());
    }

    #[test]
    fn double_ext_known_combos() {
        assert!(classify_double_ext("payload.sh.sh").is_some());
        assert!(classify_double_ext("exploit.tar.sh").is_some());
        assert!(classify_double_ext("image.png.sh").is_some());
        assert!(classify_double_ext("script.py.py").is_some());
    }

    #[test]
    fn double_ext_archive_exec_combo() {
        // .gz + .py = archive+exec
        assert!(classify_double_ext("data.gz.py").is_some());
        // .zip + .sh = archive+exec
        assert!(classify_double_ext("payload.zip.sh").is_some());
    }

    #[test]
    fn double_ext_no_false_positive() {
        assert!(classify_double_ext("backup.tar.gz").is_none());
        assert!(classify_double_ext("archive.tar.bz2").is_none());
        assert!(classify_double_ext("script.sh").is_none());
        assert!(classify_double_ext("file.txt").is_none());
    }

    #[test]
    fn memfd_path_detection() {
        let path = "/memfd:kworker (deleted)";
        let is_memfd = path.starts_with("/memfd:");
        assert!(is_memfd);
    }

    #[test]
    fn deleted_temp_path_detection() {
        let path = "/tmp/payload (deleted)";
        let is_deleted_temp = path.ends_with(" (deleted)")
            && (path.contains("/tmp/")
                || path.contains("/dev/shm/")
                || path.contains("/var/tmp/")
                || path.contains("/run/shm/"));
        assert!(is_deleted_temp);
    }

    #[test]
    fn non_temp_deleted_not_flagged() {
        let path = "/usr/bin/legit (deleted)";
        let is_deleted_temp = path.ends_with(" (deleted)")
            && (path.contains("/tmp/")
                || path.contains("/dev/shm/")
                || path.contains("/var/tmp/")
                || path.contains("/run/shm/"));
        assert!(!is_deleted_temp);
    }

    #[test]
    fn parse_home_dirs_extracts_field5() {
        let passwd = "root:x:0:0:root:/root:/bin/bash\n\
                      www-data:x:33:33::/var/www:/usr/sbin/nologin\n\
                      user1:x:1000:1000::/home/user1:/bin/bash\n";
        let homes: Vec<String> = passwd
            .lines()
            .filter_map(|line| {
                let fields: Vec<&str> = line.split(':').collect();
                if fields.len() >= 6 {
                    Some(fields[5].to_string())
                } else {
                    None
                }
            })
            .filter(|h| !h.is_empty() && h != "/")
            .collect();
        assert!(homes.contains(&"/root".to_string()));
        assert!(homes.contains(&"/var/www".to_string()));
        assert!(homes.contains(&"/home/user1".to_string()));
    }

    #[test]
    fn parse_home_dirs_skips_short_lines() {
        let passwd = "bad_line_no_colons\n\
                      user:x:1000:1000::/home/user:/bin/bash\n";
        let homes: Vec<String> = passwd
            .lines()
            .filter_map(|line| {
                let fields: Vec<&str> = line.split(':').collect();
                if fields.len() >= 6 {
                    Some(fields[5].to_string())
                } else {
                    None
                }
            })
            .filter(|h| !h.is_empty() && h != "/")
            .collect();
        assert_eq!(homes, vec!["/home/user"]);
    }

    #[test]
    fn classify_double_ext_empty_string() {
        assert!(classify_double_ext("").is_none());
    }

    #[test]
    fn classify_double_ext_single_ext() {
        assert!(classify_double_ext("file.txt").is_none());
        assert!(classify_double_ext("file.sh").is_none());
    }

    #[test]
    fn classify_double_ext_no_ext() {
        assert!(classify_double_ext("Makefile").is_none());
    }

    #[test]
    fn all_known_tool_names_nonempty() {
        for name in KNOWN_TOOL_NAMES {
            assert!(!name.is_empty(), "empty tool name in list");
        }
    }

    #[test]
    fn chisel_detected_as_tool() {
        let fname = "chisel_linux_amd64";
        assert!(KNOWN_TOOL_NAMES.iter().any(|&t| fname.contains(t)));
    }

    #[test]
    fn bash_not_detected_as_tool() {
        let fname = "bash";
        assert!(!KNOWN_TOOL_NAMES.iter().any(|&t| fname.contains(t)));
    }
}
