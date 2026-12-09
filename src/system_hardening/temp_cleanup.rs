//! Empty the directories droppers and staged payloads live in.
//!
//! `/tmp`, `/var/tmp`, `/dev/shm`, `/var/crash` and `/root/.cache` are
//! where an attacker stages tools, because anyone can write there. Entries
//! are quarantined, not deleted, so they remain available as evidence.
//!
//! Kept, so running services and the operator's own session keep working:
//!
//! - anything a process has open or mapped (POSIX shared memory and
//!   semaphores in `/dev/shm` live this way);
//! - Unix sockets, whose listeners hold them by inode rather than by path;
//! - `systemd-private-*` service sandboxes, the X11/ICE socket directories,
//!   `tmux-*`/`screen` and `ssh-*` agent directories, and package-tool
//!   scratch (`dpkg*`, `apt*`, `mkinitramfs*`, `needrestart*`).
//!
//! One explicit yes per directory, showing what would go. Without root or a
//! terminal (the TUI), the counts are reported.

use std::collections::HashSet;
use std::os::unix::fs::FileTypeExt;
use std::path::{Path, PathBuf};

use crate::core::{
    Action, DefenderContext, Finding, Result, Severity, Verdict, prompt_yes, require_root,
};

/// Directories emptied.
const TEMP_DIRS: &[&str] = &["/tmp", "/var/tmp", "/dev/shm", "/var/crash"];
/// Root's cache, removed as a whole.
const ROOT_CACHE: &str = "/root/.cache";
/// Name prefixes kept in every directory.
const KEEP_PREFIXES: &[&str] = &[
    "systemd-private-",
    ".X11-unix",
    ".ICE-unix",
    ".XIM-unix",
    ".font-unix",
    ".Test-unix",
    "tmux-",
    "screen",
    "ssh-",
    "mkinitramfs",
    "dpkg",
    "apt",
    "needrestart",
];

/// Quarantine temp entries, one explicit yes per directory.
pub fn run(ctx: &DefenderContext) -> Result {
    let can_change = ctx.interactive() && require_root().is_ok();
    if ctx.interactive() && !can_change {
        println!("[!] Not running as root — temp contents are listed, not removed.");
    }
    let mut dirs: Vec<(PathBuf, Vec<PathBuf>)> = Vec::new();
    for dir in TEMP_DIRS {
        let in_use = open_entries(dir);
        let doomed = removable(Path::new(dir), &in_use);
        if !doomed.is_empty() {
            dirs.push((PathBuf::from(dir), doomed));
        }
    }
    if Path::new(ROOT_CACHE).is_dir() {
        dirs.push((PathBuf::from(ROOT_CACHE), vec![PathBuf::from(ROOT_CACHE)]));
    }
    if dirs.is_empty() {
        ctx.log_msg("[✓] Temp directories hold nothing to remove");
        return Ok(());
    }

    for (dir, doomed) in dirs {
        let sample: Vec<String> = doomed
            .iter()
            .take(10)
            .map(|p| p.display().to_string())
            .collect();
        let approved = can_change
            && prompt_yes(&format!(
                "[?] Quarantine {} entr{} in {}?\n    {}{}\n    (y/N)",
                doomed.len(),
                if doomed.len() == 1 { "y" } else { "ies" },
                dir.display(),
                sample.join("\n    "),
                if doomed.len() > 10 { "\n    ..." } else { "" }
            ))?;
        if approved {
            let gone = doomed.iter().filter(|p| ctx.remove_path_logged(p)).count();
            ctx.log_msg(&format!(
                "[+] Quarantined {gone} of {} entr(ies) from {}",
                doomed.len(),
                dir.display()
            ));
        } else {
            ctx.emit(
                Finding::new(
                    Severity::Info,
                    "temp_cleanup",
                    format!(
                        "{} holds {} removable entr(ies)",
                        dir.display(),
                        doomed.len()
                    ),
                    sample.join("\n"),
                )
                .with_path(dir.clone())
                .with_verdict(
                    Verdict::Investigate,
                    "Attackers stage tools in world-writable directories. Look through \
                     them, or quarantine them with --clean-temp.",
                )
                .with_action(Action::Manual(
                    "linux-defender system-hardening --clean-temp".into(),
                )),
            );
        }
    }
    Ok(())
}

/// Entries of `dir` to remove: not kept by name, not a socket, not in use.
fn removable(dir: &Path, in_use: &HashSet<String>) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = std::fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .filter(|e| {
            let name = e.file_name().to_string_lossy().into_owned();
            let socket = e.file_type().is_ok_and(|t| t.is_socket());
            !socket && !keep_name(&name) && !in_use.contains(&name)
        })
        .map(|e| e.path())
        .collect();
    out.sort();
    out
}

/// Whether an entry name is on the keep list.
pub fn keep_name(name: &str) -> bool {
    KEEP_PREFIXES.iter().any(|k| name.starts_with(k))
}

/// The first component under `dir` of `path`, if `path` is inside it. The
/// kernel's ` (deleted)` marker is ignored.
pub fn entry_under(dir: &str, path: &str) -> Option<String> {
    let path = path.strip_suffix(" (deleted)").unwrap_or(path);
    let rest = path.strip_prefix(dir)?.strip_prefix('/')?;
    let first = rest.split('/').next()?;
    (!first.is_empty()).then(|| first.to_string())
}

/// The path column of a `/proc/<pid>/maps` line, if any. The earlier
/// columns never contain `/`, and the path may contain spaces.
pub fn maps_path(line: &str) -> Option<&str> {
    line.find('/').map(|i| &line[i..])
}

/// Names of entries directly under `dir` that some process has open or
/// mapped.
fn open_entries(dir: &str) -> HashSet<String> {
    let mut used = HashSet::new();
    for proc_entry in std::fs::read_dir("/proc").into_iter().flatten().flatten() {
        if !proc_entry
            .file_name()
            .to_string_lossy()
            .bytes()
            .all(|b| b.is_ascii_digit())
        {
            continue;
        }
        let base = proc_entry.path();
        for fd in std::fs::read_dir(base.join("fd"))
            .into_iter()
            .flatten()
            .flatten()
        {
            if let Ok(target) = std::fs::read_link(fd.path())
                && let Some(name) = entry_under(dir, &target.to_string_lossy())
            {
                used.insert(name);
            }
        }
        let maps = std::fs::read_to_string(base.join("maps")).unwrap_or_default();
        used.extend(
            maps.lines()
                .filter_map(|l| maps_path(l).and_then(|m| entry_under(dir, m))),
        );
    }
    used
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entry_under_takes_the_first_component_and_ignores_deleted() {
        assert_eq!(
            entry_under("/dev/shm", "/dev/shm/sem.foo").as_deref(),
            Some("sem.foo")
        );
        assert_eq!(
            entry_under("/dev/shm", "/dev/shm/dir/inner").as_deref(),
            Some("dir")
        );
        assert_eq!(
            entry_under("/dev/shm", "/dev/shm/PostgreSQL.1 (deleted)").as_deref(),
            Some("PostgreSQL.1")
        );
        assert_eq!(entry_under("/dev/shm", "/dev/shmx/a"), None);
        assert_eq!(entry_under("/dev/shm", "/dev/shm/"), None);
    }

    #[test]
    fn maps_paths_keep_spaces() {
        let line = "7f00-7f01 r--s 00000000 00:1a 42   /dev/shm/my file";
        assert_eq!(maps_path(line), Some("/dev/shm/my file"));
        assert_eq!(maps_path("7f00-7f01 rw-p 00000000 00:00 0"), None);
    }

    #[test]
    fn session_and_package_entries_are_kept() {
        for n in [
            "systemd-private-abc-sshd",
            ".X11-unix",
            "tmux-1000",
            "ssh-XYZ",
            "apt-dpkg-install-1",
        ] {
            assert!(keep_name(n), "{n}");
        }
        for n in [".x", "kworker", "linpeas.sh"] {
            assert!(!keep_name(n), "{n}");
        }
    }

    #[test]
    fn sockets_and_in_use_entries_are_not_removable() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("payload"), "x").unwrap();
        std::fs::write(dir.path().join("shm.live"), "x").unwrap();
        std::fs::create_dir(dir.path().join("tmux-0")).unwrap();
        let _sock = std::os::unix::net::UnixListener::bind(dir.path().join("svc.sock")).unwrap();
        let in_use = HashSet::from(["shm.live".to_string()]);
        assert_eq!(
            removable(dir.path(), &in_use),
            vec![dir.path().join("payload")]
        );
    }
}
