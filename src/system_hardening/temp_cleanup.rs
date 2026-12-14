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
//! - session and service entries, matched by their exact shape and owner
//!   rather than a name prefix (a payload called `apt-helper` or `ssh-x` is
//!   not spared): root's `systemd-private-<32 hex>-<unit>-<6>` sandboxes,
//!   root's `.X11-unix`-style socket directories, `tmux-<uid>` owned by that
//!   uid, `ssh-<random>` agent directories, and root's package-tool scratch
//!   (`apt-dpkg-install-*`, `apt.conf.*`, `apt-key-gpghome.*`,
//!   `mkinitramfs*`, `dpkg*`, `needrestart*`).
//!
//! One explicit yes per directory, showing what would go and what is kept
//! and why. Entries kept only because a process has them open are reported
//! on their own: a payload running from `/tmp` is exactly that. Without root
//! or a terminal (the TUI), the counts are reported.

use std::collections::HashSet;
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::path::{Path, PathBuf};

use crate::core::{
    Action, DefenderContext, Finding, Result, Severity, Verdict, prompt_yes, require_root,
};

/// Directories emptied.
const TEMP_DIRS: &[&str] = &["/tmp", "/var/tmp", "/dev/shm", "/var/crash"];
/// Root's cache, removed as a whole.
const ROOT_CACHE: &str = "/root/.cache";
/// Root-owned X11/ICE-style socket directories, kept by exact name.
const SOCKET_DIRS: &[&str] = &[
    ".X11-unix",
    ".ICE-unix",
    ".XIM-unix",
    ".font-unix",
    ".Test-unix",
];
/// Root-owned package-tool scratch, kept by prefix: these tools run as root
/// only, so a non-root file with the name is not theirs.
const ROOT_TOOL_PREFIXES: &[&str] = &[
    "apt-dpkg-install-",
    "apt.conf.",
    "apt-key-gpghome.",
    "mkinitramfs",
    "dpkg",
    "needrestart",
];

/// A directory, the entries to remove from it, and those kept with why.
type DirPlan = (PathBuf, Vec<PathBuf>, Vec<(String, Kept)>);

/// Why an entry is left in place.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kept {
    /// A session or service entry of a known shape.
    Known(&'static str),
    /// A Unix socket, held by inode.
    Socket,
    /// Open or mapped by a process.
    InUse,
}

/// Quarantine temp entries, one explicit yes per directory.
pub fn run(ctx: &DefenderContext) -> Result {
    let can_change = ctx.interactive() && require_root().is_ok();
    if ctx.interactive() && !can_change {
        println!("[!] Not running as root — temp contents are listed, not removed.");
    }
    let mut dirs: Vec<DirPlan> = Vec::new();
    for dir in TEMP_DIRS {
        let in_use = open_entries(dir);
        let (doomed, kept) = sort_entries(Path::new(dir), &in_use);
        let busy: Vec<&str> = kept
            .iter()
            .filter(|(_, k)| *k == Kept::InUse)
            .map(|(n, _)| n.as_str())
            .collect();
        if !busy.is_empty() {
            report_in_use(ctx, dir, &busy);
        }
        if !doomed.is_empty() {
            dirs.push((PathBuf::from(dir), doomed, kept));
        }
    }
    if Path::new(ROOT_CACHE).is_dir() {
        dirs.push((
            PathBuf::from(ROOT_CACHE),
            vec![PathBuf::from(ROOT_CACHE)],
            Vec::new(),
        ));
    }
    if dirs.is_empty() {
        ctx.log_msg("[✓] Temp directories hold nothing to remove");
        return Ok(());
    }

    for (dir, doomed, kept) in dirs {
        let sample: Vec<String> = doomed
            .iter()
            .take(10)
            .map(|p| p.display().to_string())
            .collect();
        let kept_note = if kept.is_empty() {
            String::new()
        } else {
            format!(
                "\n    Kept:\n      {}",
                kept.iter()
                    .map(|(n, k)| format!("{n} ({})", k.reason()))
                    .collect::<Vec<_>>()
                    .join("\n      ")
            )
        };
        let approved = can_change
            && prompt_yes(&format!(
                "[?] Quarantine {} entr{} in {}?\n    {}{}{kept_note}\n    (y/N)",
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

impl Kept {
    /// How the reason is shown.
    pub fn reason(self) -> &'static str {
        match self {
            Kept::Known(what) => what,
            Kept::Socket => "socket",
            Kept::InUse => "open by a process",
        }
    }
}

/// Entries of `dir` split into (to remove, kept with why), each sorted.
fn sort_entries(dir: &Path, in_use: &HashSet<String>) -> (Vec<PathBuf>, Vec<(String, Kept)>) {
    let mut doomed = Vec::new();
    let mut kept = Vec::new();
    for e in std::fs::read_dir(dir).into_iter().flatten().flatten() {
        let name = e.file_name().to_string_lossy().into_owned();
        let Ok(meta) = std::fs::symlink_metadata(e.path()) else {
            continue;
        };
        let why = if meta.file_type().is_socket() {
            Some(Kept::Socket)
        } else if let Some(what) = known_entry(&name, meta.uid()) {
            Some(Kept::Known(what))
        } else if in_use.contains(&name) {
            Some(Kept::InUse)
        } else {
            None
        };
        match why {
            Some(k) => kept.push((name, k)),
            None => doomed.push(e.path()),
        }
    }
    doomed.sort();
    kept.sort_by(|a, b| a.0.cmp(&b.0));
    (doomed, kept)
}

/// What a session or service entry named `name`, owned by `uid`, is, if it
/// has the exact shape and owner of one.
pub fn known_entry(name: &str, uid: u32) -> Option<&'static str> {
    let alnum =
        |s: &str, min: usize| s.len() >= min && s.bytes().all(|b| b.is_ascii_alphanumeric());
    if let Some(rest) = name.strip_prefix("systemd-private-") {
        let (hex, rest) = rest.split_at_checked(32)?;
        let (unit, suffix) = rest.strip_prefix('-')?.rsplit_once('-')?;
        let ok = uid == 0
            && hex.bytes().all(|b| b.is_ascii_hexdigit())
            && !unit.is_empty()
            && alnum(suffix, 6);
        return ok.then_some("systemd service sandbox");
    }
    if SOCKET_DIRS.contains(&name) {
        return (uid == 0).then_some("X11/ICE socket directory");
    }
    if let Some(n) = name.strip_prefix("tmux-") {
        return (n.parse() == Ok(uid)).then_some("tmux sessions");
    }
    if let Some(r) = name.strip_prefix("ssh-") {
        return alnum(r, 6).then_some("ssh agent");
    }
    if uid == 0 && ROOT_TOOL_PREFIXES.iter().any(|p| name.starts_with(p)) {
        return Some("package tool scratch");
    }
    None
}

/// Emit a finding for entries kept only because a process has them open.
fn report_in_use(ctx: &DefenderContext, dir: &str, names: &[&str]) {
    ctx.emit(
        Finding::new(
            Severity::Medium,
            "temp_cleanup",
            format!(
                "{} entr(ies) in {dir} are in use and were kept",
                names.len()
            ),
            names.join("\n"),
        )
        .with_path(PathBuf::from(dir))
        .with_verdict(
            Verdict::Investigate,
            "Something running has these open or mapped. Shared memory and service \
             files live this way, but so does a payload running from a temp \
             directory. Find the process with `fuser -v` or `lsof +D` and check it.",
        )
        .with_action(Action::Manual(format!("lsof +D {dir}"))),
    );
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
    fn only_exact_shapes_and_owners_are_kept() {
        let sandbox = "systemd-private-0123456789abcdef0123456789abcdef-sshd.service-AbC123";
        for (n, uid) in [
            (sandbox, 0),
            (".X11-unix", 0),
            ("tmux-1000", 1000),
            ("ssh-XYZabc1234", 1000),
            ("apt-dpkg-install-aB3dE9", 0),
        ] {
            assert!(known_entry(n, uid).is_some(), "{n}");
        }
        for (n, uid) in [
            ("systemd-private-abc-sshd", 0),
            (sandbox, 1000),
            (".X11-unix", 1000),
            ("tmux-0", 1000),
            ("ssh-x", 0),
            ("apt-helper", 1000),
            (".x", 0),
            ("linpeas.sh", 0),
        ] {
            assert!(known_entry(n, uid).is_none(), "{n}");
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
        // tmux-0 is a real tmux directory only when uid 0 owns it.
        let root = std::fs::metadata(dir.path()).unwrap().uid() == 0;
        let (doomed, kept) = sort_entries(dir.path(), &in_use);
        let mut expected = vec![dir.path().join("payload")];
        if !root {
            expected.push(dir.path().join("tmux-0"));
        }
        assert_eq!(doomed, expected);
        assert!(kept.contains(&("shm.live".to_string(), Kept::InUse)));
        assert!(kept.contains(&("svc.sock".to_string(), Kept::Socket)));
    }
}
