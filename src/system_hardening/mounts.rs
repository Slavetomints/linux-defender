//! Mount hardening for world-writable directories and `/proc`.
//!
//! `/tmp`, `/var/tmp` and `/dev/shm` are where a dropped payload usually
//! lands, because anyone can write there. Mounting them `noexec,nosuid,nodev`
//! stops a binary there from running directly or carrying setuid bits.
//! `hidepid=2` on `/proc` hides every other user's processes from an
//! unprivileged account, so a foothold cannot watch what root runs.
//!
//! Each change is applied only on an explicit yes:
//!
//! 1. **Live remount** of each directory missing an option. A directory that
//!    is not a mountpoint is first bind-mounted onto itself.
//! 2. **fstab lines** for `/dev/shm`, `/tmp` and `/proc` where fstab defines
//!    none, so the options survive a reboot. `/tmp` becomes a tmpfs then,
//!    emptied at every boot. `/var/tmp` gets no line: it must keep its files
//!    across reboots.
//!
//! Without a terminal to prompt on (the TUI), or without root, the gaps are
//! reported with the commands to close them.

use std::collections::HashSet;
use std::path::Path;

use crate::core::scan::read_text_file;
use crate::core::{
    Action, DefenderContext, Finding, Result, Severity, Verdict, prompt_yes, require_root,
};

/// Directories hardened with [`TMP_OPTIONS`].
const TMP_DIRS: &[&str] = &["/dev/shm", "/tmp", "/var/tmp"];
/// Options `/tmp`, `/var/tmp` and `/dev/shm` should be mounted with.
pub const TMP_OPTIONS: &[&str] = &["noexec", "nosuid", "nodev"];
/// The `/proc` option that hides other users' processes.
const HIDEPID: &str = "hidepid=2";
/// Kernel mount table of this process's namespace.
const MOUNTS: &str = "/proc/self/mounts";
/// Filesystem table read at boot.
const FSTAB: &str = "/etc/fstab";
/// Copy of fstab taken before it is first changed.
const FSTAB_BACKUP: &str = "/etc/fstab.defender-bak";

/// Report and, interactively, close mount-option gaps.
pub fn run(ctx: &DefenderContext) -> Result {
    let can_change = ctx.interactive() && require_root().is_ok();
    if ctx.interactive() && !can_change {
        println!("[!] Not running as root — mount gaps are listed, not fixed.");
    }

    let mut gaps = 0;
    for dir in TMP_DIRS {
        if !Path::new(dir).is_dir() {
            continue;
        }
        let mounts = read_text_file(Path::new(MOUNTS)).unwrap_or_default();
        let opts = mount_options(&mounts, dir);
        let missing = missing_options(opts.as_deref().unwrap_or(&[]));
        if missing.is_empty() {
            continue;
        }
        gaps += 1;
        let commands = remount_commands(dir, opts.is_some());
        let approved = can_change
            && prompt_yes(&format!(
                "[?] Remount {dir} with {} now? Programs that run code from {dir} \
                 will fail. (y/N)",
                missing.join(",")
            ))?;
        if !(approved && apply(ctx, &commands) && verify_tmp(dir)) {
            report_tmp(ctx, dir, &missing, &commands);
        }
    }

    let mounts = read_text_file(Path::new(MOUNTS)).unwrap_or_default();
    if !mount_options(&mounts, "/proc").is_some_and(|o| hides_pids(&o)) {
        gaps += 1;
        let command = vec!["mount", "-o", "remount,hidepid=2", "/proc"];
        let approved = can_change
            && prompt_yes(
                "[?] Remount /proc with hidepid=2 now? Other users stop seeing \
                 each other's processes; some desktop and monitoring tools may \
                 misbehave. (y/N)",
            )?;
        if !(approved && apply(ctx, std::slice::from_ref(&command)) && verify_proc()) {
            report_proc(ctx);
        }
    }

    let fstab = read_text_file(Path::new(FSTAB)).unwrap_or_default();
    let lines = fstab_additions(&fstab);
    if !lines.is_empty() {
        gaps += 1;
        let approved = can_change
            && prompt_yes(&format!(
                "[?] Append to {FSTAB} so this survives a reboot?\n    {}\n    \
                 /tmp becomes a tmpfs, emptied at each boot. (y/N)",
                lines.join("\n    ")
            ))?;
        if !(approved && append_fstab(ctx, &fstab, &lines)) {
            report_fstab(ctx, &lines);
        }
    }

    if gaps == 0 {
        ctx.log_msg("[✓] /tmp, /var/tmp, /dev/shm and /proc are already hardened");
    }
    Ok(())
}

/// Options of the mount at `mountpoint` in `/proc/mounts` text. When several
/// mounts stack on one path the last, the visible one, wins.
pub fn mount_options(mounts: &str, mountpoint: &str) -> Option<Vec<String>> {
    mounts.lines().rev().find_map(|l| {
        let mut f = l.split_whitespace();
        let (_, mp, _, opts) = (f.next()?, f.next()?, f.next()?, f.next()?);
        (mp == mountpoint).then(|| opts.split(',').map(str::to_string).collect())
    })
}

/// Which of [`TMP_OPTIONS`] `opts` lacks.
pub fn missing_options(opts: &[String]) -> Vec<&'static str> {
    TMP_OPTIONS
        .iter()
        .copied()
        .filter(|want| !opts.iter().any(|o| o == want))
        .collect()
}

/// Whether `/proc` options hide other users' processes. `hidepid=1` only
/// denies reading them, so it does not count.
pub fn hides_pids(opts: &[String]) -> bool {
    opts.iter()
        .any(|o| o == "hidepid=2" || o == "hidepid=invisible")
}

/// Commands that give `dir` [`TMP_OPTIONS`]. A directory that is not a
/// mountpoint is bind-mounted onto itself first, since options belong to a
/// mount.
fn remount_commands(dir: &str, is_mountpoint: bool) -> Vec<Vec<&str>> {
    let mut commands = Vec::new();
    if !is_mountpoint {
        commands.push(vec!["mount", "--bind", dir, dir]);
    }
    // A mountpoint may be a filesystem or a bind mount: try a plain remount
    // and let `apply` fall back to a bind remount. A fresh bind needs one.
    let opts = if is_mountpoint {
        "remount,noexec,nosuid,nodev"
    } else {
        "remount,bind,noexec,nosuid,nodev"
    };
    commands.push(vec!["mount", "-o", opts, dir]);
    commands
}

/// Run each command in order; stop at the first failure. A failed plain
/// remount is retried as a bind remount, which is what a bind mount needs.
fn apply(ctx: &DefenderContext, commands: &[Vec<&str>]) -> bool {
    for cmd in commands {
        if ctx.run_remediation(cmd) {
            continue;
        }
        let retried = match cmd.as_slice() {
            ["mount", "-o", opts, dir] if !opts.contains("bind") => {
                let bind = opts.replacen("remount,", "remount,bind,", 1);
                ctx.run_remediation(&["mount", "-o", &bind, dir])
            }
            _ => false,
        };
        if !retried {
            return false;
        }
    }
    true
}

/// Whether `dir` now shows every option in [`TMP_OPTIONS`].
fn verify_tmp(dir: &str) -> bool {
    let mounts = read_text_file(Path::new(MOUNTS)).unwrap_or_default();
    mount_options(&mounts, dir).is_some_and(|o| missing_options(&o).is_empty())
}

/// Whether `/proc` now hides other users' processes.
fn verify_proc() -> bool {
    let mounts = read_text_file(Path::new(MOUNTS)).unwrap_or_default();
    mount_options(&mounts, "/proc").is_some_and(|o| hides_pids(&o))
}

/// Mountpoints fstab defines, ignoring comments.
fn fstab_mountpoints(fstab: &str) -> HashSet<&str> {
    fstab
        .lines()
        .map(str::trim_start)
        .filter(|l| !l.starts_with('#'))
        .filter_map(|l| l.split_whitespace().nth(1))
        .collect()
}

/// fstab lines to add for mountpoints it does not define yet. Existing
/// entries are never rewritten: their device or filesystem may matter.
pub fn fstab_additions(fstab: &str) -> Vec<&'static str> {
    let defined = fstab_mountpoints(fstab);
    [
        (
            "/dev/shm",
            "tmpfs /dev/shm tmpfs defaults,noexec,nosuid,nodev 0 0",
        ),
        (
            "/tmp",
            "tmpfs /tmp tmpfs defaults,noexec,nosuid,nodev,mode=1777 0 0",
        ),
        ("/proc", "proc /proc proc defaults,hidepid=2 0 0"),
    ]
    .into_iter()
    .filter(|(mp, _)| !defined.contains(mp))
    .map(|(_, line)| line)
    .collect()
}

/// Back up fstab once, then append `lines` under a marker comment.
fn append_fstab(ctx: &DefenderContext, fstab: &str, lines: &[&str]) -> bool {
    ctx.log_evidence_file(Path::new(FSTAB));
    if !Path::new(FSTAB_BACKUP).exists()
        && let Err(e) = std::fs::copy(FSTAB, FSTAB_BACKUP)
    {
        ctx.log_msg(&format!(
            "[!] Could not back up {FSTAB}: {e}; left unchanged"
        ));
        return false;
    }
    let sep = if fstab.is_empty() || fstab.ends_with('\n') {
        ""
    } else {
        "\n"
    };
    let new = format!(
        "{fstab}{sep}# linux-defender mount hardening\n{}\n",
        lines.join("\n")
    );
    match std::fs::write(FSTAB, new) {
        Ok(()) => {
            let msg = format!(
                "Appended {} line(s) to {FSTAB} (backup at {FSTAB_BACKUP})",
                lines.len()
            );
            ctx.log_msg(&format!("[+] {msg}"));
            let _ = ctx.log(&msg);
            true
        }
        Err(e) => {
            ctx.log_msg(&format!("[!] Could not write {FSTAB}: {e}"));
            false
        }
    }
}

/// Render commands as one shell line.
fn shell_line(commands: &[Vec<&str>]) -> String {
    commands
        .iter()
        .map(|c| c.join(" "))
        .collect::<Vec<_>>()
        .join(" && ")
}

/// Emit a finding for a temp directory left without its options.
fn report_tmp(ctx: &DefenderContext, dir: &str, missing: &[&str], commands: &[Vec<&str>]) {
    ctx.emit(
        Finding::new(
            Severity::Medium,
            "mounts",
            format!("{dir} is mounted without {}", missing.join(",")),
            format!("mountpoint: {dir}\nmissing options: {}", missing.join(",")),
        )
        .with_path(dir.into())
        .with_verdict(
            Verdict::Investigate,
            format!(
                "Anyone can write to {dir}, so it is where dropped payloads run from. \
                 Mount it noexec,nosuid,nodev unless a scored service runs code from it."
            ),
        )
        .with_action(Action::Manual(shell_line(commands))),
    );
}

/// Emit a finding for `/proc` without `hidepid=2`.
fn report_proc(ctx: &DefenderContext) {
    ctx.emit(
        Finding::new(
            Severity::Medium,
            "mounts",
            "/proc does not hide other users' processes",
            format!("mountpoint: /proc\nmissing option: {HIDEPID}"),
        )
        .with_path("/proc".into())
        .with_verdict(
            Verdict::Investigate,
            "Any account can see every command line root runs, passwords passed \
             as arguments included. Remount /proc with hidepid=2.",
        )
        .with_action(Action::Manual(
            "mount -o remount,hidepid=2 /proc".to_string(),
        )),
    );
}

/// Emit a finding for fstab lines not added.
fn report_fstab(ctx: &DefenderContext, lines: &[&str]) {
    ctx.emit(
        Finding::new(
            Severity::Info,
            "mounts",
            format!("{FSTAB} does not keep mount hardening across reboots"),
            format!("lines to add:\n{}", lines.join("\n")),
        )
        .with_path(FSTAB.into())
        .with_verdict(
            Verdict::Investigate,
            "Live remounts are lost at reboot. Add these lines so the options come \
             back; /tmp then becomes a tmpfs, emptied at each boot.",
        )
        .with_action(Action::Manual(format!(
            "printf '%s\\n' {} >> {FSTAB}",
            lines
                .iter()
                .map(|l| format!("'{l}'"))
                .collect::<Vec<_>>()
                .join(" ")
        ))),
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    const MOUNTS_TEXT: &str = "\
proc /proc proc rw,nosuid,nodev,noexec,relatime 0 0
tmpfs /dev/shm tmpfs rw,nosuid,nodev,inode64 0 0
/dev/sda1 / ext4 rw,relatime 0 0
tmpfs /tmp tmpfs rw,nosuid,nodev,inode64 0 0
tmpfs /tmp tmpfs rw,nosuid,nodev,noexec,inode64 0 0
";

    fn opts(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn the_topmost_mount_wins() {
        let o = mount_options(MOUNTS_TEXT, "/tmp").unwrap();
        assert!(missing_options(&o).is_empty());
    }

    #[test]
    fn missing_options_are_listed_and_unmounted_dirs_have_no_options() {
        let o = mount_options(MOUNTS_TEXT, "/dev/shm").unwrap();
        assert_eq!(missing_options(&o), vec!["noexec"]);
        assert_eq!(mount_options(MOUNTS_TEXT, "/var/tmp"), None);
        assert_eq!(missing_options(&[]), TMP_OPTIONS.to_vec());
    }

    #[test]
    fn only_invisible_hidepid_counts() {
        assert!(hides_pids(&opts(&["rw", "hidepid=2"])));
        assert!(hides_pids(&opts(&["rw", "hidepid=invisible"])));
        assert!(!hides_pids(&opts(&["rw", "hidepid=1"])));
        let proc_opts = mount_options(MOUNTS_TEXT, "/proc").unwrap();
        assert!(!hides_pids(&proc_opts));
    }

    #[test]
    fn a_plain_directory_is_bind_mounted_first() {
        let c = remount_commands("/var/tmp", false);
        assert_eq!(c[0], vec!["mount", "--bind", "/var/tmp", "/var/tmp"]);
        assert_eq!(c[1][2], "remount,bind,noexec,nosuid,nodev");
        assert_eq!(remount_commands("/tmp", true).len(), 1);
    }

    #[test]
    fn fstab_gets_lines_only_for_undefined_mountpoints() {
        let fstab = "\
UUID=abc / ext4 defaults 0 1
# tmpfs /tmp tmpfs defaults 0 0
tmpfs /dev/shm tmpfs defaults 0 0
";
        let add = fstab_additions(fstab);
        assert_eq!(add.len(), 2);
        assert!(
            add[0].starts_with("tmpfs /tmp "),
            "a commented line does not count"
        );
        assert!(add[1].contains("hidepid=2"));
        assert!(
            fstab_additions(
                "proc /proc proc defaults 0 0\ntmpfs /tmp tmpfs x 0 0\nnone /dev/shm tmpfs x 0 0\n"
            )
            .is_empty()
        );
    }
}
