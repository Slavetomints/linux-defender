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
//!    is not a mountpoint is first bind-mounted onto itself. The prompt lists
//!    the processes running code mapped from that directory right now: they
//!    keep running, but cannot be started again from there, and they are
//!    worth a look on their own.
//! 2. **`hidepid=2,gid=proc`** on `/proc`. Members of the `proc` group (made
//!    if missing, with `polkitd` added) still see every process, so polkit
//!    keeps authorising.
//! 3. **fstab lines** for `/dev/shm`, `/tmp`, `/var/tmp` and `/proc` where
//!    fstab defines none, so the options survive a reboot. `/tmp` becomes a
//!    tmpfs then, emptied at every boot; `/var/tmp` is bind-mounted onto
//!    itself, so it keeps its files. fstab is replaced atomically (a temp
//!    file renamed over it), never left half written.
//!
//! Once `/tmp` is `noexec`, debconf's `apt-extracttemplates` can no longer
//! run package config scripts from it, so apt is pointed at a root-only
//! directory instead (`APT::ExtractTemplates::TempDir`).
//!
//! Without a terminal to prompt on (the TUI), or without root, the gaps are
//! reported with the commands to close them.

use std::collections::HashSet;
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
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
/// Where the new fstab is written before it is renamed over the old one.
const FSTAB_NEW: &str = "/etc/fstab.defender-new";
/// Group whose members still see every process under `hidepid=2`.
const PROC_GROUP: &str = "proc";
/// Service accounts that need to see other users' processes.
const PROC_GROUP_MEMBERS: &[&str] = &["polkitd"];
/// apt drop-in that moves debconf's template extraction off `/tmp`.
const EXTRACT_CONF: &str = "/etc/apt/apt.conf.d/50linux-defender-extracttemplates";
/// The root-only directory it points at.
const EXTRACT_DIR: &str = "/var/cache/apt/defender-templates";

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
        let running = exec_mappings(dir);
        let running_note = if running.is_empty() {
            String::new()
        } else {
            format!(
                "\n    Running code from {dir} now (keeps running, cannot restart):\n      {}\n   ",
                running.join("\n      ")
            )
        };
        let approved = can_change
            && prompt_yes(&format!(
                "[?] Remount {dir} with {} now? Programs that run code from {dir} \
                 will fail.{running_note} (y/N)",
                missing.join(",")
            ))?;
        if !(approved && apply(ctx, &commands) && verify_tmp(dir)) {
            report_tmp(ctx, dir, &missing, &commands);
        }
    }

    let mounts = read_text_file(Path::new(MOUNTS)).unwrap_or_default();
    if !mount_options(&mounts, "/proc").is_some_and(|o| hides_pids(&o)) {
        gaps += 1;
        let approved = can_change
            && prompt_yes(&format!(
                "[?] Remount /proc with hidepid=2 now? Other users stop seeing \
                 each other's processes; members of group {PROC_GROUP} (made if \
                 missing, {} added) still do. Some desktop and monitoring tools may \
                 misbehave. (y/N)",
                PROC_GROUP_MEMBERS.join(", ")
            ))?;
        let applied = approved && {
            ensure_proc_group(ctx);
            let opts = format!("remount,{}", proc_options(group_gid(PROC_GROUP)));
            apply(ctx, &[vec!["mount", "-o", &opts, "/proc"]]) && verify_proc()
        };
        if !applied {
            report_proc(ctx);
        }
    }

    if tmp_is_noexec() && !Path::new(EXTRACT_CONF).exists() {
        gaps += 1;
        let approved = can_change
            && prompt_yes(&format!(
                "[?] /tmp is noexec, which breaks debconf's package config scripts. \
                 Point apt at {EXTRACT_DIR} instead? (y/N)"
            ))?;
        if !(approved && write_extract_conf(ctx)) {
            report_extract(ctx);
        }
    }

    let fstab = read_text_file(Path::new(FSTAB)).unwrap_or_default();
    let lines = fstab_additions(&fstab, &proc_options(group_gid(PROC_GROUP)));
    if !lines.is_empty() {
        gaps += 1;
        let approved = can_change
            && prompt_yes(&format!(
                "[?] Append to {FSTAB} so this survives a reboot?\n    {}\n    \
                 /tmp becomes a tmpfs, emptied at each boot; /var/tmp keeps its \
                 files. (y/N)",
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

/// `/proc` mount options: `hidepid=2`, plus `gid=` when the exempt group
/// exists.
pub fn proc_options(gid: Option<u32>) -> String {
    match gid {
        Some(gid) => format!("{HIDEPID},gid={gid}"),
        None => HIDEPID.to_string(),
    }
}

/// The gid of `name` in `/etc/group`.
fn group_gid(name: &str) -> Option<u32> {
    let groups = read_text_file(Path::new("/etc/group"))?;
    gid_in(&groups, name)
}

/// The gid of `name` in `/etc/group` text.
pub fn gid_in(groups: &str, name: &str) -> Option<u32> {
    groups.lines().find_map(|l| {
        let mut f = l.split(':');
        (f.next()? == name).then_some(())?;
        f.nth(1)?.parse().ok()
    })
}

/// Make [`PROC_GROUP`] if missing and add the [`PROC_GROUP_MEMBERS`] that
/// exist on this box.
fn ensure_proc_group(ctx: &DefenderContext) {
    if group_gid(PROC_GROUP).is_none() {
        ctx.run_remediation(&["groupadd", "--system", PROC_GROUP]);
    }
    let passwd = read_text_file(Path::new("/etc/passwd")).unwrap_or_default();
    for user in PROC_GROUP_MEMBERS {
        if passwd.lines().any(|l| l.split(':').next() == Some(user)) {
            ctx.run_remediation(&["usermod", "-aG", PROC_GROUP, user]);
        }
    }
}

/// Whether `/tmp` is mounted `noexec` now.
fn tmp_is_noexec() -> bool {
    let mounts = read_text_file(Path::new(MOUNTS)).unwrap_or_default();
    mount_options(&mounts, "/tmp").is_some_and(|o| o.iter().any(|x| x == "noexec"))
}

/// Create [`EXTRACT_DIR`] (root only) and point apt's template extraction
/// at it.
fn write_extract_conf(ctx: &DefenderContext) -> bool {
    let made = std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(EXTRACT_DIR);
    let result = made.and_then(|()| {
        std::fs::write(
            EXTRACT_CONF,
            format!(
                "// linux-defender: /tmp is noexec, so debconf extracts here.\n\
                 APT::ExtractTemplates::TempDir \"{EXTRACT_DIR}\";\n"
            ),
        )
    });
    match result {
        Ok(()) => {
            ctx.log_msg(&format!("[+] Wrote {EXTRACT_CONF}"));
            true
        }
        Err(e) => {
            ctx.log_msg(&format!("[!] Could not write {EXTRACT_CONF}: {e}"));
            false
        }
    }
}

/// Processes running code mapped from under `dir`: `pid (comm) path`.
fn exec_mappings(dir: &str) -> Vec<String> {
    let mut found = Vec::new();
    for entry in std::fs::read_dir("/proc").into_iter().flatten().flatten() {
        let name = entry.file_name();
        let Some(pid) = name
            .to_str()
            .filter(|n| n.bytes().all(|b| b.is_ascii_digit()))
        else {
            continue;
        };
        let Ok(maps) = std::fs::read_to_string(entry.path().join("maps")) else {
            continue;
        };
        let comm = std::fs::read_to_string(entry.path().join("comm")).unwrap_or_default();
        for path in exec_paths_under(&maps, dir) {
            found.push(format!("{pid} ({}) {path}", comm.trim()));
        }
    }
    found
}

/// Distinct files under `dir` mapped executable in `/proc/<pid>/maps` text.
pub fn exec_paths_under(maps: &str, dir: &str) -> Vec<String> {
    let prefix = format!("{}/", dir.trim_end_matches('/'));
    let mut paths: Vec<String> = maps
        .lines()
        .filter_map(|l| {
            let mut f = l.split_whitespace();
            let perms = f.nth(1)?;
            let path = f.nth(3)?;
            (perms.contains('x') && path.starts_with(&prefix)).then(|| path.to_string())
        })
        .collect();
    paths.dedup();
    paths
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

/// fstab lines to add for mountpoints it does not define yet, with
/// `proc_opts` for `/proc`. Existing entries are never rewritten: their
/// device or filesystem may matter. `/var/tmp` is a bind mount onto itself
/// (util-linux applies the flags to a bind since 2.27), so it keeps its
/// files across reboots.
pub fn fstab_additions(fstab: &str, proc_opts: &str) -> Vec<String> {
    let defined = fstab_mountpoints(fstab);
    [
        (
            "/dev/shm",
            "tmpfs /dev/shm tmpfs defaults,noexec,nosuid,nodev 0 0".to_string(),
        ),
        (
            "/tmp",
            "tmpfs /tmp tmpfs defaults,noexec,nosuid,nodev,mode=1777 0 0".to_string(),
        ),
        (
            "/var/tmp",
            "/var/tmp /var/tmp none bind,noexec,nosuid,nodev 0 0".to_string(),
        ),
        ("/proc", format!("proc /proc proc defaults,{proc_opts} 0 0")),
    ]
    .into_iter()
    .filter(|(mp, _)| !defined.contains(mp))
    .map(|(_, line)| line)
    .collect()
}

/// Back up fstab once, then append `lines` under a marker comment. The new
/// fstab is written to a fresh file, synced, and renamed over the old one,
/// so a crash leaves either the old table or the new one.
fn append_fstab(ctx: &DefenderContext, fstab: &str, lines: &[String]) -> bool {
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
    match write_atomically(FSTAB_NEW, FSTAB, &new) {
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

/// Write `text` to `tmp` (created fresh, mode 0644, never through a link),
/// sync it, and rename it over `dest`.
fn write_atomically(tmp: &str, dest: &str, text: &str) -> std::io::Result<()> {
    let _ = std::fs::remove_file(tmp);
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o644)
        .open(tmp)?;
    f.write_all(text.as_bytes())?;
    f.sync_all()?;
    std::fs::rename(tmp, dest)
}

/// Emit a finding for a noexec `/tmp` with debconf still extracting there.
fn report_extract(ctx: &DefenderContext) {
    ctx.emit(
        Finding::new(
            Severity::Info,
            "mounts",
            "debconf still extracts package scripts to a noexec /tmp",
            format!("missing: {EXTRACT_CONF}"),
        )
        .with_verdict(
            Verdict::Investigate,
            "Package installs that ask debconf questions fail their config step \
             while /tmp is noexec. Point apt's template extraction elsewhere.",
        )
        .with_action(Action::Manual(format!(
            "install -d -m 700 {EXTRACT_DIR} && echo 'APT::ExtractTemplates::TempDir \"{EXTRACT_DIR}\";' > {EXTRACT_CONF}"
        ))),
    );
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
             as arguments included. Remount /proc with hidepid=2, with a gid= \
             group for services such as polkit that must see every process.",
        )
        .with_action(Action::Manual(format!(
            "groupadd -f --system {PROC_GROUP} && usermod -aG {PROC_GROUP} polkitd ; \
             mount -o remount,hidepid=2,gid=$(getent group {PROC_GROUP} | cut -d: -f3) /proc"
        ))),
    );
}

/// Emit a finding for fstab lines not added.
fn report_fstab(ctx: &DefenderContext, lines: &[String]) {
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
        let add = fstab_additions(fstab, &proc_options(Some(998)));
        assert_eq!(add.len(), 3);
        assert!(
            add[0].starts_with("tmpfs /tmp "),
            "a commented line does not count"
        );
        assert!(add[1].starts_with("/var/tmp /var/tmp none bind,noexec"));
        assert!(add[2].contains("hidepid=2,gid=998"));
        assert!(
            fstab_additions(
                "proc /proc proc defaults 0 0\ntmpfs /tmp tmpfs x 0 0\n\
                 none /dev/shm tmpfs x 0 0\n/var/tmp /var/tmp none bind 0 0\n",
                HIDEPID
            )
            .is_empty()
        );
    }

    #[test]
    fn proc_group_gid_is_read_and_used() {
        let groups = "root:x:0:\nproc:x:998:polkitd\nprocmail:x:30:\n";
        assert_eq!(gid_in(groups, "proc"), Some(998));
        assert_eq!(gid_in(groups, "nope"), None);
        assert_eq!(proc_options(None), "hidepid=2");
        assert_eq!(proc_options(Some(998)), "hidepid=2,gid=998");
    }

    #[test]
    fn executable_mappings_under_a_dir_are_found() {
        let maps = "\
55d0-55d1 r-xp 00000000 08:01 1234 /tmp/.x/miner
55d1-55d2 r--p 00001000 08:01 1234 /tmp/.x/miner
7f00-7f01 r-xp 00000000 08:01 99 /usr/lib/x86_64-linux-gnu/libc.so.6
7f01-7f02 r-xp 00000000 08:01 77 /tmpfoo/not-under
7f02-7f03 rw-p 00000000 00:00 0
";
        assert_eq!(exec_paths_under(maps, "/tmp"), vec!["/tmp/.x/miner"]);
    }
}
