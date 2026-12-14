//! Shut down job schedulers after archiving every job.
//!
//! Scheduled jobs are the most common way back in: a cron line, an `at`
//! job or a systemd timer re-creates whatever was just removed. The
//! anti-persistence scans flag suspicious entries; this removes the
//! mechanism, for boxes where nothing scored depends on it.
//!
//! In order, each stage on its own explicit yes:
//!
//! 1. **Archive** to `<root's home>/scheduled_jobs_archive/<timestamp>/`
//!    (mode 0700): `JOBS_SUMMARY.txt` with every active cron line, `at` job
//!    body, timer and lingering user, written while the daemons still run,
//!    and copies of every scheduler file with their paths kept. Nothing
//!    else happens if the archive cannot be written.
//! 2. **Stop** and mask the cron, `at` and anacron daemons, one unit at a
//!    time (a unit missing on this box does not stop the rest), and check
//!    each one is no longer active.
//! 3. **Mask timers** other than a short keep list (log rotation, tmpfiles
//!    cleanup, fstrim, certificate renewal), which the prompt shows.
//! 4. **Delete** the job files, locally defined `.timer` and `.path` units
//!    (a path unit starts a service whenever a file changes) and linger
//!    flags; they are in the archive. Only files go: the cron and spool
//!    directories stay, since packages and `crontab` expect them, and a file
//!    a package installed unchanged (`/etc/cron.daily/logrotate`, ...)
//!    stays too, inert once the daemons are masked.
//!
//! User units are looked for under every home in `/etc/passwd`, not just
//! `/home`.
//!
//! Without root or a terminal (the TUI), what would be removed is reported.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use crate::core::pkg::PkgVerifier;
use crate::core::scan::read_text_file;
use crate::core::{
    Action, DefenderContext, Finding, Result, Severity, Verdict, prompt_yes, require_root,
};
use crate::system_hardening::services::check_active;

/// Scheduler configuration and spool paths, archived then deleted.
const SCHED_PATHS: &[&str] = &[
    "/etc/crontab",
    "/etc/cron.d",
    "/etc/cron.hourly",
    "/etc/cron.daily",
    "/etc/cron.weekly",
    "/etc/cron.monthly",
    "/etc/cron.yearly",
    "/etc/anacrontab",
    "/etc/incron.d",
    "/etc/fcrontab",
    "/var/spool/cron",
    "/var/spool/at",
    "/var/spool/anacron",
    "/var/spool/incron",
    "/var/spool/fcron",
];
/// Files whose non-comment lines are jobs.
const CRON_FILES: &[&str] = &["/etc/crontab", "/etc/anacrontab", "/etc/fcrontab"];
/// Directories whose files hold job lines.
const CRON_DIRS: &[&str] = &[
    "/etc/cron.d",
    "/var/spool/cron",
    "/var/spool/incron",
    "/var/spool/fcron",
    "/etc/incron.d",
];
/// Scheduler daemons stopped and masked.
const SCHED_UNITS: &[&str] = &[
    "cron.service",
    "crond.service",
    "atd.service",
    "anacron.service",
    "anacron.timer",
    "fcron.service",
    "bcron.service",
    "incron.service",
    "incrond.service",
    "cronie.service",
];
/// Timers that keep running: masking them breaks log rotation, temp
/// cleanup, SSD trim and certificate renewal.
pub const KEEP_TIMERS: &[&str] = &[
    "logrotate.timer",
    "systemd-tmpfiles-clean.timer",
    "fstrim.timer",
    "certbot.timer",
    "snap.certbot.renew.timer",
];
/// Directories holding locally defined systemd units.
const LOCAL_UNIT_DIRS: &[&str] = &[
    "/etc/systemd/system",
    "/run/systemd/system",
    "/etc/systemd/user",
    "/usr/local/lib/systemd/system",
];
/// Unit types that start a service by themselves: on a schedule, or when a
/// watched path changes.
const TRIGGER_UNITS: &[&str] = &["timer", "path"];
/// Per-user unit directories, relative to a home.
const USER_UNIT_DIRS: &[&str] = &[".config/systemd/user", ".local/share/systemd/user"];
/// Per-user lingering flags: a lingering user's timers run without a login.
const LINGER: &str = "/var/lib/systemd/linger";

/// Everything scheduled on the box.
#[derive(Debug, Default)]
struct Inventory {
    /// `path:line` for each active cron-style line.
    cron_lines: Vec<String>,
    /// `atq` output, one job per line.
    at_jobs: Vec<String>,
    /// Timer units that would be masked.
    timers: Vec<String>,
    /// Locally defined `.timer` and `.path` files.
    custom_units: Vec<PathBuf>,
    /// Lingering users.
    lingering: Vec<String>,
    /// Scheduler daemons present.
    daemons: Vec<&'static str>,
}

impl Inventory {
    /// Whether nothing is scheduled.
    fn is_empty(&self) -> bool {
        self.cron_lines.is_empty()
            && self.at_jobs.is_empty()
            && self.timers.is_empty()
            && self.custom_units.is_empty()
            && self.lingering.is_empty()
            && self.daemons.is_empty()
    }
}

/// Archive, then on explicit yeses stop schedulers and delete their jobs.
pub fn run(ctx: &DefenderContext) -> Result {
    let inv = inventory();
    if inv.is_empty() {
        ctx.log_msg("[✓] No schedulers, jobs or removable timers found");
        return Ok(());
    }
    println!(
        "[+] {} cron line(s), {} at job(s), {} timer(s) outside the keep list, \
         {} custom timer/path unit(s), {} lingering user(s)",
        inv.cron_lines.len(),
        inv.at_jobs.len(),
        inv.timers.len(),
        inv.custom_units.len(),
        inv.lingering.len()
    );

    let can_change = ctx.interactive() && require_root().is_ok();
    if ctx.interactive() && !can_change {
        println!("[!] Not running as root — schedulers are listed, not stopped.");
    }
    let approved = can_change
        && prompt_yes(&format!(
            "[?] Archive every scheduled job, then stop and mask {}? Anything a scored \
             service runs from cron stops too. (y/N)",
            if inv.daemons.is_empty() {
                "the schedulers".to_string()
            } else {
                inv.daemons.join(" ")
            }
        ))?;
    if !approved {
        report(ctx, &inv);
        return Ok(());
    }

    let Some(archive) = write_archive(ctx, &inv) else {
        ctx.log_msg("[!] Archive failed — nothing was stopped or deleted");
        report(ctx, &inv);
        return Ok(());
    };
    ctx.log_msg(&format!("[+] Jobs archived to {}", archive.display()));

    if !inv.daemons.is_empty() {
        mask(ctx, &inv.daemons);
    }

    if !inv.timers.is_empty()
        && prompt_yes(&format!(
            "[?] Mask these timers? Kept: {}\n    {}\n    (y/N)",
            KEEP_TIMERS.join(" "),
            inv.timers.join("\n    ")
        ))?
    {
        let names: Vec<&str> = inv.timers.iter().map(String::as_str).collect();
        mask(ctx, &names);
    }

    let doomed = deletable(&inv, &PkgVerifier::new());
    if !doomed.is_empty()
        && prompt_yes(&format!(
            "[?] Delete {} job file(s), custom timer/path unit(s) and linger flag(s)? \
             Packaged files that are unchanged stay. Copies are in {}. (y/N)",
            doomed.len(),
            archive.display()
        ))?
    {
        for path in &doomed {
            ctx.remove_path_logged(path);
        }
        ctx.run_remediation(&["systemctl", "daemon-reload"]);
    }
    ctx.log_msg("[✓] Scheduler shutdown complete");
    Ok(())
}

/// Collect everything scheduled.
fn inventory() -> Inventory {
    let mut files: Vec<PathBuf> = CRON_FILES.iter().map(PathBuf::from).collect();
    for dir in CRON_DIRS {
        files.extend(
            walkdir::WalkDir::new(dir)
                .into_iter()
                .flatten()
                .filter(|e| e.file_type().is_file())
                .map(|e| e.into_path()),
        );
    }
    let cron_lines = files
        .iter()
        .flat_map(|f| {
            let text = read_text_file(f).unwrap_or_default();
            job_lines(&text)
                .into_iter()
                .map(|l| format!("{}:{l}", f.display()))
                .collect::<Vec<_>>()
        })
        .collect();

    let at_jobs = output("atq", &[])
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(str::to_string)
        .collect();

    let listed = output(
        "systemctl",
        &[
            "list-unit-files",
            "--type=timer",
            "--no-legend",
            "--plain",
            "--no-pager",
        ],
    ) + &output(
        "systemctl",
        &[
            "list-units",
            "--all",
            "--type=timer",
            "--no-legend",
            "--plain",
            "--no-pager",
        ],
    );
    let timers = timers_to_mask(&listed);

    let mut custom_units = Vec::new();
    let mut unit_dirs: Vec<PathBuf> = LOCAL_UNIT_DIRS.iter().map(PathBuf::from).collect();
    unit_dirs.extend(user_unit_dirs());
    for dir in unit_dirs {
        custom_units.extend(
            walkdir::WalkDir::new(dir)
                .into_iter()
                .flatten()
                .filter(|e| e.file_type().is_file())
                .map(|e| e.into_path())
                .filter(|p| is_trigger_unit(p)),
        );
    }

    let lingering = std::fs::read_dir(LINGER)
        .into_iter()
        .flatten()
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();

    let present = output(
        "systemctl",
        &["list-unit-files", "--no-legend", "--plain", "--no-pager"],
    );
    let daemons = SCHED_UNITS
        .iter()
        .copied()
        .filter(|u| {
            present
                .lines()
                .any(|l| l.split_whitespace().next() == Some(u))
        })
        .collect();

    Inventory {
        cron_lines,
        at_jobs,
        timers,
        custom_units,
        lingering,
        daemons,
    }
}

/// Non-blank, non-comment lines of a cron-style file.
pub fn job_lines(text: &str) -> Vec<&str> {
    text.lines()
        .filter(|l| {
            let t = l.trim();
            !t.is_empty() && !t.starts_with('#')
        })
        .collect()
}

/// Timer names from `systemctl list-unit-files`/`list-units` output that
/// would be masked: real (non-template) timers outside [`KEEP_TIMERS`], and
/// not already masked.
pub fn timers_to_mask(listing: &str) -> Vec<String> {
    let mut masked = BTreeSet::new();
    let mut names = BTreeSet::new();
    for line in listing.lines() {
        let mut fields = line.split_whitespace();
        let Some(name) = fields.next() else { continue };
        if !name.ends_with(".timer") || name.contains("@.") {
            continue;
        }
        if fields.any(|f| f == "masked") {
            masked.insert(name);
        }
        names.insert(name);
    }
    names
        .into_iter()
        .filter(|n| !KEEP_TIMERS.contains(n) && !masked.contains(n) && *n != "anacron.timer")
        .map(str::to_string)
        .collect()
}

/// Whether `path` is a `.timer` or `.path` unit file.
pub fn is_trigger_unit(path: &Path) -> bool {
    path.extension()
        .and_then(|x| x.to_str())
        .is_some_and(|x| TRIGGER_UNITS.contains(&x))
}

/// The per-user unit directories of every home in `/etc/passwd`, `/home/*`
/// included for accounts that live elsewhere (LDAP, SSSD).
fn user_unit_dirs() -> Vec<PathBuf> {
    let passwd = read_text_file(Path::new("/etc/passwd")).unwrap_or_default();
    let mut homes: BTreeSet<PathBuf> = passwd_homes(&passwd).into_iter().collect();
    homes.insert(root_home());
    homes.extend(
        std::fs::read_dir("/home")
            .into_iter()
            .flatten()
            .flatten()
            .map(|e| e.path()),
    );
    homes
        .into_iter()
        .flat_map(|h| USER_UNIT_DIRS.iter().map(move |d| h.join(d)))
        .collect()
}

/// Home directories in `/etc/passwd` text, except `/` and the nonexistent
/// placeholders service accounts use.
pub fn passwd_homes(passwd: &str) -> Vec<PathBuf> {
    passwd
        .lines()
        .filter_map(|l| l.split(':').nth(5))
        .filter(|h| h.starts_with('/') && *h != "/" && *h != "/nonexistent")
        .map(PathBuf::from)
        .collect()
}

/// Root's home directory from `/etc/passwd`, `/root` if not listed.
fn root_home() -> PathBuf {
    read_text_file(Path::new("/etc/passwd"))
        .unwrap_or_default()
        .lines()
        .find_map(|l| {
            let f: Vec<&str> = l.split(':').collect();
            (f.first() == Some(&"root")).then(|| f.get(5).map(PathBuf::from))?
        })
        .unwrap_or_else(|| PathBuf::from("/root"))
}

/// Stdout of a command, empty on failure.
fn output(cmd: &str, args: &[&str]) -> String {
    Command::new(cmd)
        .args(args)
        .stderr(Stdio::null())
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
        .unwrap_or_default()
}

/// Write the summary and copies. Returns the archive directory, or `None`
/// if any part could not be written.
fn write_archive(ctx: &DefenderContext, inv: &Inventory) -> Option<PathBuf> {
    use std::os::unix::fs::DirBuilderExt;

    let top = root_home().join("scheduled_jobs_archive");
    let dir = top.join(chrono::Local::now().format("%Y%m%d-%H%M%S").to_string());
    let files = dir.join("files");
    let made = std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&files);
    if let Err(e) = made {
        ctx.log_msg(&format!("[!] Cannot create {}: {e}", files.display()));
        return None;
    }

    let mut summary = String::from("== Active cron-style entries ==\n");
    for l in &inv.cron_lines {
        summary.push_str(l);
        summary.push('\n');
    }
    summary.push_str("\n== at jobs ==\n");
    for job in &inv.at_jobs {
        summary.push_str(&format!("--- {job}\n"));
        if let Some(id) = job.split_whitespace().next() {
            summary.push_str(&output("at", &["-c", id]));
        }
    }
    summary.push_str("\n== systemd timers ==\n");
    summary.push_str(&output(
        "systemctl",
        &["list-timers", "--all", "--no-pager"],
    ));
    summary.push_str("\n== custom timer files ==\n");
    for t in &inv.custom_units {
        summary.push_str(&format!("{}\n", t.display()));
    }
    summary.push_str("\n== lingering users ==\n");
    for u in &inv.lingering {
        summary.push_str(&format!("{u}\n"));
    }
    if let Err(e) = write_private(&dir.join("JOBS_SUMMARY.txt"), &summary) {
        ctx.log_msg(&format!("[!] Cannot write the job summary: {e}"));
        return None;
    }

    let mut copy: Vec<PathBuf> = SCHED_PATHS.iter().map(PathBuf::from).collect();
    copy.push(PathBuf::from(LINGER));
    for t in &inv.custom_units {
        copy.push(t.clone());
        copy.push(t.with_extension("service"));
    }
    for path in copy.iter().filter(|p| std::fs::symlink_metadata(p).is_ok()) {
        let ok = Command::new("cp")
            .arg("-a")
            .arg("--parents")
            .arg(path)
            .arg(&files)
            .status()
            .is_ok_and(|s| s.success());
        if !ok {
            ctx.log_msg(&format!("[!] Could not archive {}", path.display()));
            return None;
        }
    }
    Some(dir)
}

/// Write `text` to a new file only root can read.
fn write_private(path: &Path, text: &str) -> std::io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?
        .write_all(text.as_bytes())
}

/// `systemctl disable --now` then `mask` each unit on its own, so one
/// missing unit does not stop the rest, and say which are still active.
fn mask(ctx: &DefenderContext, units: &[&str]) {
    for unit in units {
        ctx.run_remediation(&["systemctl", "disable", "--now", unit]);
        ctx.run_remediation(&["systemctl", "mask", unit]);
        if check_active(unit) {
            ctx.log_msg(&format!("[!] {unit} is still active after masking"));
        }
    }
}

/// Files removed in the last stage: every file (not directory) under
/// [`SCHED_PATHS`] except unchanged packaged ones, plus custom units and
/// linger flags.
fn deletable(inv: &Inventory, verifier: &PkgVerifier) -> Vec<PathBuf> {
    let files: Vec<PathBuf> = SCHED_PATHS
        .iter()
        .flat_map(|p| {
            walkdir::WalkDir::new(p)
                .follow_links(false)
                .into_iter()
                .flatten()
                .filter(|e| !e.file_type().is_dir())
                .map(|e| e.into_path())
        })
        .collect();
    verifier.prime(&files);
    let mut paths: Vec<PathBuf> = files
        .into_iter()
        .filter(|p| !(p.is_file() && verifier.is_pristine(p)))
        .collect();
    paths.extend(inv.custom_units.iter().cloned());
    paths.extend(inv.lingering.iter().map(|u| Path::new(LINGER).join(u)));
    paths
}

/// Emit one finding summarising what is scheduled.
fn report(ctx: &DefenderContext, inv: &Inventory) {
    let mut detail = Vec::new();
    detail.extend(inv.cron_lines.iter().take(20).cloned());
    detail.extend(inv.at_jobs.iter().map(|j| format!("at: {j}")));
    detail.extend(inv.timers.iter().map(|t| format!("timer: {t}")));
    detail.extend(
        inv.custom_units
            .iter()
            .map(|t| format!("custom unit: {}", t.display())),
    );
    detail.extend(inv.lingering.iter().map(|u| format!("lingering: {u}")));
    ctx.emit(
        Finding::new(
            Severity::Medium,
            "schedulers",
            format!(
                "Schedulers are running: {} cron line(s), {} at job(s), {} timer(s)",
                inv.cron_lines.len(),
                inv.at_jobs.len(),
                inv.timers.len()
            ),
            detail.join("\n"),
        )
        .with_verdict(
            Verdict::Investigate,
            "Scheduled jobs are the usual way an attacker comes back after cleanup. \
             If nothing scored depends on them, archive and stop them.",
        )
        .with_action(Action::Manual(
            "linux-defender system-hardening --purge-schedulers".into(),
        )),
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn comments_and_blank_lines_are_not_jobs() {
        let crontab = "# m h dom mon dow\nSHELL=/bin/sh\n\n  # indented\n*/5 * * * * root /tmp/x\n";
        assert_eq!(
            job_lines(crontab),
            vec!["SHELL=/bin/sh", "*/5 * * * * root /tmp/x"]
        );
    }

    #[test]
    fn kept_templated_and_masked_timers_are_not_masked() {
        let listing = "\
apt-daily.timer enabled enabled
logrotate.timer enabled enabled
fstrim.timer enabled enabled
systemd-tmpfiles-clean.timer static -
evil.timer enabled enabled
e2scrub@.timer static -
motd-news.timer masked enabled
apt-daily.timer loaded active waiting apt-daily.timer
anacron.timer enabled enabled
";
        assert_eq!(
            timers_to_mask(listing),
            vec!["apt-daily.timer", "evil.timer"]
        );
    }

    #[test]
    fn homes_come_from_passwd_and_path_units_count() {
        let passwd = "root:x:0:0::/root:/bin/bash\n\
                      daemon:x:1:1::/usr/sbin:/usr/sbin/nologin\n\
                      nobody:x:65534:65534::/nonexistent:/usr/sbin/nologin\n\
                      svc:x:999:999::/:/bin/false\n\
                      alice:x:1001:1001::/srv/alice:/bin/bash\n";
        assert_eq!(
            passwd_homes(passwd),
            vec![
                PathBuf::from("/root"),
                PathBuf::from("/usr/sbin"),
                PathBuf::from("/srv/alice")
            ]
        );
        assert!(is_trigger_unit(Path::new("/etc/systemd/system/x.path")));
        assert!(is_trigger_unit(Path::new("/etc/systemd/system/x.timer")));
        assert!(!is_trigger_unit(Path::new("/etc/systemd/system/x.service")));
    }

    #[test]
    fn certificate_renewal_keeps_running() {
        assert!(KEEP_TIMERS.contains(&"certbot.timer"));
        assert!(timers_to_mask("certbot.timer enabled enabled\n").is_empty());
    }
}
