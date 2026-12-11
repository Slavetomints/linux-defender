//! Processes hidden from `/proc`.
//!
//! `rootkit_cross_check` compares `/proc` with `ps`, but `ps` reads `/proc`
//! itself, so a rootkit that filters the `/proc` directory listing hides a
//! process from both and the two agree. This asks the kernel directly instead:
//! `kill(pid, 0)` delivers no signal but reports whether the PID exists, and
//! `getpgid` and `getsid` are asked too in case `kill` is hooked. Every
//! PID up to `pid_max` that exists but is missing from the `/proc` listing is
//! checked further:
//!
//! - `/proc/<pid>` can still be opened and its `Tgid` is the PID itself: the
//!   process is filtered out of the listing (`getdents` hook). Threads also
//!   answer `kill` and are absent from the listing, which is why `Tgid` is
//!   checked.
//! - `/proc/<pid>` cannot be opened at all: the lookup is hooked too.
//!
//! Candidates are confirmed a second time after a short pause, so a process
//! that started or exited during the sweep is not reported.

use std::collections::HashSet;
use std::path::Path;
use std::time::Duration;

use crate::core::scan::read_text_file;
use crate::core::{Action, DefenderContext, Finding, Result, Severity, Verdict, require_root};

/// Highest PID the kernel will hand out.
const PID_MAX: &str = "/proc/sys/kernel/pid_max";
/// Ceiling on the sweep, in case `pid_max` is unreadable or absurd.
const PID_SWEEP_LIMIT: i32 = 4_194_304;
/// Pause before confirming candidates, to let short-lived processes settle.
const CONFIRM_DELAY: Duration = Duration::from_millis(200);

/// How a live PID is hidden.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Hiding {
    /// Missing from the `/proc` listing, but `/proc/<pid>` opens.
    Listing,
    /// `/proc/<pid>` cannot be opened either.
    Lookup,
}

/// Find live processes the `/proc` filesystem does not show.
pub fn run(ctx: &DefenderContext) -> Result {
    let mounts = read_text_file(Path::new("/proc/mounts")).unwrap_or_default();
    if require_root().is_err() && proc_hides_pids(&mounts) {
        ctx.log_msg(
            "[!] /proc is mounted with hidepid and this is not root — \
             other users' processes are hidden by design; skipping hidden PID sweep",
        );
        return Ok(());
    }

    let max = read_text_file(Path::new(PID_MAX))
        .and_then(|t| t.trim().parse().ok())
        .unwrap_or(32_768)
        .min(PID_SWEEP_LIMIT);

    let candidates = sweep(max);
    if !candidates.is_empty() {
        std::thread::sleep(CONFIRM_DELAY);
    }
    // Confirm against a fresh listing so a process that started in between counts as listed.
    let listed = listed_pids();
    let hidden: Vec<(i32, Hiding)> = candidates
        .into_iter()
        .filter(|pid| pid_exists(*pid) && !listed.contains(pid))
        .filter_map(|pid| classify(pid, status_tgid(pid)).map(|h| (pid, h)))
        .collect();

    for (pid, how) in &hidden {
        report(ctx, *pid, *how);
    }
    ctx.log_msg(&format!(
        "[✓] Hidden PID sweep up to {max}: {} hidden process(es)",
        hidden.len()
    ));
    Ok(())
}

/// Whether `/proc` is mounted with a `hidepid` option that hides other users'
/// processes, from `/proc/mounts` text.
pub fn proc_hides_pids(mounts: &str) -> bool {
    mounts
        .lines()
        .filter(|l| l.split_whitespace().nth(1) == Some("/proc"))
        .filter_map(|l| l.split_whitespace().nth(3))
        .flat_map(|opts| opts.split(','))
        .filter_map(|o| o.strip_prefix("hidepid="))
        .any(|v| !matches!(v, "0" | "off"))
}

/// PIDs that exist but are absent from the `/proc` listing.
fn sweep(max: i32) -> Vec<i32> {
    let listed = listed_pids();
    (2..=max)
        .filter(|pid| !listed.contains(pid) && pid_exists(*pid))
        .collect()
}

/// Numeric entries in the `/proc` directory listing.
fn listed_pids() -> HashSet<i32> {
    std::fs::read_dir("/proc")
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| e.file_name().to_str()?.parse().ok())
        .collect()
}

/// Whether the kernel has a task with this PID.
///
/// A rootkit that hides a process usually hooks `kill` as well, so that
/// `kill(pid, 0)` says `ESRCH`. Like unhide, this asks two more syscalls
/// from other parts of the kernel when `kill` says no: hooking every one of
/// them is rarer. Each reports a missing task as `ESRCH`; any other answer,
/// `EPERM` included, means the task exists.
fn pid_exists(pid: i32) -> bool {
    let exists = |rc: libc::c_int| {
        rc >= 0 || std::io::Error::last_os_error().raw_os_error() != Some(libc::ESRCH)
    };
    // SAFETY: signal 0 performs only the existence and permission check;
    // getpgid and getsid only read the task's ids.
    exists(unsafe { libc::kill(pid, 0) })
        || exists(unsafe { libc::getpgid(pid) })
        || exists(unsafe { libc::getsid(pid) })
}

/// The `Tgid` field of `/proc/<pid>/status`: `Some(None)` when the file opens
/// but has no parsable field, `None` when it cannot be opened.
fn status_tgid(pid: i32) -> Option<Option<i32>> {
    let text = read_text_file(Path::new(&format!("/proc/{pid}/status")))?;
    Some(parse_tgid(&text))
}

/// The thread group id from `/proc/<pid>/status` text.
pub fn parse_tgid(status: &str) -> Option<i32> {
    status
        .lines()
        .find_map(|l| l.strip_prefix("Tgid:"))
        .and_then(|v| v.trim().parse().ok())
}

/// Decide how a live, unlisted PID is hidden, from its status file: `None`
/// when `/proc/<pid>/status` cannot be opened, otherwise its `Tgid`. Threads
/// (their thread group id differs from the PID) are not hidden.
pub fn classify(pid: i32, status: Option<Option<i32>>) -> Option<Hiding> {
    match status {
        None => Some(Hiding::Lookup),
        Some(Some(tgid)) if tgid != pid => None,
        Some(_) => Some(Hiding::Listing),
    }
}

/// Emit one finding.
fn report(ctx: &DefenderContext, pid: i32, how: Hiding) {
    let (what, detail) = match how {
        Hiding::Listing => (
            "hidden from the /proc listing",
            format!(
                "PID {pid} exists (kill, getpgid or getsid) and /proc/{pid} opens, but the /proc \
                 directory listing leaves it out, so ps and top cannot see it."
            ),
        ),
        Hiding::Lookup => (
            "hidden from /proc entirely",
            format!(
                "PID {pid} exists (kill, getpgid or getsid) but /proc/{pid} cannot be opened. The \
                 kernel's view of processes is being filtered."
            ),
        ),
    };
    ctx.emit(
        Finding::new(
            Severity::Critical,
            "hidden_pids",
            format!("Process {pid} is {what}"),
            detail,
        )
        .with_context("pid", pid.to_string())
        .with_verdict(
            Verdict::Investigate,
            "Only a rootkit hides a live process from /proc. Read /proc/PID/exe and \
             /proc/PID/cmdline directly if they open, then treat the kernel as \
             compromised: a reboot into known-good media is the reliable cleanup.",
        )
        .with_action(Action::Manual(format!(
            "ls -l /proc/{pid}/exe; kill -9 {pid}"
        ))),
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tgid_is_parsed_from_status() {
        let status =
            "Name:\tbash\nUmask:\t0022\nState:\tS (sleeping)\nTgid:\t4242\nNgid:\t0\nPid:\t4242\n";
        assert_eq!(parse_tgid(status), Some(4242));
        assert_eq!(parse_tgid("Name:\tx\n"), None);
    }

    #[test]
    fn hidepid_is_detected_on_proc_only() {
        let hidden = "proc /proc proc rw,nosuid,nodev,noexec,relatime,hidepid=invisible 0 0\n";
        assert!(proc_hides_pids(hidden));
        let numeric = "proc /proc proc rw,relatime,hidepid=2 0 0\n";
        assert!(proc_hides_pids(numeric));
        let off = "proc /proc proc rw,relatime,hidepid=0 0 0\n";
        assert!(!proc_hides_pids(off));
        let other = "proc /mnt/proc proc rw,hidepid=2 0 0\nproc /proc proc rw 0 0\n";
        assert!(!proc_hides_pids(other));
    }

    #[test]
    fn a_thread_is_not_hidden() {
        assert_eq!(classify(101, Some(Some(100))), None);
    }

    #[test]
    fn a_process_missing_from_the_listing_is_hidden() {
        assert_eq!(classify(100, Some(Some(100))), Some(Hiding::Listing));
        assert_eq!(classify(100, Some(None)), Some(Hiding::Listing));
    }

    #[test]
    fn a_process_that_cannot_be_opened_is_hidden() {
        assert_eq!(classify(100, None), Some(Hiding::Lookup));
    }

    #[test]
    fn this_process_exists_and_is_listed() {
        let me = std::process::id() as i32;
        assert!(pid_exists(me));
        assert!(listed_pids().contains(&me));
    }

    #[test]
    fn a_pid_past_pid_max_does_not_exist() {
        // Above PID_SWEEP_LIMIT, so no kernel hands it out.
        assert!(!pid_exists(PID_SWEEP_LIMIT + 1));
    }
}
