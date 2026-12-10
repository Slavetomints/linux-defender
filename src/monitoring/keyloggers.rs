//! Keystroke and terminal capture.
//!
//! Three live signs that someone is reading what is typed on this box:
//!
//! - A process attached with `ptrace` to another (`TracerPid` in its status).
//!   A tracer reads the tracee's memory and system calls, so one attached to a
//!   shell, `sshd` or `sudo` sees passwords as they are typed. Debuggers this
//!   tool's own ancestors run (an operator's `strace` session around it) are
//!   left out.
//! - A running terminal or keystroke recorder (`logkeys`, `ttysnoop`, ...).
//!   `script` is on the list too: it is ordinary, but it records a whole
//!   terminal session, typed passwords included.
//! - A process holding a keyboard or mouse device (`/dev/input/event*`) open
//!   that is not a display server, compositor, `systemd-logind` or another
//!   known input consumer running from a system path. Reading those devices
//!   sees every key pressed at the console, below any terminal.
//!
//! Read-only. Findings carry the `kill` to run.

use std::collections::HashSet;
use std::path::Path;

use crate::core::scan::read_text_file;
use crate::core::{Action, DefenderContext, Finding, Result, Severity, Verdict};

/// Process names (`comm`) of terminal and keystroke recorders.
const SNIFFERS: &[&str] = &[
    "logkeys",
    "lkl",
    "keylogger",
    "ttysnoop",
    "ttyrec",
    "script",
    "sniffkeys",
    "pykeylogger",
];

/// Process names (`comm`, which the kernel cuts at 15 bytes) that read
/// input devices as their job.
const INPUT_READERS: &[&str] = &[
    "Xorg",
    "X",
    "Xwayland",
    "gnome-shell",
    "kwin_wayland",
    "kwin_wayland_wr",
    "mutter",
    "weston",
    "sway",
    "Hyprland",
    "labwc",
    "wayfire",
    "systemd-logind",
    "acpid",
    "thd",
    "gpm",
    "brltty",
    "inputattach",
    "gsd-power",
    "gsd-media-keys",
];
/// Where input device nodes live.
const INPUT_DEVICES: &str = "/dev/input/event";
/// Executable prefixes an expected input reader runs from.
const SYSTEM_EXE_PREFIXES: &[&str] = &["/usr/", "/lib/", "/bin/", "/sbin/"];

/// A live process, as much of it as this check needs.
#[derive(Debug, Clone)]
pub struct Proc {
    /// Process id.
    pub pid: u32,
    /// Short name from `/proc/<pid>/comm`.
    pub comm: String,
    /// Executable path, or empty when unreadable.
    pub exe: String,
    /// The process tracing this one, 0 for none.
    pub tracer: u32,
    /// Parent process id.
    pub ppid: u32,
    /// Whether it holds a `/dev/input/event*` device open.
    pub reads_input: bool,
}

/// Report foreign `ptrace` tracers and known keystroke recorders.
pub fn run(ctx: &DefenderContext) -> Result {
    let procs: Vec<Proc> = pids().into_iter().filter_map(read_proc).collect();
    let ancestors = ancestors_of(std::process::id(), &procs);

    let mut flagged = 0;
    for p in foreign_traces(&procs, &ancestors) {
        let tracer = procs.iter().find(|t| t.pid == p.tracer);
        flagged += 1;
        report_trace(ctx, p, tracer);
    }
    for p in sniffers(&procs, &ancestors) {
        flagged += 1;
        report_sniffer(ctx, p);
    }
    for p in input_readers(&procs) {
        flagged += 1;
        report_input_reader(ctx, p);
    }

    ctx.log_msg(&format!(
        "[✓] Keystroke capture check: {} process(es) inspected, {flagged} finding(s)",
        procs.len()
    ));
    Ok(())
}

/// Processes that may capture a secret typed into this one, described for
/// the operator. For callers about to read a password.
///
/// Stricter than [`run`]: an ancestor is not given the benefit of the doubt.
/// An attacker who puts `exec strace -f -o /tmp/.k bash` or `script` into
/// root's `.bashrc` becomes an ancestor of everything the operator runs, so
/// here a traced ancestor (this process included) and a recorder anywhere in
/// the chain both count.
pub fn capture_suspects() -> Vec<String> {
    let procs: Vec<Proc> = pids().into_iter().filter_map(read_proc).collect();
    let ancestors = ancestors_of(std::process::id(), &procs);
    secret_capture(&procs, &ancestors)
        .into_iter()
        .map(|p| {
            if p.tracer != 0 {
                format!("{} (pid {}) is traced by pid {}", p.comm, p.pid, p.tracer)
            } else if p.reads_input && !SNIFFERS.contains(&p.comm.as_str()) {
                format!("{} (pid {}) reads keyboard devices", p.comm, p.pid)
            } else {
                format!("recorder {} (pid {}) is running", p.comm, p.pid)
            }
        })
        .collect()
}

/// Every process that could read a secret typed under `ancestors`: foreign
/// tracers, traced ancestors, recorders whether or not they are ancestors,
/// and unexpected input device readers. Sorted by pid, each once.
pub fn secret_capture<'a>(procs: &'a [Proc], ancestors: &HashSet<u32>) -> Vec<&'a Proc> {
    let mut found: Vec<&Proc> = procs
        .iter()
        .filter(|p| {
            let traced =
                p.tracer != 0 && (ancestors.contains(&p.pid) || !ancestors.contains(&p.tracer));
            traced || SNIFFERS.contains(&p.comm.as_str()) || unexpected_input_reader(p)
        })
        .collect();
    found.sort_by_key(|p| p.pid);
    found.dedup_by_key(|p| p.pid);
    found
}

/// Numeric entries of `/proc`.
fn pids() -> Vec<u32> {
    std::fs::read_dir("/proc")
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| e.file_name().to_str()?.parse().ok())
        .collect()
}

/// Read one process from `/proc`, or `None` if it exited meanwhile.
fn read_proc(pid: u32) -> Option<Proc> {
    let status = read_text_file(Path::new(&format!("/proc/{pid}/status")))?;
    let comm = read_text_file(Path::new(&format!("/proc/{pid}/comm")))
        .map(|c| c.trim().to_string())
        .unwrap_or_default();
    let exe = std::fs::read_link(format!("/proc/{pid}/exe"))
        .map(|p| p.display().to_string())
        .unwrap_or_default();
    Some(Proc {
        pid,
        comm,
        exe,
        tracer: status_field(&status, "TracerPid:").unwrap_or(0),
        ppid: status_field(&status, "PPid:").unwrap_or(0),
        reads_input: holds_input_device(pid),
    })
}

/// Whether `pid` has a `/dev/input/event*` device open. Unreadable fd
/// tables (another user's, without root) count as no.
fn holds_input_device(pid: u32) -> bool {
    std::fs::read_dir(format!("/proc/{pid}/fd"))
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|fd| std::fs::read_link(fd.path()).ok())
        .any(|t| t.to_string_lossy().starts_with(INPUT_DEVICES))
}

/// Whether `p` reads input devices without being a known consumer running
/// from a system path. The name alone is not trusted: a renamed payload in
/// `/tmp` called `Xorg` still counts.
pub fn unexpected_input_reader(p: &Proc) -> bool {
    let expected = INPUT_READERS.contains(&p.comm.as_str())
        && SYSTEM_EXE_PREFIXES.iter().any(|d| p.exe.starts_with(d));
    p.reads_input && !expected
}

/// Processes reading input devices that are not expected to.
pub fn input_readers(procs: &[Proc]) -> Vec<&Proc> {
    procs
        .iter()
        .filter(|p| unexpected_input_reader(p))
        .collect()
}

/// A numeric field from `/proc/<pid>/status` text.
pub fn status_field(status: &str, key: &str) -> Option<u32> {
    status
        .lines()
        .find_map(|l| l.strip_prefix(key))
        .and_then(|v| v.trim().parse().ok())
}

/// `pid` and every process above it, following `PPid`.
pub fn ancestors_of(pid: u32, procs: &[Proc]) -> HashSet<u32> {
    let mut seen = HashSet::new();
    let mut cur = pid;
    while cur != 0 && seen.insert(cur) {
        cur = procs.iter().find(|p| p.pid == cur).map_or(0, |p| p.ppid);
    }
    seen
}

/// Traced processes whose tracer is not one of `ancestors`.
pub fn foreign_traces<'a>(procs: &'a [Proc], ancestors: &HashSet<u32>) -> Vec<&'a Proc> {
    procs
        .iter()
        .filter(|p| p.tracer != 0 && !ancestors.contains(&p.tracer))
        .collect()
}

/// Known recorders that are not one of `ancestors`.
pub fn sniffers<'a>(procs: &'a [Proc], ancestors: &HashSet<u32>) -> Vec<&'a Proc> {
    procs
        .iter()
        .filter(|p| SNIFFERS.contains(&p.comm.as_str()) && !ancestors.contains(&p.pid))
        .collect()
}

/// Emit a finding for a traced process.
fn report_trace(ctx: &DefenderContext, traced: &Proc, tracer: Option<&Proc>) {
    let (tcomm, texe) = tracer.map_or(("?", "?"), |t| (t.comm.as_str(), t.exe.as_str()));
    ctx.emit(
        Finding::new(
            Severity::High,
            "keyloggers",
            format!(
                "{} (pid {}) is traced by {tcomm} (pid {})",
                traced.comm, traced.pid, traced.tracer
            ),
            format!(
                "traced: {} pid {} ({})\ntracer: {tcomm} pid {} ({texe})",
                traced.comm, traced.pid, traced.exe, traced.tracer
            ),
        )
        .with_context("tracer exe", texe.to_string())
        .with_verdict(
            Verdict::Investigate,
            "A tracer reads the traced process's memory and syscalls, including passwords \
             typed into it. If no one here is debugging it, kill the tracer.",
        )
        .with_action(Action::Manual(format!("kill -9 {}", traced.tracer))),
    );
}

/// Emit a finding for an unexpected input device reader.
fn report_input_reader(ctx: &DefenderContext, p: &Proc) {
    ctx.emit(
        Finding::new(
            Severity::High,
            "keyloggers",
            format!("{} (pid {}) reads keyboard/mouse devices", p.comm, p.pid),
            format!(
                "pid: {}\ncomm: {}\nexe: {}\nholds: {INPUT_DEVICES}*",
                p.pid, p.comm, p.exe
            ),
        )
        .with_context("exe", p.exe.clone())
        .with_verdict(
            Verdict::Investigate,
            "Reading /dev/input sees every key pressed at the console. Display servers \
             and logind do this; anything else is a keylogger until shown otherwise.",
        )
        .with_action(Action::Manual(format!(
            "ls -l /proc/{}/fd | grep input ; kill -9 {}",
            p.pid, p.pid
        ))),
    );
}

/// Emit a finding for a keystroke recorder.
fn report_sniffer(ctx: &DefenderContext, p: &Proc) {
    ctx.emit(
        Finding::new(
            Severity::High,
            "keyloggers",
            format!(
                "Terminal/keystroke recorder running: {} (pid {})",
                p.comm, p.pid
            ),
            format!("pid: {}\ncomm: {}\nexe: {}", p.pid, p.comm, p.exe),
        )
        .with_context("exe", p.exe.clone())
        .with_verdict(
            Verdict::Investigate,
            "This program records what is typed in a terminal. Kill it unless an \
             operator started it on purpose, and do not type passwords until it is gone.",
        )
        .with_action(Action::Manual(format!("kill -9 {}", p.pid))),
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    fn proc(pid: u32, ppid: u32, comm: &str, tracer: u32) -> Proc {
        Proc {
            pid,
            comm: comm.to_string(),
            exe: String::new(),
            tracer,
            ppid,
            reads_input: false,
        }
    }

    #[test]
    fn only_known_readers_from_system_paths_may_hold_input_devices() {
        let reader = |comm: &str, exe: &str| Proc {
            exe: exe.to_string(),
            reads_input: true,
            ..proc(10, 1, comm, 0)
        };
        assert!(!unexpected_input_reader(&reader(
            "Xorg",
            "/usr/lib/xorg/Xorg"
        )));
        assert!(!unexpected_input_reader(&reader(
            "systemd-logind",
            "/usr/lib/systemd/systemd-logind"
        )));
        assert!(unexpected_input_reader(&reader("Xorg", "/tmp/.x/Xorg")));
        assert!(unexpected_input_reader(&reader(
            "python3",
            "/usr/bin/python3.12"
        )));
        assert!(!unexpected_input_reader(&proc(11, 1, "python3", 0)));
        let procs = vec![reader("evtest", "/usr/bin/evtest")];
        assert_eq!(secret_capture(&procs, &HashSet::new()).len(), 1);
    }

    #[test]
    fn status_fields_parse() {
        let status = "Name:\tbash\nPPid:\t10\nTracerPid:\t0\n";
        assert_eq!(status_field(status, "PPid:"), Some(10));
        assert_eq!(status_field(status, "TracerPid:"), Some(0));
        assert_eq!(status_field(status, "Uid:"), None);
    }

    #[test]
    fn ancestors_follow_ppid_to_init() {
        let procs = vec![
            proc(1, 0, "init", 0),
            proc(10, 1, "sshd", 0),
            proc(20, 10, "bash", 0),
        ];
        assert_eq!(ancestors_of(20, &procs), HashSet::from([20, 10, 1]));
    }

    #[test]
    fn a_ppid_cycle_terminates() {
        let procs = vec![proc(5, 6, "a", 0), proc(6, 5, "b", 0)];
        assert_eq!(ancestors_of(5, &procs).len(), 2);
    }

    #[test]
    fn our_own_debugger_is_not_foreign() {
        let procs = vec![
            proc(100, 1, "strace", 0),
            proc(101, 100, "linux-defender", 100),
            proc(200, 1, "sshd", 300),
        ];
        let ours = ancestors_of(101, &procs);
        let found = foreign_traces(&procs, &ours);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].pid, 200);
    }

    #[test]
    fn an_ancestor_tracer_or_recorder_counts_before_a_password() {
        // .bashrc ran `exec strace -f bash`, then `script`, then us.
        let procs = vec![
            proc(1, 0, "init", 0),
            proc(100, 1, "strace", 0),
            proc(101, 100, "bash", 100),
            proc(102, 101, "script", 100),
            proc(103, 102, "linux-defender", 100),
            proc(200, 1, "sshd", 0),
        ];
        let ours = ancestors_of(103, &procs);
        // The general check trusts all of that...
        assert!(foreign_traces(&procs, &ours).is_empty());
        assert!(sniffers(&procs, &ours).is_empty());
        // ...the password check does not.
        let pids: Vec<u32> = secret_capture(&procs, &ours)
            .iter()
            .map(|p| p.pid)
            .collect();
        assert_eq!(pids, vec![101, 102, 103]);
    }

    #[test]
    fn recorders_are_found_by_name() {
        let procs = vec![proc(50, 1, "logkeys", 0), proc(51, 1, "bash", 0)];
        let found = sniffers(&procs, &HashSet::new());
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].comm, "logkeys");
    }
}
