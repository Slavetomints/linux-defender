//! Other people's login sessions.
//!
//! An intruder already logged in can watch the operator work, undo each fix
//! as it lands, or read a password typed at a prompt. `who` reads utmp, which
//! an attacker can edit, and misses sessions with no terminal entirely. This
//! reads `/proc` and treats as a session:
//!
//! - a process on a pseudo-terminal or virtual console that is not ours
//!   (`getty` and `login` are left alone so the console keeps working);
//! - an `sshd` per-session process, including ones with no terminal
//!   (`ssh -N` tunnels, `sftp`, remote commands);
//! - a `tmux` or `screen` server owned by a non-root user, which can outlive
//!   the login that started it;
//! - an outbound `ssh` client run by a regular user, the usual tunnel.
//!
//! This run's own process tree, its session, its ancestors, and any running
//! `dpkg` or `apt` (killing one leaves the package database half-configured)
//! are never touched.
//!
//! Each session is killed only on an explicit yes, and only if every process
//! still has the start time it had in the snapshot (see [`Proc::kill`]): the
//! prompt can wait for minutes, long enough for a pid to be reused. Without a
//! terminal to prompt on (the TUI), sessions are reported with the command to
//! end them.

use std::collections::HashSet;
use std::path::Path;

use crate::core::scan::read_text_file;
use crate::core::{
    Action, DefenderContext, Finding, Result, Severity, Verdict, prompt_yes, require_root,
};

/// Device major numbers of Unix98 pseudo-terminals and virtual consoles.
const PTY_MAJOR: u32 = 136;
/// Device major number of virtual consoles and serial ttys.
const TTY_MAJOR: u32 = 4;
/// Console programs that must keep running for a local login to work.
const CONSOLE_PROGRAMS: &[&str] = &["agetty", "getty", "login"];
/// Package tools that must never be interrupted.
const PACKAGE_TOOLS: &[&str] = &[
    "dpkg",
    "apt",
    "apt-get",
    "aptitude",
    "dpkg-status",
    "rpm",
    "dnf",
    "yum",
];
/// First uid of a regular (non-system) user.
const FIRST_USER_UID: u32 = 1000;

/// A process, as read from `/proc/<pid>/stat` and `status`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Proc {
    /// Process id.
    pub pid: u32,
    /// Parent process id.
    pub ppid: u32,
    /// Session id.
    pub sid: u32,
    /// Controlling terminal device number; 0 for none.
    pub tty: u32,
    /// Kernel command name.
    pub comm: String,
    /// Real uid.
    pub uid: u32,
    /// Command line, arguments joined by spaces.
    pub cmdline: String,
    /// Start time in clock ticks since boot (field 22 of `stat`). With the
    /// pid it names one process for good: a recycled pid starts later.
    pub starttime: Option<u64>,
}

impl Proc {
    /// `SIGKILL` this process, provided its pid still names it.
    ///
    /// The snapshot may be minutes old by the time the operator answers a
    /// prompt, and a pid freed meanwhile can be handed to anything. A pidfd
    /// is opened first, which pins whatever process holds the pid now; its
    /// start time is then compared with the snapshot's and the signal goes
    /// through the pidfd, so the process checked is the process signalled.
    /// Kernels before 5.3 have no pidfd: there the start time is checked
    /// and `kill(2)` sent straight after, which narrows the race to
    /// microseconds instead of closing it.
    pub fn kill(&self) -> std::io::Result<()> {
        use std::io::{Error, ErrorKind};
        let expected = self
            .starttime
            .ok_or_else(|| Error::new(ErrorKind::InvalidData, "start time unknown, not killing"))?;
        let same = || match read_text_file(Path::new(&format!("/proc/{}/stat", self.pid)))
            .and_then(|s| parse_stat(&s))
        {
            Some(now) if now.starttime == Some(expected) => Ok(()),
            Some(_) => Err(Error::other("pid reused by another process")),
            None => Err(Error::from_raw_os_error(libc::ESRCH)),
        };
        let pid = self.pid as libc::pid_t;
        // SAFETY: pidfd_open takes a pid and flags and returns a new fd or -1.
        let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) } as libc::c_int;
        if fd < 0 {
            let err = Error::last_os_error();
            if err.raw_os_error() != Some(libc::ENOSYS) {
                return Err(err);
            }
            same()?;
            // SAFETY: plain kill(2); fails with ESRCH if the process is gone.
            return match unsafe { libc::kill(pid, libc::SIGKILL) } {
                0 => Ok(()),
                _ => Err(Error::last_os_error()),
            };
        }
        // SAFETY: fd was just returned by pidfd_open and is owned here alone.
        let fd = unsafe { <std::os::fd::OwnedFd as std::os::fd::FromRawFd>::from_raw_fd(fd) };
        same()?;
        // SAFETY: fd is a valid pidfd; a null siginfo means a plain kill.
        let rc = unsafe {
            libc::syscall(
                libc::SYS_pidfd_send_signal,
                std::os::fd::AsRawFd::as_raw_fd(&fd),
                libc::SIGKILL,
                std::ptr::null::<libc::siginfo_t>(),
                0,
            )
        };
        if rc == 0 {
            Ok(())
        } else {
            Err(Error::last_os_error())
        }
    }
}

/// What makes a process part of someone else's session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// Attached to a terminal that is not ours.
    Terminal,
    /// An sshd process serving one connection.
    SshdSession,
    /// A tmux or screen server of a regular user.
    Multiplexer,
    /// An outbound ssh client of a regular user.
    SshClient,
}

impl Kind {
    /// Short label for output.
    fn label(self) -> &'static str {
        match self {
            Kind::Terminal => "terminal session",
            Kind::SshdSession => "sshd session",
            Kind::Multiplexer => "detached tmux/screen",
            Kind::SshClient => "outbound ssh client",
        }
    }
}

/// List other login sessions and, interactively, offer to kill each one.
pub fn run(ctx: &DefenderContext) -> Result {
    let procs = snapshot();
    let keep = protected(std::process::id(), &procs);
    let own_ttys: HashSet<u32> = procs
        .iter()
        .filter(|p| keep.contains(&p.pid) && p.tty != 0)
        .map(|p| p.tty)
        .collect();

    let hits: Vec<(&Proc, Kind)> = procs
        .iter()
        .filter(|p| !keep.contains(&p.pid) && p.pid != 1)
        .filter_map(|p| classify(p, &own_ttys).map(|k| (p, k)))
        .collect();
    let sessions = group(&hits);

    if sessions.is_empty() {
        ctx.log_msg("[✓] No other login sessions found");
        return Ok(());
    }

    let can_kill = ctx.interactive() && require_root().is_ok();
    if ctx.interactive() && !can_kill {
        println!("[!] Not running as root — sessions are listed, not killed.");
    }

    let mut killed = 0;
    for session in &sessions {
        let leader = session.leader();
        let approved = can_kill
            && prompt_yes(&format!(
                "[?] Kill {} {} (uid {}, {} process(es)): {}? (y/N)",
                session.kind.label(),
                session.sid,
                leader.uid,
                session.procs.len(),
                leader.cmdline
            ))?;
        if approved && kill(ctx, session) {
            killed += 1;
        } else {
            report(ctx, session);
        }
    }

    ctx.log_msg(&format!(
        "[✓] {} other session(s), {killed} killed",
        sessions.len()
    ));
    Ok(())
}

/// One foreign session: the processes of one session id, and what it is.
#[derive(Debug)]
pub struct Session<'a> {
    /// Session id shared by the processes.
    pub sid: u32,
    /// The most telling kind among its processes.
    pub kind: Kind,
    /// Its processes, in pid order.
    pub procs: Vec<&'a Proc>,
}

impl Session<'_> {
    /// The session leader if it is among the processes, else the first one.
    pub fn leader(&self) -> &Proc {
        self.procs
            .iter()
            .find(|p| p.pid == self.sid)
            .unwrap_or(&self.procs[0])
    }
}

/// Group classified processes by session id. A session's kind is the first
/// non-terminal kind among its processes, since a ttyless sshd or tunnel says
/// more than "something is on a terminal".
pub fn group<'a>(hits: &[(&'a Proc, Kind)]) -> Vec<Session<'a>> {
    let mut sessions: Vec<Session<'a>> = Vec::new();
    for (p, kind) in hits {
        match sessions.iter_mut().find(|s| s.sid == p.sid) {
            Some(s) => {
                s.procs.push(p);
                if s.kind == Kind::Terminal {
                    s.kind = *kind;
                }
            }
            None => sessions.push(Session {
                sid: p.sid,
                kind: *kind,
                procs: vec![p],
            }),
        }
    }
    for s in &mut sessions {
        s.procs.sort_by_key(|p| p.pid);
    }
    sessions.sort_by_key(|s| s.sid);
    sessions
}

/// Every readable process in `/proc`.
pub(crate) fn snapshot() -> Vec<Proc> {
    std::fs::read_dir("/proc")
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| e.file_name().to_str()?.parse().ok())
        .filter_map(read_proc)
        .collect()
}

/// Read one process, or `None` if it exited meanwhile.
fn read_proc(pid: u32) -> Option<Proc> {
    let stat = read_text_file(Path::new(&format!("/proc/{pid}/stat")))?;
    let status = read_text_file(Path::new(&format!("/proc/{pid}/status"))).unwrap_or_default();
    let cmdline = std::fs::read(format!("/proc/{pid}/cmdline"))
        .map(|b| {
            String::from_utf8_lossy(&b)
                .replace('\0', " ")
                .trim()
                .to_string()
        })
        .unwrap_or_default();
    let mut p = parse_stat(&stat)?;
    p.uid = status
        .lines()
        .find_map(|l| l.strip_prefix("Uid:"))
        .and_then(|v| v.split_whitespace().next()?.parse().ok())
        .unwrap_or(0);
    p.cmdline = cmdline;
    Some(p)
}

/// Parse `/proc/<pid>/stat`. The command name sits between the first `(` and
/// the last `)` because it may itself contain spaces or parentheses.
pub fn parse_stat(stat: &str) -> Option<Proc> {
    let open = stat.find('(')?;
    let close = stat.rfind(')')?;
    let pid = stat[..open].trim().parse().ok()?;
    // After the name: state ppid pgrp session tty_nr ..., so field N of
    // proc(5) is f[N - 3].
    let f: Vec<&str> = stat[close + 1..].split_whitespace().collect();
    if f.len() < 5 {
        return None;
    }
    Some(Proc {
        pid,
        ppid: f[1].parse().ok()?,
        sid: f[3].parse().ok()?,
        tty: f[4].parse().ok()?,
        comm: stat[open + 1..close].to_string(),
        uid: 0,
        cmdline: String::new(),
        starttime: f.get(19).and_then(|s| s.parse().ok()),
    })
}

/// Processes that must never be killed: `me` and running package tools with
/// all their descendants, plus `me`'s session and ancestors.
///
/// Ancestors are added without their descendants: the sshd listener is an
/// ancestor of an operator logged in over ssh, and its other children are
/// exactly the sessions this is meant to find.
pub fn protected(me: u32, procs: &[Proc]) -> HashSet<u32> {
    let mut keep: HashSet<u32> = HashSet::from([me]);
    keep.extend(
        procs
            .iter()
            .filter(|p| PACKAGE_TOOLS.contains(&p.comm.as_str()))
            .map(|p| p.pid),
    );
    loop {
        let before = keep.len();
        let children: Vec<u32> = procs
            .iter()
            .filter(|p| keep.contains(&p.ppid))
            .map(|p| p.pid)
            .collect();
        keep.extend(children);
        if keep.len() == before {
            break;
        }
    }
    if let Some(mine) = procs.iter().find(|p| p.pid == me) {
        keep.extend(procs.iter().filter(|p| p.sid == mine.sid).map(|p| p.pid));
    }
    // Walk up the PPid chain; `seen` guards against a cycle in a racy snapshot.
    let mut seen = HashSet::from([me]);
    let mut cur = me;
    while let Some(parent) = procs.iter().find(|p| p.pid == cur).map(|p| p.ppid) {
        if parent == 0 || !seen.insert(parent) {
            break;
        }
        keep.insert(parent);
        cur = parent;
    }
    keep
}

/// Whether `p` belongs to another login session, and how. `own_ttys` are the
/// terminals this run's protected processes use.
pub fn classify(p: &Proc, own_ttys: &HashSet<u32>) -> Option<Kind> {
    let major = (p.tty >> 8) & 0xfff;
    if p.tty != 0
        && (major == PTY_MAJOR || major == TTY_MAJOR)
        && !own_ttys.contains(&p.tty)
        && !CONSOLE_PROGRAMS.contains(&p.comm.as_str())
    {
        return Some(Kind::Terminal);
    }
    if p.comm == "sshd"
        && p.cmdline.starts_with("sshd: ")
        && !p.cmdline.contains("[listener]")
        && !p.cmdline.contains("[accepted]")
        && !p.cmdline.contains("[net]")
    {
        return Some(Kind::SshdSession);
    }
    let mux = p.comm.starts_with("tmux") || p.comm.starts_with("screen") || p.comm == "SCREEN";
    if mux && p.uid != 0 {
        return Some(Kind::Multiplexer);
    }
    if p.comm == "ssh" && p.uid >= FIRST_USER_UID {
        return Some(Kind::SshClient);
    }
    None
}

/// `SIGKILL` every process of a session and log each one. Returns whether
/// every signal was delivered.
fn kill(ctx: &DefenderContext, session: &Session) -> bool {
    let mut all = true;
    for p in &session.procs {
        let outcome = p.kill();
        all &= outcome.is_ok();
        let msg = format!(
            "{} session {} pid {} ({}, uid {}): {}",
            match &outcome {
                Ok(()) => "Killed".to_string(),
                Err(e) => format!("FAILED to kill ({e})"),
            },
            session.sid,
            p.pid,
            p.comm,
            p.uid,
            p.cmdline
        );
        ctx.log_msg(&format!("[+] {msg}"));
        let _ = ctx.log(&msg);
    }
    all
}

/// Emit a finding for a session left running.
fn report(ctx: &DefenderContext, session: &Session) {
    let leader = session.leader();
    let severity = match session.kind {
        // Terminal-less access is the kind `who` never shows.
        Kind::SshdSession | Kind::SshClient | Kind::Multiplexer => Severity::Medium,
        Kind::Terminal => Severity::Info,
    };
    let pids: Vec<String> = session.procs.iter().map(|p| p.pid.to_string()).collect();
    let listing: Vec<String> = session
        .procs
        .iter()
        .map(|p| format!("{} {} (uid {}): {}", p.pid, p.comm, p.uid, p.cmdline))
        .collect();
    ctx.emit(
        Finding::new(
            severity,
            "sessions",
            format!(
                "{} {}: {} (uid {}), {} process(es)",
                session.kind.label(),
                session.sid,
                leader.comm,
                leader.uid,
                session.procs.len()
            ),
            format!(
                "session id: {}\nprocesses:\n{}",
                session.sid,
                listing.join("\n")
            ),
        )
        .with_context("uid", leader.uid.to_string())
        .with_context("command", leader.cmdline.clone())
        .with_verdict(
            Verdict::Investigate,
            "Someone else is logged in, or left something running. If it is not a \
             teammate, end it, then change that account's password and keys.",
        )
        .with_action(Action::Manual(format!("kill -9 {}", pids.join(" ")))),
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    fn proc(pid: u32, ppid: u32, sid: u32, tty: u32, comm: &str, uid: u32, cmd: &str) -> Proc {
        Proc {
            pid,
            ppid,
            sid,
            tty,
            comm: comm.to_string(),
            uid,
            cmdline: cmd.to_string(),
            starttime: None,
        }
    }

    /// pts/3: major 136, minor 3.
    const PTS3: u32 = (136 << 8) | 3;
    /// pts/7.
    const PTS7: u32 = (136 << 8) | 7;

    #[test]
    fn stat_with_a_parenthesised_name_parses() {
        let stat = "4242 (evil (x) y) S 1 4242 4242 34819 4242 4194560 0 0";
        let p = parse_stat(stat).unwrap();
        assert_eq!(p.pid, 4242);
        assert_eq!(p.comm, "evil (x) y");
        assert_eq!(p.ppid, 1);
        assert_eq!(p.sid, 4242);
        assert_eq!(p.tty, 34819);
        assert_eq!(p.starttime, None, "too short to hold field 22");
    }

    #[test]
    fn starttime_is_field_22() {
        // A real stat line: starttime is 8123456.
        let stat = "777 (sshd) S 1 777 777 0 -1 4194560 2000 0 3 0 1 2 0 0 20 0 1 0 \
                    8123456 18000000 2000 18446744073709551615 1 1 0 0 0 0 0 4096 81926";
        assert_eq!(parse_stat(stat).unwrap().starttime, Some(8_123_456));
    }

    #[test]
    fn a_proc_with_a_changed_start_time_is_not_killed() {
        // Our own pid, but a start time it never had: the kill must refuse
        // rather than signal (and end) the test runner.
        let mut me = read_proc(std::process::id()).unwrap();
        me.starttime = me.starttime.map(|t| t + 1);
        assert!(me.kill().is_err());
        me.starttime = None;
        assert!(me.kill().is_err());
    }

    #[test]
    fn our_tree_session_and_ancestors_are_protected() {
        let procs = vec![
            proc(1, 0, 1, 0, "systemd", 0, "/sbin/init"),
            proc(
                10,
                1,
                10,
                0,
                "sshd",
                0,
                "sshd: /usr/sbin/sshd -D [listener]",
            ),
            proc(20, 10, 20, 0, "sshd", 0, "sshd: admin [priv]"),
            proc(30, 20, 30, PTS3, "bash", 1000, "-bash"),
            proc(40, 30, 30, PTS3, "linux-defender", 0, "linux-defender"),
            proc(41, 40, 30, PTS3, "dpkg", 0, "dpkg -S"),
            proc(50, 1, 50, 0, "apt-get", 0, "apt-get install x"),
            proc(51, 50, 50, 0, "dpkg", 0, "dpkg --configure"),
            proc(60, 10, 60, PTS7, "bash", 1001, "-bash"),
        ];
        let keep = protected(40, &procs);
        for pid in [40, 41, 30, 20, 10, 1, 50, 51] {
            assert!(keep.contains(&pid), "{pid} should be protected");
        }
        assert!(
            !keep.contains(&60),
            "a sibling session under the sshd listener"
        );
    }

    #[test]
    fn another_terminal_is_a_session_but_ours_is_not() {
        let own = HashSet::from([PTS3]);
        assert_eq!(
            classify(&proc(60, 1, 60, PTS7, "bash", 1001, "-bash"), &own),
            Some(Kind::Terminal)
        );
        assert_eq!(
            classify(&proc(30, 1, 30, PTS3, "bash", 1000, "-bash"), &own),
            None
        );
    }

    #[test]
    fn a_console_getty_is_left_alone() {
        let tty1 = (4 << 8) | 1;
        let getty = proc(5, 1, 5, tty1, "agetty", 0, "/sbin/agetty tty1");
        assert_eq!(classify(&getty, &HashSet::new()), None);
    }

    #[test]
    fn ttyless_sshd_sessions_are_found_but_not_the_listener() {
        let none = HashSet::new();
        let tunnel = proc(70, 10, 70, 0, "sshd", 1001, "sshd: mallory");
        assert_eq!(classify(&tunnel, &none), Some(Kind::SshdSession));
        let listener = proc(
            10,
            1,
            10,
            0,
            "sshd",
            0,
            "sshd: /usr/sbin/sshd -D [listener] 0 of 10-100 startups",
        );
        assert_eq!(classify(&listener, &none), None);
        let preauth = proc(71, 10, 71, 0, "sshd", 0, "sshd: unknown [accepted]");
        assert_eq!(classify(&preauth, &none), None);
    }

    #[test]
    fn processes_group_by_session_and_the_ttyless_kind_wins() {
        let shell = proc(60, 70, 60, PTS7, "bash", 1001, "-bash");
        let sshd = proc(61, 1, 60, 0, "sshd", 1001, "sshd: bob@pts/7");
        let other = proc(90, 1, 90, PTS7, "vim", 1002, "vim");
        let hits = vec![
            (&shell, Kind::Terminal),
            (&other, Kind::Terminal),
            (&sshd, Kind::SshdSession),
        ];
        let sessions = group(&hits);
        assert_eq!(sessions.len(), 2);
        assert_eq!(sessions[0].sid, 60);
        assert_eq!(sessions[0].kind, Kind::SshdSession);
        assert_eq!(sessions[0].procs.len(), 2);
        assert_eq!(sessions[0].leader().pid, 60);
    }

    #[test]
    fn user_multiplexers_and_ssh_clients_are_sessions() {
        let none = HashSet::new();
        assert_eq!(
            classify(&proc(80, 1, 80, 0, "tmux: server", 1001, "tmux"), &none),
            Some(Kind::Multiplexer)
        );
        assert_eq!(
            classify(&proc(81, 1, 81, 0, "tmux: server", 0, "tmux"), &none),
            None
        );
        assert_eq!(
            classify(
                &proc(82, 1, 82, 0, "ssh", 1001, "ssh -N -R 9000:localhost:22 x"),
                &none
            ),
            Some(Kind::SshClient)
        );
        assert_eq!(
            classify(&proc(83, 1, 83, 0, "ssh", 0, "ssh backup"), &none),
            None
        );
    }
}
