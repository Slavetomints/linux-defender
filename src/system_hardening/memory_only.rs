//! Stop processes that run from nowhere a package put them.
//!
//! Malware often runs from a `memfd` or deletes its own file, leaving
//! nothing on disk to find, or runs straight out of `/tmp`, `/dev/shm` or a
//! home directory. `monitoring --deleted-binaries` reports the deleted
//! case; this classifies every process and offers to kill the ones no
//! package explains:
//!
//! - **memfd**: the executable is an anonymous memory file;
//! - **deleted**: the file is gone and no package owns the path;
//! - **unpackaged in a writable place**: run from `/tmp`, `/var/tmp`,
//!   `/dev/shm`, `/home` or `/run/user`, and not packaged.
//!
//! A deleted binary a package owns just means an upgrade replaced it; the
//! process only needs a restart and is reported as such. runc's own memfd
//! re-exec on container hosts is skipped (see [`is_runc_clone`]). Each kill
//! re-checks the process's start time first, since the pid may have been
//! reused while the prompt waited. This run's own
//! tree, session and ancestors, and running package tools, are never
//! touched. Each kill needs an explicit yes; without root or a terminal
//! (the TUI) the processes are reported.

use crate::core::pkg::{PkgManager, detect_package_manager, owning_package};
use crate::core::{
    Action, DefenderContext, Finding, Result, Severity, Verdict, prompt_yes, require_root,
};
use crate::system_hardening::sessions::{protected, snapshot};

/// Directories a legitimate long-running program is never started from.
/// Prefix match, hence the trailing slashes.
const SUSPECT_EXE_DIRS: &[&str] = &["/tmp/", "/var/tmp/", "/dev/shm/", "/home/", "/run/user/"];

/// Why a process's executable is suspect.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Origin {
    /// Anonymous memory file.
    Memfd,
    /// Deleted from disk.
    Deleted,
    /// In a world-writable or user directory.
    WritableDir,
}

impl Origin {
    /// Short label for output.
    fn label(self) -> &'static str {
        match self {
            Origin::Memfd => "memory-only (memfd)",
            Origin::Deleted => "deleted binary",
            Origin::WritableDir => "unpackaged binary in a writable directory",
        }
    }
}

/// Classify an `/proc/<pid>/exe` target: its origin and the path without the
/// ` (deleted)` marker, or `None` if it is an ordinary path.
pub fn classify(exe: &str) -> Option<(Origin, &str)> {
    if exe.starts_with("/memfd:") {
        return Some((Origin::Memfd, exe));
    }
    let (path, deleted) = match exe.strip_suffix(" (deleted)") {
        Some(p) => (p, true),
        None => (exe, false),
    };
    if SUSPECT_EXE_DIRS.iter().any(|d| path.starts_with(d)) {
        return Some((Origin::WritableDir, path));
    }
    deleted.then_some((Origin::Deleted, path))
}

/// Whether a memfd process is runc re-executing itself from a sealed copy
/// (its CVE-2019-5736 fix), which every container start on a Docker or
/// containerd host does. The memfd name alone is attacker-chosen, so the
/// process must also call itself runc (`runc` or `runc:[2:INIT]`) and its
/// parent must be runc, a containerd shim or podman's conmon.
pub fn is_runc_clone(exe: &str, comm: &str, parent: Option<&str>) -> bool {
    exe.starts_with("/memfd:runc_cloned:")
        && comm.starts_with("runc")
        && parent.is_some_and(|c| {
            c.starts_with("runc") || c.starts_with("containerd-shim") || c == "conmon"
        })
}

/// Offer to kill each process no package explains.
pub fn run(ctx: &DefenderContext) -> Result {
    let procs = snapshot();
    let keep = protected(std::process::id(), &procs);
    let pm = detect_package_manager();
    let can_kill = ctx.interactive() && require_root().is_ok();
    if ctx.interactive() && !can_kill {
        println!("[!] Not running as root — processes are listed, not killed.");
    }

    let (mut killed, mut found) = (0, 0);
    for p in procs
        .iter()
        .filter(|p| !keep.contains(&p.pid) && p.pid != 1)
    {
        let Ok(link) = std::fs::read_link(format!("/proc/{}/exe", p.pid)) else {
            continue;
        };
        let exe = link.to_string_lossy().into_owned();
        let Some((origin, path)) = classify(&exe) else {
            continue;
        };
        let parent = procs
            .iter()
            .find(|q| q.pid == p.ppid)
            .map(|q| q.comm.as_str());
        if origin == Origin::Memfd && is_runc_clone(&exe, &p.comm, parent) {
            ctx.debug(&format!("pid {} is runc's memfd re-exec, skipped", p.pid));
            continue;
        }
        // memfd has no path. An unknown package manager counts as owning a
        // deleted binary (crate convention), but never a writable-dir one:
        // no package installs there.
        let packaged = match origin {
            Origin::Memfd => false,
            Origin::Deleted => pm == PkgManager::Unknown || owning_package(path, pm).is_some(),
            Origin::WritableDir => pm != PkgManager::Unknown && owning_package(path, pm).is_some(),
        };
        if packaged && origin == Origin::Deleted {
            report_restart(ctx, p.pid, &p.comm, path);
            continue;
        }
        if packaged {
            continue;
        }
        found += 1;
        let approved = can_kill
            && prompt_yes(&format!(
                "[?] Kill {} pid {} ({}, uid {}): {}? (y/N)",
                origin.label(),
                p.pid,
                exe,
                p.uid,
                p.cmdline
            ))?;
        let outcome = approved.then(|| p.kill());
        if let Some(Err(e)) = &outcome {
            ctx.log_msg(&format!("[!] Did not kill pid {}: {e}", p.pid));
        }
        if matches!(outcome, Some(Ok(()))) {
            killed += 1;
            let msg = format!(
                "Killed {} pid {} ({exe}): {}",
                origin.label(),
                p.pid,
                p.cmdline
            );
            ctx.log_msg(&format!("[+] {msg}"));
            let _ = ctx.log(&msg);
        } else {
            report(ctx, p.pid, p.uid, &exe, &p.cmdline, origin);
        }
    }
    ctx.log_msg(&format!(
        "[✓] {found} process(es) with no packaged executable, {killed} killed"
    ));
    Ok(())
}

/// Emit a finding for a suspect process left running.
fn report(ctx: &DefenderContext, pid: u32, uid: u32, exe: &str, cmdline: &str, origin: Origin) {
    ctx.emit(
        Finding::new(
            if origin == Origin::WritableDir {
                Severity::High
            } else {
                Severity::Critical
            },
            "memory_only",
            format!("{}: pid {pid} ({exe})", origin.label()),
            format!("pid: {pid}\nuid: {uid}\nexe: {exe}\ncommand: {cmdline}"),
        )
        .with_context("uid", uid.to_string())
        .with_context("exe", exe)
        .with_verdict(
            Verdict::Investigate,
            "No package explains this executable. Copy /proc/<pid>/exe as evidence, \
             then kill it.",
        )
        .with_action(Action::Manual(format!(
            "cp /proc/{pid}/exe /root/pid{pid}.exe; kill -9 {pid}"
        ))),
    );
}

/// Emit a note for a packaged binary replaced by an upgrade.
fn report_restart(ctx: &DefenderContext, pid: u32, comm: &str, path: &str) {
    ctx.emit(
        Finding::new(
            Severity::Info,
            "memory_only",
            format!("{comm} (pid {pid}) runs a replaced copy of {path}"),
            "A package upgrade replaced the binary; the process still runs the old one.",
        )
        .with_verdict(
            Verdict::Investigate,
            "Restart the service so it runs the updated binary.",
        ),
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn memfd_deleted_and_writable_dirs_are_suspect() {
        assert_eq!(
            classify("/memfd:x (deleted)").map(|c| c.0),
            Some(Origin::Memfd)
        );
        assert_eq!(
            classify("/usr/sbin/sshd (deleted)"),
            Some((Origin::Deleted, "/usr/sbin/sshd"))
        );
        assert_eq!(
            classify("/tmp/.x/kworker (deleted)"),
            Some((Origin::WritableDir, "/tmp/.x/kworker"))
        );
        assert_eq!(
            classify("/home/bob/miner"),
            Some((Origin::WritableDir, "/home/bob/miner"))
        );
        assert_eq!(classify("/usr/bin/bash"), None);
        assert_eq!(classify("/tmpfoo/x"), None, "prefix needs the slash");
    }

    #[test]
    fn runc_reexec_is_allowed_only_under_a_container_runtime() {
        let exe = "/memfd:runc_cloned:/proc/self/exe (deleted)";
        assert!(is_runc_clone(exe, "runc:[2:INIT]", Some("containerd-shim")));
        assert!(is_runc_clone(exe, "runc", Some("runc")));
        assert!(!is_runc_clone(exe, "runc", Some("bash")), "wrong parent");
        assert!(!is_runc_clone(exe, "kworker", Some("runc")), "wrong comm");
        assert!(!is_runc_clone(exe, "runc", None));
        assert!(!is_runc_clone("/memfd:x (deleted)", "runc", Some("runc")));
    }
}
