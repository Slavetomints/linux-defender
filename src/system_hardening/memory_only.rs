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
//! A deleted binary counts as "replaced by an upgrade" (reported for a
//! restart, not offered for a kill) only when all three hold: a package owns
//! the path, a new file exists there again, and the package's files changed
//! after the process started. Otherwise `cp implant /usr/sbin/atd;
//! /usr/sbin/atd & rm /usr/sbin/atd` would be waved through.
//!
//! runc's own memfd re-exec on container hosts is reported at Info instead
//! of offered (see [`is_runc_clone`]); names are attacker-chosen, so its
//! parent's executable must be a pristine packaged runc, containerd shim or
//! conmon.
//!
//! Before a kill, `/proc/<pid>/exe`, `maps`, `cmdline`, `environ` and
//! `status` are copied into the quarantine: for a memfd or deleted binary
//! that is the only copy of the sample. Each kill re-checks the process's
//! start time first, since the pid may have been reused while the prompt
//! waited. This run's own tree, session and ancestors, and running package
//! tools, are never touched. Each kill needs an explicit yes; without root
//! or a terminal (the TUI) the processes are reported.

use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::core::context::quarantine_process;
use crate::core::pkg::{PkgManager, PkgVerifier, detect_package_manager, owning_package};
use crate::core::{
    Action, DefenderContext, Finding, Result, Severity, Verdict, prompt_yes, require_root,
};
use crate::system_hardening::sessions::{is_real_package_tool, process_start, protected, snapshot};

/// Executable names a runc memfd re-exec may run under.
const RUNC_PARENTS: &[&str] = &["runc", "conmon"];
/// Prefix of containerd's shim binaries (`containerd-shim-runc-v2`, ...).
const SHIM_PREFIX: &str = "containerd-shim";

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
/// containerd host does.
///
/// The memfd name and both `comm` values are attacker-chosen
/// (`memfd_create`, `prctl(PR_SET_NAME)`), so they only narrow the field.
/// What decides is the parent's executable (`parent_exe`, from
/// `/proc/<ppid>/exe`): it must be named runc, conmon or a containerd shim
/// **and** `pristine` must confirm it is that package's unmodified file.
pub fn is_runc_clone(
    exe: &str,
    comm: &str,
    parent_exe: Option<&str>,
    pristine: impl Fn(&str) -> bool,
) -> bool {
    let runtime_name = |path: &str| {
        let name = Path::new(path)
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        RUNC_PARENTS.contains(&name.as_str()) || name.starts_with(SHIM_PREFIX)
    };
    exe.starts_with("/memfd:runc_cloned:")
        && comm.starts_with("runc")
        && parent_exe.is_some_and(|p| p.starts_with('/') && runtime_name(p) && pristine(p))
}

/// Whether a deleted packaged binary is explained by an upgrade: a new file
/// exists at the path again (`path_exists`), a package owns it (`owned`), and
/// that package's files changed after the process started
/// (`changed_after_start`; `None` when that could not be told, which does
/// not count).
pub fn upgrade_explains(path_exists: bool, owned: bool, changed_after_start: Option<bool>) -> bool {
    path_exists && owned && changed_after_start == Some(true)
}

/// When `pkg`'s installed files last changed: the mtime of dpkg's file list
/// (`<pkg>.list` or `<pkg>:<arch>.list`), or rpm's install time.
fn package_changed_at(pkg: &str, pm: PkgManager) -> Option<SystemTime> {
    match pm {
        PkgManager::Dpkg => {
            let info = Path::new("/var/lib/dpkg/info");
            let plain = info.join(format!("{pkg}.list"));
            let list = if plain.is_file() {
                plain
            } else {
                std::fs::read_dir(info)
                    .ok()?
                    .flatten()
                    .map(|e| e.path())
                    .find(|p| {
                        p.file_name().is_some_and(|n| {
                            let n = n.to_string_lossy();
                            n.starts_with(&format!("{pkg}:")) && n.ends_with(".list")
                        })
                    })?
            };
            std::fs::metadata(list).and_then(|m| m.modified()).ok()
        }
        PkgManager::Rpm => {
            let out = std::process::Command::new("rpm")
                .args(["-q", "--qf", "%{INSTALLTIME}\n", pkg])
                .stderr(std::process::Stdio::null())
                .output()
                .ok()?;
            let secs: u64 = String::from_utf8_lossy(&out.stdout)
                .lines()
                .next()?
                .trim()
                .parse()
                .ok()?;
            Some(UNIX_EPOCH + Duration::from_secs(secs))
        }
        PkgManager::Unknown => None,
    }
}

/// Offer to kill each process no package explains.
pub fn run(ctx: &DefenderContext) -> Result {
    let procs = snapshot();
    let pm = detect_package_manager();
    let verifier = PkgVerifier::with_manager(pm);
    let keep = protected(std::process::id(), &procs, |p| {
        is_real_package_tool(p, &verifier)
    });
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
        if origin == Origin::Memfd {
            let parent_exe = std::fs::read_link(format!("/proc/{}/exe", p.ppid))
                .ok()
                .map(|l| l.to_string_lossy().into_owned());
            if is_runc_clone(&exe, &p.comm, parent_exe.as_deref(), |e| {
                verifier.is_pristine(Path::new(e))
            }) {
                report_runc(ctx, p.pid, p.ppid, parent_exe.as_deref().unwrap_or("?"));
                continue;
            }
        }
        match origin {
            // memfd has no path.
            Origin::Memfd => {}
            Origin::Deleted => {
                let owner = owning_package(path, pm);
                let changed_after_start = owner.as_deref().and_then(|pkg| {
                    let started = process_start(p.starttime?)?;
                    Some(package_changed_at(pkg, pm)? > started)
                });
                if upgrade_explains(
                    Path::new(path).exists(),
                    owner.is_some(),
                    changed_after_start,
                ) {
                    report_restart(ctx, p.pid, &p.comm, path);
                    continue;
                }
            }
            // No package installs into a writable directory.
            Origin::WritableDir => {
                if pm != PkgManager::Unknown && owning_package(path, pm).is_some() {
                    continue;
                }
            }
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
        if approved {
            // The kill destroys the only copy of a memfd or deleted sample.
            match quarantine_process(p.pid) {
                Ok(dir) => ctx.log_msg(&format!(
                    "[+] Saved pid {}'s exe, maps, cmdline and environ to {}",
                    p.pid,
                    dir.display()
                )),
                Err(e) => ctx.log_msg(&format!(
                    "[!] Could not save evidence for pid {}: {e}",
                    p.pid
                )),
            }
        }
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

/// Emit a note for runc's memfd re-exec: expected on a container host, but
/// still shown so the operator sees what was let through and why.
fn report_runc(ctx: &DefenderContext, pid: u32, ppid: u32, parent_exe: &str) {
    ctx.emit(
        Finding::new(
            Severity::Info,
            "memory_only",
            format!("pid {pid} is runc's memfd re-exec (parent {ppid}: {parent_exe})"),
            format!("pid: {pid}\nparent: {ppid}\nparent exe: {parent_exe}"),
        )
        .with_context("parent exe", parent_exe)
        .with_verdict(
            Verdict::Investigate,
            "runc runs from a sealed memfd copy on every container start. The parent is \
             the packaged, unmodified container runtime, so this was not offered for a kill.",
        ),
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
    fn runc_reexec_is_allowed_only_under_a_pristine_container_runtime() {
        let exe = "/memfd:runc_cloned:/proc/self/exe (deleted)";
        let yes = |_: &str| true;
        let no = |_: &str| false;
        let shim = Some("/usr/bin/containerd-shim-runc-v2");
        assert!(is_runc_clone(exe, "runc:[2:INIT]", shim, yes));
        assert!(is_runc_clone(exe, "runc", Some("/usr/sbin/runc"), yes));
        assert!(
            !is_runc_clone(exe, "runc", shim, no),
            "a renamed or modified parent is not trusted"
        );
        assert!(
            !is_runc_clone(exe, "runc", Some("/usr/bin/bash"), yes),
            "wrong parent"
        );
        assert!(
            !is_runc_clone(exe, "runc", Some("/tmp/containerd-shim"), no),
            "an implant named like a shim fails the package check"
        );
        assert!(!is_runc_clone(exe, "kworker", shim, yes), "wrong comm");
        assert!(!is_runc_clone(exe, "runc", None, yes));
        assert!(!is_runc_clone("/memfd:x (deleted)", "runc", shim, yes));
    }

    #[test]
    fn a_deleted_packaged_path_needs_a_new_file_and_a_later_install() {
        assert!(upgrade_explains(true, true, Some(true)));
        // cp implant /usr/sbin/atd; /usr/sbin/atd & rm /usr/sbin/atd
        assert!(!upgrade_explains(false, true, Some(true)));
        assert!(
            !upgrade_explains(true, true, Some(false)),
            "package older than process"
        );
        assert!(!upgrade_explains(true, true, None), "unknown counts as no");
        assert!(!upgrade_explains(true, false, Some(true)));
    }
}
