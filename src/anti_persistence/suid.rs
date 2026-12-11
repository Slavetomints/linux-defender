//! SUID and SGID binaries.
//!
//! A binary carrying the setuid bit runs as its owner no matter who starts it,
//! so one dropped into place is a permanent root shell. Stock systems ship a
//! number of legitimate setuid binaries and removing the wrong one breaks
//! `sudo` or `passwd`, so nothing is changed here. Each binary is rated: a
//! package-owned file that matches the package database is Info, an unowned
//! or modified one is High, and one in a world-writable directory is Critical.

use std::io::Read;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::{Command, Stdio};

use crate::core::pkg::PkgVerifier;
use crate::core::{DefenderContext, DefenderError, Finding, Result, Severity, Verdict};

/// How a set-id binary was rated.
fn rate(path: &std::path::Path, verifier: &PkgVerifier) -> (Severity, &'static str) {
    let s = path.to_string_lossy();
    if crate::core::scan::VOLATILE_EXEC_DIRS
        .iter()
        .any(|d| s.starts_with(d))
        || s.starts_with("/home/")
    {
        (
            Severity::Critical,
            "set-id binary in a user-writable directory",
        )
    } else if verifier.is_pristine(path) {
        (Severity::Info, "package-owned and unmodified")
    } else {
        (
            Severity::High,
            "not package-owned, or modified since install",
        )
    }
}

/// Split `find -print0` output into paths. Non-UTF-8 names are kept (lossy):
/// a name that is not valid UTF-8 is itself an evasion attempt.
fn split_nul(bytes: &[u8]) -> Vec<PathBuf> {
    use std::os::unix::ffi::OsStrExt;
    bytes
        .split(|b| *b == 0)
        .filter(|p| !p.is_empty())
        .map(|p| PathBuf::from(std::ffi::OsStr::from_bytes(p)))
        .collect()
}

/// List every SUID/SGID binary, including on /tmp, /dev/shm, /home and /var
/// when they are separate mounts (`-xdev` used to skip exactly those).
pub fn run(ctx: &DefenderContext) -> Result {
    ctx.log_msg("[+] Checking for SUID/SGID binaries. This may take a while...");

    let mut child = Command::new("find")
        .args([
            "/",
            "(",
            "-path",
            "/proc",
            "-o",
            "-path",
            "/sys",
            "-o",
            "-fstype",
            "nfs",
            "-o",
            "-fstype",
            "nfs4",
            "-o",
            "-fstype",
            "cifs",
            "-o",
            "-fstype",
            "fuse.sshfs",
            ")",
            "-prune",
            "-o",
            "-type",
            "f",
            "-perm",
            "/6000",
            "-print0",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| DefenderError::Command(format!("spawn find: {}", e)))?;

    let mut out = Vec::new();
    if let Some(mut stdout) = child.stdout.take() {
        stdout.read_to_end(&mut out)?;
    }
    // Wait before acting on the output so the child is always reaped.
    let status = child.wait()?;

    let verifier = PkgVerifier::new();
    let mut count = 0usize;
    for path in split_nul(&out) {
        count += 1;
        let mode = std::fs::symlink_metadata(&path)
            .map(|m| m.permissions().mode())
            .unwrap_or(0);
        let bits = match (mode & 0o4000 != 0, mode & 0o2000 != 0) {
            (true, true) => "SUID+SGID",
            (true, false) => "SUID",
            _ => "SGID",
        };
        let (severity, why) = rate(&path, &verifier);
        ctx.emit(
            Finding::new(
                severity,
                "suid",
                format!("{bits} binary: {} ({why})", path.display()),
                format!(
                    "path: {}\nmode: {:04o}\nassessment: {why}",
                    path.display(),
                    mode & 0o7777
                ),
            )
            .with_path(path.clone())
            .with_verdict(
                if severity == Severity::Info {
                    Verdict::Info
                } else {
                    Verdict::Investigate
                },
                format!(
                    "It runs with its owner's privileges for anyone who starts it. If it is not \
                     expected, remove the bit with `chmod u-s,g-s {}` and keep a copy as evidence.",
                    path.display()
                ),
            ),
        );
    }

    if let Some(code) = status.code()
        && code > 1
    {
        return Err(DefenderError::Command(format!(
            "find failed with exit code {}",
            code
        )));
    }

    ctx.log_msg(&format!(
        "[+] SUID/SGID scan complete — {} binaries found",
        count
    ));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn non_utf8_names_do_not_abort_the_listing() {
        let paths = split_nul(b"/usr/bin/sudo\0/tmp/\xff\xfeshell\0");
        assert_eq!(paths.len(), 2);
    }

    #[test]
    fn set_id_in_tmp_is_critical() {
        let v = PkgVerifier::with_manager(crate::core::pkg::PkgManager::Unknown);
        assert_eq!(
            rate(std::path::Path::new("/tmp/.x/sh"), &v).0,
            Severity::Critical
        );
        assert_eq!(
            rate(std::path::Path::new("/opt/x/helper"), &v).0,
            Severity::High
        );
    }
}
