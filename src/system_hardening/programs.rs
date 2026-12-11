//! Restrict dangerous programs that should not be world-accessible.
//!
//! Sets permissions to 750 on compilers and pure recon, tunnelling and
//! remote-desktop tools so an unprivileged attacker can't compile payloads or
//! pivot. It does not uninstall anything.
//!
//! A package upgrade rewrites a file's mode from the package, silently undoing
//! a chmod. On dpkg systems the restriction is therefore also registered with
//! `dpkg-statoverride`, which dpkg applies on every install. Symlinks such as
//! `cc` and `nc` are resolved first, since the override belongs to the real
//! file. rpm has no equivalent; `rpm --setperms` or an upgrade there reverts
//! the mode.
//!
//! Package managers (apt/dnf/...) and `curl`/`wget` are deliberately NOT
//! restricted: operators and injects routinely install packages and fetch files
//! as non-root, the security benefit is thin (root attackers are unaffected),
//! and the restriction breaks legitimate competition workflow.

use std::collections::HashSet;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::core::pkg::{PkgManager, detect_package_manager, is_package_owned};
use crate::core::{Action, DefenderContext, Finding, Result, Severity};

/// Compilers that should not be world-executable on a competition box.
const COMPILERS: &[&str] = &["gcc", "g++", "clang", "cc", "make"];

/// Network reconnaissance, tunnelling and remote-access tools. `curl`/`wget`
/// are intentionally excluded: they are needed by legitimate tooling and
/// restore flows.
const NETWORK_TOOLS: &[&str] = &[
    "nmap",
    "nc",
    "ncat",
    "netcat",
    "socat",
    "telnet",
    "tmate",
    "rsh",
    "rlogin",
    "rcp",
    "x11vnc",
    "vncserver",
    "anydesk",
    "teamviewer",
];

/// Mode restricted binaries get.
const RESTRICTED_MODE: u32 = 0o750;

/// Return the permission bits (setuid/setgid/sticky included, file type
/// excluded) for a file, or `None` if it does not exist.
pub(crate) fn mode_of(path: &Path) -> Option<u32> {
    std::fs::metadata(path)
        .ok()
        .map(|m| m.permissions().mode() & 0o7777)
}

/// True when the permission bits have world-execute set (the `---x` bit).
pub(crate) fn is_world_executable(mode: u32) -> bool {
    mode & 0o001 != 0
}

/// Mode a `dpkg-statoverride --list` line records for `path`, if any. Lines
/// read `owner group mode path`.
pub(crate) fn statoverride_mode(list: &str, path: &str) -> Option<u32> {
    list.lines().find_map(|l| {
        let f: Vec<&str> = l.split_whitespace().collect();
        (f.len() == 4 && f[3] == path)
            .then(|| u32::from_str_radix(f[2], 8).ok())
            .flatten()
    })
}

/// Whether a dpkg-owned file needs its override (re)registered: there is
/// none, or the one there still lets everyone run it.
pub(crate) fn needs_statoverride(existing: Option<u32>) -> bool {
    existing.is_none_or(is_world_executable)
}

/// Register [`RESTRICTED_MODE`] for `path` with dpkg so upgrades keep it.
/// Returns whether an override is in place afterwards.
fn pin_with_statoverride(ctx: &DefenderContext, path: &str) -> bool {
    let listed = Command::new("dpkg-statoverride")
        .args(["--list", path])
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
        .unwrap_or_default();
    let existing = statoverride_mode(&listed, path);
    if !needs_statoverride(existing) {
        return true;
    }
    if existing.is_some() {
        ctx.run_remediation(&["dpkg-statoverride", "--remove", path]);
    }
    let mode = format!("{RESTRICTED_MODE:04o}");
    ctx.run_remediation(&[
        "dpkg-statoverride",
        "--update",
        "--add",
        "root",
        "root",
        &mode,
        path,
    ])
}

/// Restrict a binary at `path` to mode 750 if it is currently world-executable,
/// and pin that mode with dpkg when it owns the file. `path` must already be
/// resolved: the override and the evidence belong to the real file.
fn restrict_binary(ctx: &DefenderContext, path: &Path, pm: PkgManager) {
    let Some(mode) = mode_of(path) else {
        return;
    };

    let path_str = path.to_string_lossy().into_owned();
    let dpkg_owned = pm == PkgManager::Dpkg && is_package_owned(&path_str, pm);

    ctx.log_evidence_line(&path_str, &format!("mode {:04o} before restriction", mode));

    if !is_world_executable(mode) {
        let pinned = dpkg_owned && pin_with_statoverride(ctx, &path_str);
        ctx.emit(
            Finding::new(
                Severity::Info,
                "programs",
                format!("{} already restricted (mode {:04o})", path_str, mode),
                if pinned {
                    "No action needed; the mode is pinned with dpkg-statoverride."
                } else {
                    "No action needed."
                },
            )
            .with_context("statoverride", if pinned { "true" } else { "false" }),
        );
        return;
    }

    let changed = ctx.run_remediation(&["chmod", "750", &path_str]);
    let pinned = changed && dpkg_owned && pin_with_statoverride(ctx, &path_str);

    let new_mode = mode_of(path).unwrap_or(0);
    ctx.log_evidence_line(
        &path_str,
        &format!("mode {:04o} after restriction", new_mode),
    );

    if !changed {
        ctx.emit(
            Finding::new(
                Severity::High,
                "programs",
                format!("Could not restrict {} (mode {:04o})", path_str, mode),
                "chmod failed; anyone can still run it. Run as root.",
            )
            .with_context("path", path_str.clone())
            .with_action(Action::Manual(format!("chmod 750 {path_str}"))),
        );
        return;
    }

    ctx.emit(
        Finding::new(
            Severity::High,
            "programs",
            format!("Restricted {} from mode {:04o} to 750", path_str, mode),
            format!(
                "Binary was world-executable (mode {:04o}). Changed to 750 so unprivileged \
                 users cannot run it. Attackers use these tools for lateral movement and \
                 payload compilation.{}",
                mode,
                if pinned {
                    " Pinned with dpkg-statoverride so upgrades keep it."
                } else if dpkg_owned {
                    " dpkg-statoverride FAILED: a package upgrade will restore the old mode."
                } else {
                    ""
                }
            ),
        )
        .with_context("path", path_str)
        .with_context("old_mode", format!("{:04o}", mode))
        .with_context("restricted", if changed { "true" } else { "false" })
        .with_context("statoverride", if pinned { "true" } else { "false" }),
    );
}

/// Locate a binary in the standard system directories (not via `which`,
/// which may be missing, aliased, or replaced). Follows symlinks to the real
/// file, since chmod on the link target is what restricts it.
fn which(tool: &str) -> Option<PathBuf> {
    const DIRS: &[&str] = &[
        "/usr/local/sbin",
        "/usr/local/bin",
        "/usr/sbin",
        "/usr/bin",
        "/sbin",
        "/bin",
    ];
    DIRS.iter()
        .map(|d| Path::new(d).join(tool))
        .find(|p| p.is_file())
        .map(|p| p.canonicalize().unwrap_or(p))
}

/// Restrict each tool in `tools` that is installed. `done` holds the real
/// files already handled, so `cc` and `gcc`, or `nc` and `ncat`, are only
/// restricted and reported once.
fn restrict_tools(
    ctx: &DefenderContext,
    pm: PkgManager,
    tools: &[&str],
    done: &mut HashSet<PathBuf>,
) {
    for &tool in tools {
        let Some(path) = which(tool) else {
            ctx.debug(&format!("  {} not found — skipping", tool));
            continue;
        };
        let Ok(real) = std::fs::canonicalize(&path) else {
            continue;
        };
        if done.insert(real.clone()) {
            restrict_binary(ctx, &real, pm);
        }
    }
}

/// Restrict compilers and recon/tunnelling tools to mode 750.
///
/// Package managers and curl/wget are intentionally left alone — see the module
/// docs for why.
pub fn run(ctx: &DefenderContext) -> Result {
    ctx.log_msg("[+] Hardening program permissions...");
    let pm = detect_package_manager();
    let mut done = HashSet::new();
    ctx.log_msg("[+] Checking compiler permissions...");
    restrict_tools(ctx, pm, COMPILERS, &mut done);
    ctx.log_msg("[+] Checking network tool permissions...");
    restrict_tools(ctx, pm, NETWORK_TOOLS, &mut done);
    ctx.log_msg("[✓] Program permission hardening complete");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn world_exec_bit_detected_for_common_modes() {
        assert!(is_world_executable(0o755));
        assert!(is_world_executable(0o777));
        assert!(is_world_executable(0o711));
        assert!(is_world_executable(0o751));
        assert!(is_world_executable(0o001));
    }

    #[test]
    fn restricted_mode_not_world_executable() {
        assert!(!is_world_executable(0o750));
        assert!(!is_world_executable(0o700));
        assert!(!is_world_executable(0o640));
        assert!(!is_world_executable(0o600));
        assert!(!is_world_executable(0o000));
    }

    #[test]
    fn group_exec_not_confused_with_world_exec() {
        // Group-executable (bit 3) must not be treated as world-executable (bit 0).
        assert!(!is_world_executable(0o710));
        assert!(!is_world_executable(0o770));
        assert!(!is_world_executable(0o750));
    }

    #[test]
    fn setuid_world_exec_still_detected() {
        // SUID + world-exec should still be flagged.
        assert!(is_world_executable(0o4755));
        assert!(!is_world_executable(0o4750));
    }

    #[test]
    fn statoverride_lines_are_matched_by_exact_path() {
        let list = "root root 0750 /usr/bin/gcc-13\nroot crontab 2755 /usr/bin/crontab\n";
        assert_eq!(statoverride_mode(list, "/usr/bin/gcc-13"), Some(0o750));
        assert_eq!(statoverride_mode(list, "/usr/bin/gcc"), None);
        assert_eq!(statoverride_mode(list, "/usr/bin/crontab"), Some(0o2755));
    }

    #[test]
    fn only_a_missing_or_open_override_is_replaced() {
        assert!(needs_statoverride(None));
        assert!(needs_statoverride(Some(0o755)));
        assert!(!needs_statoverride(Some(0o750)));
        assert!(!needs_statoverride(Some(0o000)));
    }

    #[test]
    fn mode_zero_is_not_world_executable() {
        assert!(!is_world_executable(0));
    }

    #[test]
    fn setgid_world_exec_detected() {
        assert!(is_world_executable(0o2755));
        assert!(!is_world_executable(0o2750));
    }
}
