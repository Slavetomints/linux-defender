//! Malicious binary detection via package-manager integrity and PHP extension auditing.
//!
//! ## Check 1 — Package manager integrity
//! Runs `rpm -V` or `dpkg --verify` on critical service packages and flags any
//! file whose checksum no longer matches the package database. A modified
//! postfix or dovecot binary calling back to a red-team server is the classic
//! case this catches.
//!
//! ## Check 2 — PHP extension package ownership
//! Lists every `.so` file in the PHP extension directory and queries the
//! package manager to confirm it is package-owned. An unpackaged extension
//! is a strong indicator of a malicious PHP module injected by the red team.

use std::process::Command;

use crate::core::pkg::{PkgManager, detect_package_manager, is_package_owned};
use crate::core::{Action, DefenderContext, Finding, Result, Severity, Verdict};

/// Critical packages to verify on RPM-based systems.
const RPM_PACKAGES: &[&str] = &[
    "openssh-server",
    "openssh-clients",
    "postfix",
    "dovecot",
    "httpd",
    "nginx",
    "mariadb-server",
    "vsftpd",
    "php",
    "php-common",
    "php-cli",
    "php-fpm",
    "sudo",
    "pam",
    "shadow-utils",
    "coreutils",
    "procps-ng",
    "iproute",
    "util-linux",
    "systemd",
    "glibc",
    "openssl",
    "cronie",
];

/// Critical packages to verify on Debian-based systems.
const DEB_PACKAGES: &[&str] = &[
    "openssh-server",
    "openssh-client",
    "postfix",
    "dovecot-core",
    "dovecot-imapd",
    "dovecot-pop3d",
    "apache2",
    "nginx",
    "mariadb-server",
    "vsftpd",
    "php-common",
    "php-cli",
    "php-fpm",
    "libapache2-mod-php",
    "sudo",
    "libpam-modules",
    "libpam-runtime",
    "passwd",
    "login",
    "coreutils",
    "procps",
    "iproute2",
    "util-linux",
    "systemd",
    "libc6",
    "openssl",
    "cron",
];

// ── Entry point ───────────────────────────────────────────────────────────────

/// Run malicious binary checks: package integrity and PHP extension ownership.
pub fn run(ctx: &DefenderContext) -> Result {
    ctx.log_msg("[+] Checking for malicious/modified binaries...");

    let pkg_manager = detect_package_manager();
    check_package_integrity(ctx, pkg_manager);
    check_php_extensions(ctx, pkg_manager);

    ctx.log_msg("[✓] Malicious binary check complete");
    Ok(())
}

// ── Check 1: Package integrity ────────────────────────────────────────────────

/// Verify critical package file checksums via the package manager.
fn check_package_integrity(ctx: &DefenderContext, pm: PkgManager) {
    match pm {
        PkgManager::Rpm => check_rpm_integrity(ctx),
        PkgManager::Dpkg => check_dpkg_integrity(ctx),
        PkgManager::Unknown => {
            ctx.debug("No supported package manager found — skipping package integrity check");
        }
    }
}

/// Run `rpm -V <pkg>` for each critical package and emit findings for modified files.
fn check_rpm_integrity(ctx: &DefenderContext) {
    for &pkg in RPM_PACKAGES {
        // Check if the package is installed first; rpm -V on a missing package
        // prints an error and exits non-zero without useful output.
        let installed = Command::new("rpm")
            .args(["-q", "--quiet", pkg])
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        if !installed {
            ctx.debug(&format!("rpm: package {} not installed — skipping", pkg));
            continue;
        }

        ctx.debug(&format!("rpm -V {}", pkg));
        let Ok(out) = Command::new("rpm").args(["-V", pkg]).output() else {
            continue;
        };

        let stdout = String::from_utf8_lossy(&out.stdout);
        for line in stdout.lines() {
            let line = line.trim();
            if line.is_empty() {
                continue;
            }
            report_verify_line(ctx, PkgManager::Rpm, "rpm -V", pkg, line);
        }
    }
}

/// What one package-verify output line says about a file.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum VerifyHit {
    /// Content checksum differs from the package database.
    ChecksumMismatch,
    /// Size differs but the checksum test did not run or passed.
    SizeChanged,
    /// The file is gone.
    Missing,
}

/// Classify an `rpm -V` / `dpkg --verify` line. Returns the file path and
/// what changed, or `None` for config files (expected to diverge) and lines
/// that report nothing of interest.
///
/// Both tools print a 9-character flag field (`S.5....T.`, `??5??????`)
/// where the third character is `5` when the digest differs, an optional
/// attribute marker (`c` config, `d` doc, `g` ghost, `l`, `r`), then the
/// path, which may contain spaces. A missing file is reported as
/// `missing   c /path`.
pub(crate) fn classify_verify_line(line: &str) -> Option<(String, VerifyHit)> {
    let line = line.trim_end();
    let (flags, rest) = line.split_once(char::is_whitespace)?;
    let rest = rest.trim_start();
    let (attr, path) = match rest.split_once(char::is_whitespace) {
        Some((a, p)) if a.len() == 1 && !a.starts_with('/') => (a, p.trim_start()),
        _ => ("", rest),
    };
    if !path.starts_with('/') {
        return None;
    }
    // Config files legitimately differ (we edit sshd_config ourselves).
    if attr == "c" {
        return None;
    }
    if flags == "missing" {
        return Some((path.to_string(), VerifyHit::Missing));
    }
    if flags.len() < 3 {
        return None;
    }
    if flags.chars().nth(2) == Some('5') {
        Some((path.to_string(), VerifyHit::ChecksumMismatch))
    } else if flags.starts_with('S') {
        Some((path.to_string(), VerifyHit::SizeChanged))
    } else {
        None
    }
}

/// Command that reinstalls `pkg` for the detected package manager.
fn reinstall_hint(pm: PkgManager, pkg: &str) -> String {
    match pm {
        PkgManager::Rpm => format!("dnf reinstall -y {pkg}"),
        PkgManager::Dpkg => format!("apt-get install --reinstall -y {pkg}"),
        PkgManager::Unknown => format!("reinstall {pkg}"),
    }
}

/// Emit a finding for one verify line, if it reports tampering.
fn report_verify_line(ctx: &DefenderContext, pm: PkgManager, tool: &str, pkg: &str, line: &str) {
    let Some((path, hit)) = classify_verify_line(line) else {
        return;
    };
    let (severity, what) = match hit {
        VerifyHit::ChecksumMismatch => (Severity::Critical, "checksum mismatch"),
        VerifyHit::Missing => (Severity::High, "file missing"),
        VerifyHit::SizeChanged => (Severity::High, "size changed"),
    };
    let fix = reinstall_hint(pm, pkg);
    ctx.log_evidence_line(&format!("{tool} {pkg}"), line);
    ctx.emit(
        Finding::new(
            severity,
            "malicious_binaries",
            format!("Package file {what}: {path} (package: {pkg})"),
            format!(
                "package: {pkg}\nfile: {path}\n{tool} output: {line}\n\n\
                 The file no longer matches the package database. A replaced or patched \
                 binary is a common way to backdoor a service."
            ),
        )
        .with_path(std::path::PathBuf::from(&path))
        .with_context("package", pkg.to_string())
        .with_context("file", path.clone())
        .with_context(
            "verify_flags",
            line.split_whitespace().next().unwrap_or("").to_string(),
        )
        .with_verdict(
            Verdict::Investigate,
            format!("Copy {path} aside as evidence, then restore it with `{fix}`."),
        )
        .with_action(Action::Manual(fix)),
    );
}

/// Run `dpkg --verify <pkg>` for each critical package.
fn check_dpkg_integrity(ctx: &DefenderContext) {
    for &pkg in DEB_PACKAGES {
        let installed = Command::new("dpkg-query")
            .args(["-W", "-f=${Status}", pkg])
            .output()
            .map(|o| String::from_utf8_lossy(&o.stdout).contains("install ok installed"))
            .unwrap_or(false);
        if !installed {
            continue;
        }
        ctx.debug(&format!("dpkg --verify {}", pkg));
        let Ok(out) = Command::new("dpkg").args(["--verify", pkg]).output() else {
            continue;
        };

        // dpkg --verify exits 0 when clean; non-zero or output lines = problems.
        let stdout = String::from_utf8_lossy(&out.stdout);
        for line in stdout.lines() {
            let line = line.trim();
            if line.is_empty() {
                continue;
            }
            report_verify_line(ctx, PkgManager::Dpkg, "dpkg --verify", pkg, line);
        }
    }
}

// ── Check 2: PHP extension package ownership ──────────────────────────────────

/// Flag PHP extension .so files not owned by any package.
fn check_php_extensions(ctx: &DefenderContext, pm: PkgManager) {
    if pm == PkgManager::Unknown {
        ctx.debug("No package manager — skipping PHP extension ownership check");
        return;
    }

    // Get the runtime extension directory from PHP itself.
    let ext_dir = get_php_extension_dir();
    if ext_dir.is_empty() {
        ctx.debug("Could not determine PHP extension dir — php not installed or not in PATH");
        return;
    }

    ctx.log_msg(&format!("[+] Checking PHP extension dir: {}", ext_dir));

    let Ok(entries) = std::fs::read_dir(&ext_dir) else {
        ctx.debug(&format!("Could not read PHP extension dir: {}", ext_dir));
        return;
    };

    for entry in entries.flatten() {
        let path = entry.path();
        let Some(ext) = path.extension() else {
            continue;
        };
        if ext != "so" {
            continue;
        }

        let path_str = path.to_string_lossy().to_string();
        let owned = is_package_owned(&path_str, pm);

        if !owned {
            let size = std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0);

            ctx.log_evidence_line("php_extension_unpackaged", &path_str);
            ctx.emit(
                Finding::new(
                    Severity::High,
                    "malicious_binaries",
                    format!(
                        "PHP extension not owned by any package: {}",
                        path.file_name().unwrap_or_default().to_string_lossy()
                    ),
                    format!(
                        "path: {}\nsize: {} bytes\n\n\
                         This PHP extension .so file is not registered with the package \
                         manager. A red team may have installed a malicious PHP module \
                         to intercept requests, exfiltrate data, or maintain persistence.",
                        path_str, size
                    ),
                )
                .with_context("path", path_str.clone())
                .with_context("size_bytes", size.to_string())
                .with_verdict(
                    Verdict::Investigate,
                    format!(
                        "Inspect {} — if it is not a known legitimate extension, \
                         remove it and restart the web server / php-fpm.",
                        path_str
                    ),
                )
                .with_action(Action::Manual(format!("rm -f {}", path_str))),
            );
        }
    }
}

/// Ask PHP itself for its extension directory path.
fn get_php_extension_dir() -> String {
    Command::new("php")
        .args(["-r", "echo ini_get('extension_dir');"])
        .output()
        .ok()
        .and_then(|o| {
            if o.status.success() {
                Some(String::from_utf8_lossy(&o.stdout).trim().to_string())
            } else {
                None
            }
        })
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rpm_checksum_flag_is_third_column() {
        assert_eq!(
            classify_verify_line("S.5....T.    /usr/sbin/sshd"),
            Some(("/usr/sbin/sshd".into(), VerifyHit::ChecksumMismatch))
        );
        // Same size, different content: the case the old index-1 test missed.
        assert_eq!(
            classify_verify_line("..5....T.    /usr/bin/sudo"),
            Some(("/usr/bin/sudo".into(), VerifyHit::ChecksumMismatch))
        );
        assert_eq!(
            classify_verify_line("S.......T.   /usr/lib/x"),
            Some(("/usr/lib/x".into(), VerifyHit::SizeChanged))
        );
    }

    #[test]
    fn config_files_are_skipped_on_both_tools() {
        assert_eq!(
            classify_verify_line("S.5....T.  c /etc/ssh/sshd_config"),
            None
        );
        assert_eq!(
            classify_verify_line("??5?????? c /etc/ssh/sshd_config"),
            None
        );
    }

    #[test]
    fn dpkg_and_missing_lines_and_spaces_in_paths() {
        assert_eq!(
            classify_verify_line("??5??????   /usr/sbin/postfix"),
            Some(("/usr/sbin/postfix".into(), VerifyHit::ChecksumMismatch))
        );
        assert_eq!(
            classify_verify_line("missing     /usr/bin/ss"),
            Some(("/usr/bin/ss".into(), VerifyHit::Missing))
        );
        assert_eq!(
            classify_verify_line("..5......   /usr/share/doc/a b.txt"),
            Some(("/usr/share/doc/a b.txt".into(), VerifyHit::ChecksumMismatch))
        );
    }

    #[test]
    fn reinstall_hint_is_a_real_command() {
        assert_eq!(
            reinstall_hint(PkgManager::Rpm, "openssh-server"),
            "dnf reinstall -y openssh-server"
        );
    }
}
