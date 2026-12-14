//! Mail intercept detection.
//!
//! Detects a Postfix content_filter intercept attack. Indicators:
//!
//! - Hidden files or directories under `/usr/local/lib/` -- filter scripts
//!   and mail archive directories dropped by the attacker
//! - Any non-empty `content_filter` in `/etc/postfix/main.cf`
//! - Any `pipe` transport in `master.cf` whose `argv=` path is a hidden file
//!   or is in a suspicious directory
//! - Immutable flags on postfix config files blocking repair
//!
//! Detection is behavioral: we do not match on specific file names. Any hidden
//! script in `/usr/local/lib/` wired into Postfix is suspicious.

use std::path::Path;
use std::process::Command;

use crate::core::{Action, DefenderContext, Finding, Result, Severity, try_clear_immutable};

/// Path to the Postfix main configuration file.
const POSTFIX_MAIN: &str = "/etc/postfix/main.cf";
/// Path to the Postfix master process configuration.
const POSTFIX_MASTER: &str = "/etc/postfix/master.cf";

/// Directories where attackers drop filter scripts and mail archive stores.
/// `/usr/lib` and `/usr/lib64` are swept by the PAM check already.
const INTERCEPT_SCAN_DIRS: &[&str] = &["/usr/local/lib", "/var/lib", "/opt"];

/// Detect and remediate the postfix mail intercept attack.
pub fn run(ctx: &DefenderContext) -> Result {
    ctx.log_msg("[+] Checking for mail intercept artifacts...");

    check_hidden_intercept_files(ctx);
    check_postfix_content_filter(ctx);
    check_postfix_copy_params(ctx);
    check_postfix_master(ctx);
    check_postfix_immutable(ctx);

    ctx.log_msg("[✓] Mail intercept check complete");
    Ok(())
}

/// Scan for hidden files and directories that could be filter scripts or mail
/// archives. Package-owned entries are skipped; see [`super::hidden_sweep`].
fn check_hidden_intercept_files(ctx: &DefenderContext) {
    super::hidden_sweep::sweep(
        ctx,
        "mail_intercept",
        INTERCEPT_SCAN_DIRS,
        "suspected mail intercept artifact",
    );
}

/// Flag any non-empty `content_filter` wired into main.cf.
fn check_postfix_content_filter(ctx: &DefenderContext) {
    // Try postconf first; fall back to grepping main.cf directly.
    let value = Command::new("postconf")
        .args(["-h", "content_filter"])
        .output()
        .ok()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap_or_default();

    let value = if value.is_empty() {
        // Fallback: grep main.cf
        crate::core::scan::read_text_lossy(Path::new(POSTFIX_MAIN))
            .unwrap_or_default()
            .lines()
            // Postfix uses the last assignment in main.cf.
            .rev()
            .find(|l| {
                l.trim_start()
                    .strip_prefix("content_filter")
                    .is_some_and(|r| r.trim_start().starts_with('='))
            })
            .map(|l| {
                l.split_once('=')
                    .map(|x| x.1)
                    .unwrap_or("")
                    .trim()
                    .to_string()
            })
            .unwrap_or_default()
    } else {
        value
    };

    if value.is_empty() || value == "(empty)" {
        ctx.log_msg("[✓] postfix content_filter is not set");
        return;
    }

    ctx.emit(
        Finding::new(
            Severity::Critical,
            "mail_intercept",
            format!(
                "postfix content_filter is set: '{}' — all mail is being intercepted",
                value
            ),
            format!(
                "content_filter: {}\n\nEvery message postfix receives is passed to this filter. \
                 Clear it with: postconf -e 'content_filter=' && postfix reload",
                value
            ),
        )
        .with_context("content_filter", value)
        .with_action(Action::Manual(
            "postconf -e 'content_filter=' && postfix reload".to_string(),
        )),
    );
}

/// Value of a main.cf parameter: `postconf -h` when available (it resolves
/// defaults and the last assignment), else the last `name = value` line.
fn postconf_value(name: &str) -> String {
    if let Ok(o) = Command::new("postconf").args(["-h", name]).output()
        && o.status.success()
    {
        return String::from_utf8_lossy(&o.stdout).trim().to_string();
    }
    crate::core::scan::read_text_lossy(Path::new(POSTFIX_MAIN))
        .unwrap_or_default()
        .lines()
        .rev()
        .find_map(|l| {
            let (k, v) = l.split_once('=')?;
            (k.trim() == name && !l.trim_start().starts_with('#')).then(|| v.trim().to_string())
        })
        .unwrap_or_default()
}

/// Parameters that copy or hand every message to someone else.
const COPY_PARAMS: &[(&str, Severity, &str)] = &[
    (
        "always_bcc",
        Severity::Critical,
        "a blind copy of every message goes to this address",
    ),
    (
        "sender_bcc_maps",
        Severity::High,
        "blind copies per sender address",
    ),
    (
        "recipient_bcc_maps",
        Severity::High,
        "blind copies per recipient address",
    ),
    (
        "smtpd_milters",
        Severity::Medium,
        "every incoming message passes through this milter",
    ),
    (
        "non_smtpd_milters",
        Severity::Medium,
        "locally submitted mail passes through this milter",
    ),
];

/// Report main.cf parameters that copy mail or route it through a filter.
/// Milters are often legitimate (OpenDKIM, OpenDMARC), so they are review
/// items; a BCC to an outside address is not.
fn check_postfix_copy_params(ctx: &DefenderContext) {
    if !Path::new(POSTFIX_MAIN).exists() {
        return;
    }
    for (name, severity, why) in COPY_PARAMS {
        let value = postconf_value(name);
        if value.is_empty() {
            continue;
        }
        ctx.log_evidence_line(POSTFIX_MAIN, &format!("{name} = {value}"));
        ctx.emit(
            Finding::new(
                *severity,
                "mail_intercept",
                format!("postfix {name} is set: '{value}'"),
                format!("{name} = {value}\n\n{why}."),
            )
            .with_path(Path::new(POSTFIX_MAIN).to_path_buf())
            .with_verdict(
                crate::core::Verdict::Investigate,
                format!(
                    "Confirm '{value}' is yours. If not: `postconf -e '{name}='` and \
                     `postfix reload`."
                ),
            )
            .with_action(Action::Manual(format!(
                "postconf -e '{name}=' && postfix reload"
            ))),
        );
    }
}

/// Suspicious path prefixes in a postfix pipe transport argv.
const SUSPICIOUS_PIPE_PREFIXES: &[&str] = &[
    "/tmp/",
    "/var/tmp/",
    "/dev/shm/",
    "/home/",
    "/opt/",
    "/usr/local/lib/.",
    "/usr/lib/.",
];

/// Flag suspicious pipe transports in master.cf.
fn check_postfix_master(ctx: &DefenderContext) {
    let path = Path::new(POSTFIX_MASTER);
    let Some(contents) = crate::core::scan::read_text_lossy(std::path::Path::new(path)) else {
        return;
    };

    // Look for pipe transports whose argv= points to a suspicious location.
    // We don't match on specific transport names -- any pipe to a hidden or
    // temp-dir script is a mail intercept regardless of what it's called.
    let mut suspicious_lines: Vec<String> = Vec::new();
    let mut in_pipe_service = false;

    for line in contents.lines() {
        let trimmed = line.trim();
        // A service line (not indented) resets context.
        if !line.starts_with(' ')
            && !line.starts_with('\t')
            && !trimmed.is_empty()
            && !trimmed.starts_with('#')
        {
            in_pipe_service = trimmed
                .split_whitespace()
                .nth(7)
                .map(|t| t == "pipe")
                .unwrap_or(false);
        }
        // A per-service override routes mail through a filter just like
        // main.cf content_filter, and `postconf -h` never shows it.
        if !trimmed.starts_with('#')
            && let Some(v) = trimmed
                .strip_prefix("-o")
                .map(str::trim)
                .and_then(|r| r.strip_prefix("content_filter="))
            && !v.trim().is_empty()
        {
            suspicious_lines.push(line.to_string());
        }
        if in_pipe_service && trimmed.contains("argv=") {
            let after_argv = trimmed.split("argv=").nth(1).unwrap_or("");
            let prefix_hit = SUSPICIOUS_PIPE_PREFIXES
                .iter()
                .any(|p| after_argv.contains(p));
            // Also flag any pipe argv whose executable basename starts with '.' --
            // that's a hidden file regardless of which directory it's in.
            let hidden_basename = after_argv
                .split_whitespace()
                .next()
                .map(|exe| {
                    exe.rsplit('/')
                        .next()
                        .map(|b| b.starts_with('.') && b.len() > 1)
                        .unwrap_or(false)
                })
                .unwrap_or(false);
            if prefix_hit || hidden_basename {
                suspicious_lines.push(line.to_string());
            }
        }
    }

    if suspicious_lines.is_empty() {
        ctx.log_msg("[✓] postfix master.cf: no suspicious pipe transports");
        return;
    }

    for line in &suspicious_lines {
        ctx.log_evidence_line(POSTFIX_MASTER, line);
    }

    ctx.emit(
        Finding::new(
            Severity::Critical,
            "mail_intercept",
            format!(
                "postfix master.cf: {} suspicious pipe transport(s) pointing to hidden/temp paths",
                suspicious_lines.len()
            ),
            format!(
                "file: {}\nlines:\n  {}\n\nRemove these transport entries from master.cf, then: postfix reload",
                POSTFIX_MASTER,
                suspicious_lines.join("\n  ")
            ),
        )
        .with_path(path.to_path_buf())
        .with_action(Action::Manual(
            "Edit /etc/postfix/master.cf and remove suspicious pipe transport entries, then: postfix reload"
                .to_string(),
        )),
    );
}

/// Clear and report immutable flags on Postfix configs.
fn check_postfix_immutable(ctx: &DefenderContext) {
    for config in [POSTFIX_MAIN, POSTFIX_MASTER] {
        let path = Path::new(config);
        if !path.exists() {
            continue;
        }

        let lsattr = Command::new("lsattr")
            .arg(config)
            .output()
            .map(|o| String::from_utf8_lossy(&o.stdout).to_string())
            .unwrap_or_default();

        let is_immutable = lsattr
            .split_whitespace()
            .next()
            .map(|flags| flags.contains('i'))
            .unwrap_or(false);

        if !is_immutable {
            continue;
        }

        try_clear_immutable(path);
        let still = Command::new("lsattr")
            .arg(config)
            .output()
            .map(|o| {
                String::from_utf8_lossy(&o.stdout)
                    .split_whitespace()
                    .next()
                    .is_some_and(|f| f.contains('i'))
            })
            .unwrap_or(true);

        ctx.emit(
            Finding::new(
                Severity::High,
                "mail_intercept",
                format!(
                    "postfix config {} was immutable (+i) — {}",
                    config,
                    if still {
                        "flag NOT cleared"
                    } else {
                        "flag cleared"
                    }
                ),
                format!(
                    "file: {}\nflag_cleared: {}\n\nThe immutable flag prevents editing the \
                     postfix configuration to remove the content_filter.",
                    config, !still
                ),
            )
            .with_path(path.to_path_buf())
            .with_action(Action::Manual(format!("chattr -i {}", config))),
        );
    }
}
