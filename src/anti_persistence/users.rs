//! Local account analysis.
//!
//! An added account — or an existing service account quietly given a login
//! shell or NOPASSWD sudo — is persistence that survives password changes.
//! The module flags three classes of risk:
//!
//! - **UID 0, not root** — a second root account is a classic red-team trick.
//! - **NOPASSWD sudo** — the account can escalate without a password.
//! - **Login shell on a service account** — e.g. `www-data` with `/bin/bash`.
//!
//! Legitimate-looking accounts (UID ≥ 1000, sensible shell, no NOPASSWD) are
//! emitted as Info so the operator has a full picture without noise.

use std::fs;
use std::path::{Path, PathBuf};

use crate::core::{
    Action, DefenderContext, DefenderError, Finding, Result, Severity, Verdict, require_root,
};

/// Parsed fields from one `/etc/passwd` line.
struct Account {
    /// Login name.
    name: String,
    /// Numeric user ID.
    uid: u32,
    /// Home directory path.
    home: PathBuf,
    /// Login shell path.
    shell: String,
    /// The raw line from `/etc/passwd`, used for evidence logging.
    raw_line: String,
}

/// Walk `/etc/passwd`, analyse each non-system account, and emit a verdict.
pub fn run(ctx: &DefenderContext) -> Result {
    if require_root().is_err() {
        if !ctx.in_tui() {
            eprintln!("[!] Not running as root — users check skipped");
        }
        ctx.emit(Finding::new(
            Severity::Medium,
            "users",
            "Not running as root — users check skipped",
            "Run as root to inspect local accounts and sudoers.",
        ));
        return Err(DefenderError::NotRoot);
    }

    ctx.log_msg("[+] Checking local accounts...");

    let accounts = parse_passwd()?;

    for acct in &accounts {
        ctx.debug(&format!(
            "Reviewing account {} (uid={})",
            acct.name, acct.uid
        ));

        // Check for a second UID-0 account — always Critical. Only remove it
        // when a real `root` (uid 0) also exists: on a box where root was
        // renamed, deleting the only UID-0 account bricks it.
        if acct.uid == 0 && acct.name != "root" {
            if has_real_root(&accounts) {
                emit_uid0_finding(ctx, acct, &accounts);
            } else {
                emit_uid0_without_root(ctx, acct);
            }
            continue;
        }

        // Skip pure system accounts (uid < 1000) that don't have login shells.
        if acct.uid < 1000 && is_nologin_shell(&acct.shell) {
            continue;
        }

        let nopasswd = has_nopasswd_sudo(&acct.name);
        let ssh_key_count = count_ssh_keys(&acct.home);
        let service_shell = acct.uid < 1000 && !is_nologin_shell(&acct.shell);

        if ctx.in_tui() {
            emit_account_finding(ctx, acct, nopasswd, ssh_key_count, service_shell);
        } else {
            print_account_legacy(ctx, acct, nopasswd, ssh_key_count, service_shell);
        }
    }

    ctx.log_msg("[✓] Account check complete");
    Ok(())
}

/// True when an account literally named `root` with UID 0 exists.
fn has_real_root(accounts: &[Account]) -> bool {
    accounts.iter().any(|a| a.name == "root" && a.uid == 0)
}

/// Report a non-root UID-0 account on a box that has no `root` entry, without
/// touching it: it may be the only superuser left.
fn emit_uid0_without_root(ctx: &DefenderContext, acct: &Account) {
    ctx.log_evidence_line("/etc/passwd", &acct.raw_line);
    ctx.emit(
        Finding::new(
            Severity::Critical,
            "users",
            format!(
                "UID-0 account '{}' found and no 'root' account exists — NOT removed",
                acct.name
            ),
            format!("passwd_entry: {}\nremoved: false", acct.raw_line),
        )
        .with_context("user", acct.name.clone())
        .with_context("removed", "false")
        .with_verdict(
            Verdict::Investigate,
            "There is no account named root, so this may be the only superuser (root renamed). \
             Deleting it would lock everyone out. Restore a proper root entry first, then remove \
             this one by hand.",
        ),
    );
}

/// Directories that must never be removed as someone's "home".
const SYSTEM_HOMES: &[&str] = &[
    "/",
    "/root",
    "/home",
    "/bin",
    "/sbin",
    "/usr",
    "/usr/bin",
    "/usr/sbin",
    "/usr/local",
    "/etc",
    "/var",
    "/var/lib",
    "/var/spool",
    "/var/www",
    "/srv",
    "/opt",
    "/tmp",
    "/dev",
    "/nonexistent",
    "/proc",
    "/sys",
    "/run",
    "/boot",
    "/lib",
    "/lib64",
];

/// True when `home` belongs to one account only and is not a system path,
/// so removing it with the account cannot take anything else with it.
fn home_is_disposable(home: &Path, other_homes: &[&Path]) -> bool {
    let norm = |p: &Path| p.to_string_lossy().trim_end_matches('/').to_string();
    let h = norm(home);
    if h.is_empty() || !home.is_absolute() || SYSTEM_HOMES.contains(&h.as_str()) {
        return false;
    }
    !other_homes.iter().any(|o| {
        let o = norm(o);
        o == h || o.starts_with(&format!("{h}/")) || h.starts_with(&format!("{o}/"))
    })
}

/// Emit a Critical finding for a non-root UID-0 account and attempt removal.
fn emit_uid0_finding(ctx: &DefenderContext, acct: &Account, accounts: &[Account]) {
    // 1. Log the /etc/passwd entry as evidence before touching anything.
    ctx.log_evidence_line("/etc/passwd", &acct.raw_line);

    // 2. If /etc/shadow is readable, log the shadow entry too.
    if let Ok(shadow) = fs::read_to_string("/etc/shadow")
        && let Some(shadow_line) = shadow
            .lines()
            .find(|l| l.split(':').next() == Some(&acct.name))
    {
        // Whether a password is set matters for IR; the hash itself must not
        // end up in a report.
        ctx.log_evidence_line("/etc/shadow", &crate::core::redact_shadow_line(shadow_line));
    }

    // 3. Remove the account. `-f` is required: userdel refuses an account
    //    whose UID owns running processes, and for UID 0 that is every root
    //    process on the box. No `-r`: the home of a cloned root account is
    //    often /root itself, so it is handled separately below.
    let _removed = ctx.run_remediation(&["userdel", "-f", &acct.name]);

    // 3b. Quarantine the home directory only when it belonged to this account
    //     alone and is not a system path.
    let other_homes: Vec<&Path> = accounts
        .iter()
        .filter(|a| a.name != acct.name)
        .map(|a| a.home.as_path())
        .collect();
    if home_is_disposable(&acct.home, &other_homes) && acct.home.is_dir() {
        ctx.remove_path_logged(&acct.home);
    } else {
        ctx.log_msg(&format!(
            "[!] Left home directory {} in place (shared or system path)",
            acct.home.display()
        ));
    }

    // 4. Verify: re-read /etc/passwd and check whether the entry is still there.
    let still_present = fs::read_to_string("/etc/passwd")
        .map(|contents| {
            contents
                .lines()
                .any(|l| l.split(':').next() == Some(&acct.name))
        })
        .unwrap_or(false);

    // 5. Log proof.
    ctx.log_msg(&format!(
        "PROOF: {} still in /etc/passwd: {}",
        acct.name, still_present
    ));

    // 6. Emit the finding with the required context fields.
    ctx.emit(
        Finding::new(
            Severity::Critical,
            "users",
            format!(
                "UID-0 account '{}' is not root — backdoor account",
                acct.name
            ),
            format!(
                "Account '{}' has UID 0, granting full root privileges without being the \
                 canonical root account. This is a textbook red-team persistence technique.",
                acct.name
            ),
        )
        .with_context("user", acct.name.clone())
        .with_context("uid", "0")
        .with_context("removed", if !still_present { "true" } else { "false" })
        .with_context("passwd_entry", acct.raw_line.clone())
        .with_context("shell", acct.shell.clone())
        .with_context("home", acct.home.display().to_string())
        .with_verdict(
            Verdict::Remove,
            format!(
                "Any UID-0 account other than root is a backdoor. \
                 Delete it with `userdel -f {}` (never -r: its home is often /root). \
                 Also check /etc/sudoers for NOPASSWD entries for this account.",
                acct.name
            ),
        )
        .with_action(Action::Manual(format!("userdel -f {}", acct.name))),
    );
}

/// Emit a TUI finding for a normal (non-UID-0) account, rated by risk flags.
fn emit_account_finding(
    ctx: &DefenderContext,
    acct: &Account,
    nopasswd: bool,
    ssh_key_count: usize,
    service_shell: bool,
) {
    let (severity, verdict, recommendation) = risk_verdict(&acct.name, nopasswd, service_shell);

    let summary = if nopasswd {
        format!("{} has NOPASSWD sudo (uid={})", acct.name, acct.uid)
    } else if service_shell {
        format!(
            "{} is a service account with a login shell (uid={})",
            acct.name, acct.uid
        )
    } else {
        format!("Local account {} (uid={})", acct.name, acct.uid)
    };

    let mut finding = Finding::new(
        severity,
        "users",
        summary,
        format!(
            "account: {}\nuid: {}\nshell: {}",
            acct.name, acct.uid, acct.shell
        ),
    )
    .with_context("account", acct.name.clone())
    .with_context("uid", acct.uid.to_string())
    .with_context("shell", acct.shell.clone())
    .with_context("home", acct.home.display().to_string())
    .with_context("NOPASSWD sudo", if nopasswd { "yes" } else { "no" })
    .with_context("SSH keys", ssh_key_count.to_string())
    .with_verdict(verdict, recommendation);

    if service_shell {
        finding = finding.with_context(
            "note",
            "Service account (uid < 1000) with a login shell — should be /usr/sbin/nologin",
        );
    }

    finding = finding.with_action(Action::Manual(format!(
        "usermod -s /usr/sbin/nologin {}",
        acct.name
    )));

    ctx.emit(finding);
}

/// Print a legacy (non-TUI) summary line for an account.
fn print_account_legacy(
    ctx: &DefenderContext,
    acct: &Account,
    nopasswd: bool,
    ssh_key_count: usize,
    service_shell: bool,
) {
    let flags: Vec<&str> = [
        nopasswd.then_some("NOPASSWD-sudo"),
        service_shell.then_some("service-with-login-shell"),
        (ssh_key_count > 0).then_some("has-ssh-keys"),
    ]
    .into_iter()
    .flatten()
    .collect();

    if flags.is_empty() {
        ctx.debug(&format!("  {} uid={} — OK", acct.name, acct.uid));
    } else {
        println!(
            "[!] {} uid={} shell={} — {}",
            acct.name,
            acct.uid,
            acct.shell,
            flags.join(", ")
        );
    }
}

/// Choose severity, verdict, and recommendation text based on account risk flags.
fn risk_verdict(name: &str, nopasswd: bool, service_shell: bool) -> (Severity, Verdict, String) {
    if nopasswd {
        (
            Severity::High,
            Verdict::Remove,
            format!(
                "Account '{}' can escalate to root without a password. In CCDC this is \
                 almost always a red-team implant. Remove the NOPASSWD entry from \
                 /etc/sudoers (or /etc/sudoers.d/) with `visudo`.",
                name
            ),
        )
    } else if service_shell {
        (
            Severity::Medium,
            Verdict::Disable,
            format!(
                "Service account '{}' has an interactive login shell. Service accounts \
                 should use /usr/sbin/nologin. Change it with \
                 `usermod -s /usr/sbin/nologin {}`.",
                name, name
            ),
        )
    } else {
        (
            Severity::Info,
            Verdict::Investigate,
            format!(
                "Verify that account '{}' is expected on this box. \
                 If it was added by the red team, delete it with `userdel -r {}`.",
                name, name
            ),
        )
    }
}

/// True when `shell` is a no-login shell (the account cannot open a TTY).
fn is_nologin_shell(shell: &str) -> bool {
    // An empty shell field means /bin/sh, which is a login shell.
    shell == "/dev/null"
        || ["/nologin", "/false", "/sync", "/halt", "/shutdown"]
            .iter()
            .any(|s| shell.ends_with(s))
}

/// True when `name` appears in sudoers (including sudoers.d) with NOPASSWD.
fn has_nopasswd_sudo(name: &str) -> bool {
    check_sudoers_file("/etc/sudoers", name)
        || read_sudoers_d()
            .iter()
            .any(|path| check_sudoers_file(path, name))
}

/// Return true if `name` appears in the sudoers file at `path` with a NOPASSWD rule.
fn check_sudoers_file(path: &str, name: &str) -> bool {
    let Some(contents) = crate::core::scan::read_text_file(Path::new(path)) else {
        return false;
    };
    sudoers_grants_nopasswd(&contents, name, &groups_of(name))
}

/// Groups `name` belongs to, from `id -nG`.
fn groups_of(name: &str) -> Vec<String> {
    std::process::Command::new("id")
        .args(["-nG", name])
        .output()
        .ok()
        .map(|o| {
            String::from_utf8_lossy(&o.stdout)
                .split_whitespace()
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}

/// True when a NOPASSWD rule in `contents` has `name` (or one of `groups`
/// as `%group`) as its subject. The subject is the first token, matched
/// exactly, so user `mail` does not match a rule mentioning `/usr/bin/mail`.
fn sudoers_grants_nopasswd(contents: &str, name: &str, groups: &[String]) -> bool {
    contents
        .lines()
        .map(str::trim)
        .filter(|l| !l.starts_with('#') && l.contains("NOPASSWD"))
        .filter_map(|l| l.split_whitespace().next())
        .any(|subject| {
            subject.split(',').any(|s| {
                s == name
                    || s.strip_prefix('%')
                        .is_some_and(|g| groups.iter().any(|x| x == g))
            })
        })
}

/// Return the paths of all files inside `/etc/sudoers.d`.
fn read_sudoers_d() -> Vec<String> {
    let Ok(entries) = fs::read_dir("/etc/sudoers.d") else {
        return Vec::new();
    };
    entries
        .filter_map(|e| e.ok())
        .map(|e| e.path().to_string_lossy().into_owned())
        .collect()
}

/// Number of public keys in `home/.ssh/authorized_keys`.
fn count_ssh_keys(home: &std::path::Path) -> usize {
    let path = home.join(".ssh").join("authorized_keys");
    let Some(contents) = crate::core::scan::read_text_file(&path) else {
        return 0;
    };
    contents
        .lines()
        .filter(|l| {
            let t = l.trim();
            !t.is_empty() && !t.starts_with('#')
        })
        .count()
}

/// Parse all accounts from `/etc/passwd`.
fn parse_passwd() -> Result<Vec<Account>> {
    let contents = fs::read_to_string("/etc/passwd")?;

    Ok(contents
        .lines()
        .filter_map(|line| {
            let fields: Vec<&str> = line.split(':').collect();
            if fields.len() < 7 {
                return None;
            }
            let uid: u32 = fields[2].parse().ok()?;
            Some(Account {
                name: fields[0].to_string(),
                uid,
                home: PathBuf::from(fields[5]),
                shell: fields[6].to_string(),
                raw_line: line.to_string(),
            })
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cloned_root_homes_are_never_disposable() {
        let others = [Path::new("/root"), Path::new("/home/alice")];
        assert!(!home_is_disposable(Path::new("/root"), &others));
        assert!(!home_is_disposable(Path::new("/root/"), &[]));
        assert!(!home_is_disposable(Path::new("/"), &[]));
        assert!(!home_is_disposable(Path::new("/var/www"), &[]));
        assert!(!home_is_disposable(Path::new("/home/alice"), &others));
        assert!(!home_is_disposable(Path::new("/home"), &others));
        assert!(!home_is_disposable(Path::new("relative"), &[]));
        assert!(home_is_disposable(Path::new("/home/toor"), &others));
        assert!(home_is_disposable(Path::new("/var/lib/.sysd"), &others));
    }

    #[test]
    fn nopasswd_subject_is_matched_exactly() {
        let rules = "deploy ALL=(ALL) NOPASSWD: /usr/bin/mail\n%wheel ALL=(ALL) NOPASSWD: ALL\n";
        assert!(!sudoers_grants_nopasswd(rules, "mail", &[]));
        assert!(sudoers_grants_nopasswd(rules, "deploy", &[]));
        assert!(sudoers_grants_nopasswd(rules, "alice", &["wheel".into()]));
    }

    #[test]
    fn stock_rhel_service_shells_are_nologin() {
        assert!(is_nologin_shell("/bin/sync"));
        assert!(is_nologin_shell("/sbin/halt"));
        assert!(is_nologin_shell("/sbin/shutdown"));
        assert!(is_nologin_shell("/usr/bin/nologin"));
    }

    #[test]
    fn renamed_root_is_detected() {
        let a = |n: &str, uid: u32| Account {
            name: n.into(),
            uid,
            home: PathBuf::from("/root"),
            shell: "/bin/bash".into(),
            raw_line: String::new(),
        };
        assert!(has_real_root(&[a("root", 0), a("toor", 0)]));
        assert!(!has_real_root(&[a("admin", 0)]));
    }

    #[test]
    fn nologin_shells_are_recognised() {
        assert!(is_nologin_shell("/usr/sbin/nologin"));
        assert!(is_nologin_shell("/bin/false"));
        assert!(!is_nologin_shell("/bin/bash"));
        assert!(!is_nologin_shell("/usr/bin/zsh"));
    }

    #[test]
    fn all_nologin_variants_recognised() {
        assert!(is_nologin_shell("/sbin/nologin"));
        assert!(is_nologin_shell("/usr/bin/false"));
        assert!(is_nologin_shell("/dev/null"));
    }

    #[test]
    fn common_login_shells_not_nologin() {
        assert!(!is_nologin_shell("/bin/sh"));
        assert!(!is_nologin_shell("/usr/bin/fish"));
        assert!(!is_nologin_shell("/usr/bin/tcsh"));
        assert!(!is_nologin_shell(""));
    }

    #[test]
    fn passwd_parse_extracts_uid_and_shell() {
        let contents = "root:x:0:0:root:/root:/bin/bash\n\
                        nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin\n";
        let accounts: Vec<Account> = contents
            .lines()
            .filter_map(|line| {
                let f: Vec<&str> = line.split(':').collect();
                if f.len() < 7 {
                    return None;
                }
                let uid: u32 = f[2].parse().ok()?;
                Some(Account {
                    name: f[0].to_string(),
                    uid,
                    home: PathBuf::from(f[5]),
                    shell: f[6].to_string(),
                    raw_line: line.to_string(),
                })
            })
            .collect();
        assert_eq!(accounts[0].uid, 0);
        assert_eq!(accounts[0].shell, "/bin/bash");
        assert_eq!(accounts[1].uid, 65534);
    }

    #[test]
    fn passwd_parse_skips_short_lines() {
        // Lines with fewer than 7 fields must be skipped.
        let contents = "bad_line:x:0\nroot:x:0:0:root:/root:/bin/bash\n";
        let accounts: Vec<Account> = contents
            .lines()
            .filter_map(|line| {
                let f: Vec<&str> = line.split(':').collect();
                if f.len() < 7 {
                    return None;
                }
                let uid: u32 = f[2].parse().ok()?;
                Some(Account {
                    name: f[0].to_string(),
                    uid,
                    home: PathBuf::from(f[5]),
                    shell: f[6].to_string(),
                    raw_line: line.to_string(),
                })
            })
            .collect();
        assert_eq!(accounts.len(), 1);
        assert_eq!(accounts[0].name, "root");
    }

    #[test]
    fn passwd_parse_skips_non_numeric_uid() {
        let contents =
            "broken:x:notanumber:0::/home/broken:/bin/sh\nroot:x:0:0:root:/root:/bin/bash\n";
        let accounts: Vec<Account> = contents
            .lines()
            .filter_map(|line| {
                let f: Vec<&str> = line.split(':').collect();
                if f.len() < 7 {
                    return None;
                }
                let uid: u32 = f[2].parse().ok()?;
                Some(Account {
                    name: f[0].to_string(),
                    uid,
                    home: PathBuf::from(f[5]),
                    shell: f[6].to_string(),
                    raw_line: line.to_string(),
                })
            })
            .collect();
        assert_eq!(accounts.len(), 1);
        assert_eq!(accounts[0].name, "root");
    }

    #[test]
    fn risk_verdict_nopasswd_is_high() {
        let (sev, verdict, msg) = risk_verdict("attacker", true, false);
        assert_eq!(sev, Severity::High);
        assert_eq!(verdict, Verdict::Remove);
        assert!(msg.contains("attacker"));
        assert!(msg.contains("NOPASSWD"));
    }

    #[test]
    fn risk_verdict_service_shell_is_medium() {
        let (sev, verdict, msg) = risk_verdict("www-data", false, true);
        assert_eq!(sev, Severity::Medium);
        assert_eq!(verdict, Verdict::Disable);
        assert!(msg.contains("www-data"));
        assert!(msg.contains("nologin"));
    }

    #[test]
    fn risk_verdict_clean_account_is_info() {
        let (sev, verdict, msg) = risk_verdict("alice", false, false);
        assert_eq!(sev, Severity::Info);
        assert_eq!(verdict, Verdict::Investigate);
        assert!(msg.contains("alice"));
    }

    #[test]
    fn risk_verdict_nopasswd_takes_priority_over_service_shell() {
        // When both flags are set, nopasswd wins (first branch).
        let (sev, verdict, _) = risk_verdict("svc", true, true);
        assert_eq!(sev, Severity::High);
        assert_eq!(verdict, Verdict::Remove);
    }
}
