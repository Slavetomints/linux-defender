//! Change the passwords of root and the invoking user.
//!
//! The first thing to do on a box the red team may already know the
//! passwords of. Paranoia's order is kept: before any password is typed, the
//! box is checked for anything that could collect it, and a hit needs a
//! second, explicit yes:
//!
//! - keystroke capture: `ptrace` tracers and known recorders, **including**
//!   ones among this process's ancestors (an attacker's `exec strace ... bash`
//!   in root's `.bashrc` is an ancestor of everything the operator runs);
//! - the PAM `password` stack `chpasswd` goes through: a `pam_exec.so` line,
//!   or a module that is unpackaged, modified or missing;
//! - `chpasswd` itself, run by absolute path (never through `PATH`, where
//!   sudo's `secure_path` puts `/usr/local/sbin` first) and checked against
//!   its package.
//!
//! `system-hardening` runs `--kill-sessions` before this step, so an intruder
//! still logged in is offered for removal before a password is typed.
//!
//! Passwords are read from `/dev/tty` with echo off, typed twice, and given
//! to `chpasswd` on its standard input: never on a command line, where any
//! account can read it from `/proc`, and never logged.
//!
//! This step only runs from the CLI with a terminal and as root; the TUI has
//! no way to prompt for a secret, so the step is not offered there.

use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};

use crate::anti_persistence::pam_modules;
use crate::core::pkg::PkgVerifier;
use crate::core::{DefenderContext, Result, prompt_hidden, prompt_yes, require_root};
use crate::monitoring::keyloggers;

/// Where `chpasswd` lives, in order of preference. Never looked up in `PATH`.
const CHPASSWD_PATHS: &[&str] = &["/usr/sbin/chpasswd", "/sbin/chpasswd"];

/// Offer to change root's password and the invoking user's.
pub fn run(ctx: &DefenderContext) -> Result {
    if !ctx.interactive() {
        ctx.log_msg("[!] Password changes need a terminal — skipped");
        return Ok(());
    }
    if require_root().is_err() {
        println!("[!] Not running as root — passwords not changed.");
        return Ok(());
    }

    let Some(chpasswd) = CHPASSWD_PATHS.iter().map(Path::new).find(|p| p.is_file()) else {
        ctx.log_msg("[!] chpasswd not found in /usr/sbin or /sbin — passwords not changed");
        return Ok(());
    };

    let mut warnings: Vec<String> = keyloggers::capture_suspects();
    warnings.extend(pam_modules::password_stack_risks());
    if !PkgVerifier::new().is_pristine(chpasswd) {
        warnings.push(format!(
            "{} is unpackaged or does not match its package",
            chpasswd.display()
        ));
    }
    if !warnings.is_empty() {
        println!("[!] A new password typed now may be captured:");
        for w in &warnings {
            println!("    - {w}");
        }
        println!(
            "    See `linux-defender monitoring --keyloggers` and \
             `anti-persistence --pam-modules`."
        );
        if !prompt_yes("[?] Type passwords anyway? (y/N)")? {
            ctx.log_msg("[!] Password changes skipped: password capture suspected");
            return Ok(());
        }
    }

    let invoking = std::env::var("SUDO_USER").ok();
    for user in accounts(invoking.as_deref()) {
        if !prompt_yes(&format!("[?] Change the password of {user}? (y/N)"))? {
            continue;
        }
        let Some(password) = ask_twice(&user) else {
            println!("[!] No terminal to read from — {user} unchanged.");
            continue;
        };
        if set_password(chpasswd, &user, &password) {
            let msg = format!("Changed the password of {user}");
            ctx.log_msg(&format!("[+] {msg}"));
            let _ = ctx.log(&msg);
        } else {
            ctx.log_msg(&format!("[!] chpasswd FAILED for {user}"));
        }
    }
    Ok(())
}

/// Root first, then the invoking user if it is a different, valid name.
pub fn accounts(invoking: Option<&str>) -> Vec<String> {
    let mut users = vec!["root".to_string()];
    if let Some(name) = invoking.map(str::trim)
        && valid_user(name)
        && name != "root"
    {
        users.push(name.to_string());
    }
    users
}

/// Whether `name` can go on a `chpasswd` line: non-empty, no `:` (the field
/// separator) and no whitespace or control characters.
pub fn valid_user(name: &str) -> bool {
    !name.is_empty()
        && !name.contains(':')
        && !name.chars().any(|c| c.is_whitespace() || c.is_control())
}

/// Ask until both entries match and are non-empty; `None` without a tty.
fn ask_twice(user: &str) -> Option<String> {
    loop {
        let first = prompt_hidden(&format!("New password for {user}: "))?;
        let second = prompt_hidden("Again: ")?;
        if !first.is_empty() && first == second {
            return Some(first);
        }
        println!("[!] Empty or not the same, try again.");
    }
}

/// The `chpasswd` input line for one account.
pub fn chpasswd_line(user: &str, password: &str) -> String {
    format!("{user}:{password}\n")
}

/// Run `chpasswd` (by absolute path) with the line on stdin. Returns whether
/// it succeeded.
fn set_password(chpasswd: &Path, user: &str, password: &str) -> bool {
    let Ok(mut child) = Command::new(chpasswd)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::inherit())
        .spawn()
    else {
        return false;
    };
    let wrote = child.stdin.take().is_some_and(|mut stdin| {
        stdin
            .write_all(chpasswd_line(user, password).as_bytes())
            .is_ok()
    });
    child.wait().is_ok_and(|s| s.success()) && wrote
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn root_comes_first_and_the_invoking_user_once() {
        assert_eq!(accounts(None), vec!["root"]);
        assert_eq!(accounts(Some("alice")), vec!["root", "alice"]);
        assert_eq!(accounts(Some("root")), vec!["root"]);
        assert_eq!(accounts(Some("")), vec!["root"]);
    }

    #[test]
    fn names_that_would_break_the_chpasswd_line_are_refused() {
        assert!(valid_user("alice"));
        assert!(!valid_user("root:x"));
        assert!(!valid_user("bob\nroot"));
        assert!(!valid_user("a b"));
        assert_eq!(accounts(Some("x:y")), vec!["root"]);
    }

    #[test]
    fn a_colon_in_the_password_is_kept() {
        assert_eq!(chpasswd_line("alice", "a:b c"), "alice:a:b c\n");
    }
}
