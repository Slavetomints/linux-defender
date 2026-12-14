//! Privilege checks, account lookup, and operator prompts.
//!
//! Account lookup reads the real home directory out of `/etc/passwd` rather
//! than assuming `/home/<user>`, which is wrong for service accounts.

use std::fs;
use std::io::{self, Write};
use std::path::PathBuf;

use nix::unistd::Uid;

use super::{DefenderError, Result};

/// Error with [`DefenderError::NotRoot`] unless the process is root.
pub fn require_root() -> Result {
    if !Uid::effective().is_root() {
        return Err(DefenderError::NotRoot);
    }
    Ok(())
}

/// A local account as described by `/etc/passwd`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserAccount {
    /// Login name.
    pub name: String,
    /// Home directory as `/etc/passwd` records it.
    pub home: PathBuf,
    /// Login shell; service accounts use `nologin` or `false`.
    pub shell: String,
}

impl UserAccount {
    /// Whether this account can actually log in. Service accounts are pinned
    /// to `nologin` or `false`, and their dotfiles are not an attack surface
    /// worth prompting an operator about.
    ///
    /// # Examples
    ///
    /// ```
    /// use std::path::PathBuf;
    /// use linux_defender::core::UserAccount;
    ///
    /// let alice = UserAccount {
    ///     name: "alice".into(),
    ///     home: PathBuf::from("/home/alice"),
    ///     shell: "/bin/bash".into(),
    /// };
    /// let daemon = UserAccount {
    ///     name: "daemon".into(),
    ///     home: PathBuf::from("/usr/sbin"),
    ///     shell: "/usr/sbin/nologin".into(),
    /// };
    ///
    /// assert!(alice.can_log_in());
    /// assert!(!daemon.can_log_in());
    /// ```
    ///
    /// An empty shell field means `/bin/sh` to login(1) and sshd, so such an
    /// account *can* log in and its dotfiles are checked.
    pub fn can_log_in(&self) -> bool {
        self.shell != "/dev/null"
            && !["/nologin", "/false", "/sync", "/halt", "/shutdown"]
                .iter()
                .any(|s| self.shell.ends_with(s))
    }
}

/// Read every username from `/etc/passwd`.
pub fn collect_users() -> Result<Vec<String>> {
    Ok(collect_accounts()?.into_iter().map(|a| a.name).collect())
}

/// Read every account from `/etc/passwd`, including its real home directory.
///
/// Prefer this over assuming `/home/<user>`; accounts routinely live elsewhere.
pub fn collect_accounts() -> Result<Vec<UserAccount>> {
    Ok(parse_passwd(&fs::read_to_string("/etc/passwd")?))
}

/// Parse `/etc/passwd` content: `name:passwd:uid:gid:gecos:home:shell`.
fn parse_passwd(contents: &str) -> Vec<UserAccount> {
    contents
        .lines()
        .filter(|line| !line.trim().is_empty() && !line.starts_with('#'))
        .filter_map(|line| {
            let fields: Vec<&str> = line.split(':').collect();
            if fields.len() < 7 || fields[0].is_empty() {
                return None;
            }
            Some(UserAccount {
                name: fields[0].to_string(),
                home: PathBuf::from(fields[5]),
                shell: fields[6].to_string(),
            })
        })
        .collect()
}

/// Attempt to clear the immutable flag on `path` before a removal.
///
/// Runs `chattr -i <path>` and silently ignores all errors — the file may not
/// be on an ext4 filesystem, or the process may lack the privilege. Callers
/// should attempt this before any `rm` or file-write operation so that a
/// red-team `chattr +i` does not silently defeat remediation.
pub fn try_clear_immutable(path: &std::path::Path) {
    let _ = std::process::Command::new("chattr")
        .args(["-i", &path.to_string_lossy()])
        .output();
}

/// Ask the operator a yes/no question. Anything but `y` is treated as no.
pub fn prompt_yes(question: &str) -> Result<bool> {
    print!("{}\n> ", question);
    io::stdout().flush()?;

    let mut answer = String::new();
    io::stdin().read_line(&mut answer)?;

    Ok(answer.trim().eq_ignore_ascii_case("y"))
}

/// Ask for a secret without echoing it. Echo is turned back on even if
/// reading fails. With no terminal on stdin it reads a line as is (and gets
/// an empty string at end of input).
pub fn prompt_password(question: &str) -> Result<String> {
    print!("{question}: ");
    io::stdout().flush()?;

    /// Puts the saved terminal settings back on drop.
    struct Restore(libc::termios);
    impl Drop for Restore {
        fn drop(&mut self) {
            // SAFETY: tcsetattr reads a termios we own; fd 0 is stdin.
            unsafe {
                libc::tcsetattr(libc::STDIN_FILENO, libc::TCSANOW, &self.0);
            }
        }
    }

    // SAFETY: termios is plain data; tcgetattr fills it or fails.
    let mut saved: libc::termios = unsafe { std::mem::zeroed() };
    // SAFETY: as above; fd 0 is stdin.
    let tty = unsafe { libc::tcgetattr(libc::STDIN_FILENO, &mut saved) } == 0;
    let _restore = tty.then(|| {
        let mut quiet = saved;
        quiet.c_lflag &= !libc::ECHO;
        // SAFETY: tcsetattr reads a termios we own; fd 0 is stdin.
        unsafe {
            libc::tcsetattr(libc::STDIN_FILENO, libc::TCSANOW, &quiet);
        }
        Restore(saved)
    });

    let mut answer = String::new();
    io::stdin().read_line(&mut answer)?;
    if tty {
        println!();
    }
    Ok(answer.trim_end_matches(['\r', '\n']).to_string())
}

/// Ask the operator for a free-form string value.
pub fn prompt_string(question: &str) -> Result<String> {
    print!("{}\n> ", question);
    io::stdout().flush()?;

    let mut answer = String::new();
    io::stdin().read_line(&mut answer)?;

    Ok(answer.trim().to_string())
}

/// Ask for a string value, using `default` if the operator presses Enter.
pub fn prompt_string_default(question: &str, default: &str) -> Result<String> {
    print!("{} [{}]\n> ", question, default);
    io::stdout().flush()?;

    let mut answer = String::new();
    io::stdin().read_line(&mut answer)?;

    let trimmed = answer.trim();
    if trimmed.is_empty() {
        Ok(default.to_string())
    } else {
        Ok(trimmed.to_string())
    }
}

/// The first `max_chars` characters of `s`, cut on a character boundary.
///
/// Use this instead of byte slicing (`&s[..n]`) whenever `s` comes from a log
/// line, a network banner, a crontab or any other input an attacker can shape:
/// slicing through the middle of a multi-byte character panics.
///
/// # Examples
///
/// ```
/// use linux_defender::core::truncate_chars;
///
/// assert_eq!(truncate_chars("hello", 4), "hell");
/// assert_eq!(truncate_chars("héllo", 2), "hé");
/// assert_eq!(truncate_chars("short", 80), "short");
/// ```
pub fn truncate_chars(s: &str, max_chars: usize) -> &str {
    match s.char_indices().nth(max_chars) {
        Some((idx, _)) => &s[..idx],
        None => s,
    }
}

/// True when the program name `name` is one of `patterns`, or a variant of
/// one: a version (`python3`, `php8.2`, `php8.2-fpm`, `foo-2`) or any suffix
/// after a `.` (`python3.11`, `nc.openbsd`, `nc.traditional`,
/// `sh.distrib`). Debian runs netcat as `nc.openbsd` through the
/// alternatives symlink, so `/proc/<pid>/exe` never says `nc`.
///
/// A word after `-` or `_` is a different program (`make-ssl-cert` is not
/// `make`), so hyphenated variants that matter are listed as patterns of
/// their own (`php-fpm`, `php-cgi`, `httpd-prefork`). So is anything glued
/// on: a bare prefix test let `sh` match `sha256sum`, `shuf` and
/// `shutdown`, `go` match `gocryptfs`, and `ssh` match `sshd`.
///
/// # Examples
///
/// ```
/// use linux_defender::core::program_name_matches;
///
/// assert!(program_name_matches("python3.11", &["python3"]));
/// assert!(program_name_matches("php8.2-fpm", &["php"]));
/// assert!(program_name_matches("/usr/bin/nc.openbsd", &["nc"]));
/// assert!(program_name_matches("php-fpm8.2", &["php-fpm"]));
/// assert!(!program_name_matches("make-ssl-cert", &["make"]));
/// assert!(!program_name_matches("sha256sum", &["sh"]));
/// assert!(!program_name_matches("gocryptfs", &["go"]));
/// assert!(!program_name_matches("sshd", &["ssh"]));
/// ```
pub fn program_name_matches(name: &str, patterns: &[&str]) -> bool {
    let lower = name.to_ascii_lowercase();
    let base = lower.rsplit('/').next().unwrap_or(&lower);
    let base = base.trim_end_matches(" (deleted)");
    let is_digit = |c: char| c.is_ascii_digit();
    patterns.iter().any(|p| {
        let Some(rest) = base.strip_prefix(&p.to_ascii_lowercase()) else {
            return false;
        };
        rest.is_empty()
            || rest.starts_with('.')
            || rest.starts_with(is_digit)
            || rest
                .strip_prefix(['-', '_'])
                .is_some_and(|r| r.starts_with(is_digit))
    })
}

/// Strip ANSI/VT100 escape sequences so raw output renders cleanly in ratatui.
pub fn strip_ansi(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\x1b' {
            match chars.peek() {
                Some(&'[') => {
                    chars.next();
                    for c2 in chars.by_ref() {
                        if ('\x40'..='\x7e').contains(&c2) {
                            break;
                        }
                    }
                }
                Some(&']') => {
                    chars.next();
                    // OSC ends with BEL or ST (`ESC \\`); consume the `\\` of
                    // ST too, or it leaks into the output.
                    while let Some(c2) = chars.next() {
                        if c2 == '\x07' {
                            break;
                        }
                        if c2 == '\x1b' {
                            if chars.peek() == Some(&'\\') {
                                chars.next();
                            }
                            break;
                        }
                    }
                }
                _ => {
                    chars.next();
                }
            }
        } else {
            out.push(c);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = "\
root:x:0:0:root:/root:/bin/bash
daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin
alice:x:1000:1000:Alice:/home/alice:/bin/zsh
weird:x:1001:1001:Weird:/var/lib/weird:/bin/sh
";

    #[test]
    fn truncate_chars_never_splits_a_multibyte_character() {
        // 3-byte characters: every byte offset that is not a multiple of 3
        // would panic with a plain byte slice.
        let s = "€€€€€€€€€€";
        for n in 0..12 {
            let cut = truncate_chars(s, n);
            assert_eq!(cut.chars().count(), n.min(10));
        }
        // Replacement characters from a lossy decode of binary garbage.
        let lossy = String::from_utf8_lossy(&[0xff; 100]).into_owned();
        assert_eq!(truncate_chars(&lossy, 40).chars().count(), 40);
    }

    #[test]
    fn osc_with_string_terminator_is_fully_stripped() {
        assert_eq!(strip_ansi("\x1b]0;title\x1b\\done"), "done");
        assert_eq!(strip_ansi("\x1b]0;title\x07ok"), "ok");
        assert_eq!(strip_ansi("\x1b[31mred\x1b[0m"), "red");
    }

    #[test]
    fn parses_name_home_and_shell() {
        let accounts = parse_passwd(SAMPLE);

        assert_eq!(accounts.len(), 4);
        assert_eq!(accounts[0].name, "root");
        assert_eq!(accounts[0].home, PathBuf::from("/root"));
        assert_eq!(accounts[2].home, PathBuf::from("/home/alice"));
    }

    #[test]
    fn honours_non_standard_home_directories() {
        let accounts = parse_passwd(SAMPLE);
        let weird = accounts.iter().find(|a| a.name == "weird").unwrap();

        assert_eq!(weird.home, PathBuf::from("/var/lib/weird"));
    }

    #[test]
    fn service_accounts_are_not_login_capable() {
        let accounts = parse_passwd(SAMPLE);

        assert!(
            accounts
                .iter()
                .find(|a| a.name == "root")
                .unwrap()
                .can_log_in()
        );
        assert!(
            accounts
                .iter()
                .find(|a| a.name == "alice")
                .unwrap()
                .can_log_in()
        );
        assert!(
            !accounts
                .iter()
                .find(|a| a.name == "daemon")
                .unwrap()
                .can_log_in()
        );
    }

    #[test]
    fn skips_blank_comment_and_malformed_lines() {
        let accounts = parse_passwd("\n# a comment\nbroken:x:1\n\nroot:x:0:0::/root:/bin/sh\n");

        assert_eq!(accounts.len(), 1);
        assert_eq!(accounts[0].name, "root");
    }
}
