//! APT source integrity auditing.
//!
//! A rogue apt source is a supply-chain foothold: point the box at an attacker
//! mirror, or disable signature verification, and the next `apt-get install` or
//! unattended upgrade pulls attacker-controlled packages that run as root.
//!
//! Detection is behavioral, not name-based. We flag two things regardless of
//! what the file is called:
//!
//! 1. A source entry whose host is not a recognised Debian/Ubuntu mirror
//!    (points at attacker infrastructure).
//! 2. A source entry that disables package signature verification
//!    (`[trusted=yes]`, `allow-insecure=yes`, `allow-weak=yes`,
//!    `allow-downgrade-to-insecure=yes`, or the deb822 fields of those names).
//!
//! The option parsing ([`insecure_line_options`], [`insecure_stanza_fields`])
//! is shared: `--apt-hooks` and `--verify-signed-packages` ask
//! [`verification_off_entries`] instead of parsing sources themselves, so one
//! entry is reported once.
//!
//! This is read-only: apt sources are not auto-edited, since a wrong edit breaks
//! package installs mid-competition. Findings carry a manual remediation.

use std::path::{Path, PathBuf};

use crate::core::{Action, DefenderContext, Finding, Result, Severity, Verdict};

/// Files and directories that hold apt source definitions.
const SOURCES_FILE: &str = "/etc/apt/sources.list";
/// Directory holding drop-in apt source files.
const SOURCES_DIR: &str = "/etc/apt/sources.list.d";

/// Host suffixes that belong to the official Debian/Ubuntu archive network.
/// A source host that doesn't end in one of these is treated as untrusted.
const TRUSTED_HOST_SUFFIXES: &[&str] = &[
    ".debian.org",
    ".ubuntu.com",
    // local file:/cdrom sources are not remote supply-chain risks
];

/// One-line source options that disable or weaken signature verification.
const INSECURE_OPTIONS: &[&str] = &[
    "trusted=yes",
    "allow-insecure=yes",
    "allow-weak=yes",
    "allow-downgrade-to-insecure=yes",
];
/// deb822 fields (lower case) that do the same when `yes`, with how each is
/// shown.
const INSECURE_FIELDS: &[(&str, &str)] = &[
    ("trusted", "Trusted: yes"),
    ("allow-insecure", "Allow-Insecure: yes"),
    ("allow-weak", "Allow-Weak: yes"),
    (
        "allow-downgrade-to-insecure",
        "Allow-Downgrade-To-Insecure: yes",
    ),
];

/// Audit all apt source definitions for untrusted hosts and disabled verification.
pub fn run(ctx: &DefenderContext) -> Result {
    // RHEL family: same two questions for dnf/yum repos.
    audit_rpm_repos(ctx);
    if !Path::new(SOURCES_FILE).exists() && !Path::new(SOURCES_DIR).exists() {
        ctx.log_msg("[+] No apt sources present — skipping apt source audit");
        return Ok(());
    }

    ctx.log_msg("[+] Auditing apt sources...");
    let mut flagged = 0u32;
    for file in &source_files() {
        let Ok(content) = std::fs::read_to_string(file) else {
            continue;
        };
        if is_deb822(file) {
            flagged += audit_deb822(ctx, file, &content);
        } else {
            flagged += audit_one_line(ctx, file, &content);
        }
    }

    ctx.log_msg(&format!(
        "[✓] apt source audit: {} suspicious entr(ies)",
        flagged
    ));
    Ok(())
}

/// `sources.list` and the `.list`/`.sources` files in `sources.list.d`.
pub fn source_files() -> Vec<PathBuf> {
    let mut files: Vec<PathBuf> = Vec::new();
    if Path::new(SOURCES_FILE).exists() {
        files.push(PathBuf::from(SOURCES_FILE));
    }
    let mut dropins: Vec<PathBuf> = std::fs::read_dir(SOURCES_DIR)
        .into_iter()
        .flatten()
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            let ext = p.extension().and_then(|x| x.to_str()).unwrap_or("");
            ext == "list" || ext == "sources"
        })
        .collect();
    dropins.sort();
    files.extend(dropins);
    files
}

/// Whether a source file is in deb822 format.
fn is_deb822(file: &Path) -> bool {
    file.extension().and_then(|x| x.to_str()) == Some("sources")
}

/// The verification-disabling options of one one-line source entry.
pub fn insecure_line_options(line: &str) -> Vec<&'static str> {
    INSECURE_OPTIONS
        .iter()
        .copied()
        .filter(|opt| {
            line.split(['[', ']', ' '])
                .any(|tok| tok.eq_ignore_ascii_case(opt))
        })
        .collect()
}

/// The verification-disabling fields of one deb822 stanza.
pub fn insecure_stanza_fields(stanza: &str) -> Vec<&'static str> {
    stanza
        .lines()
        .filter_map(|l| l.split_once(':'))
        .filter_map(|(k, v)| {
            let key = k.trim().to_ascii_lowercase();
            let (_, shown) = INSECURE_FIELDS.iter().find(|(f, _)| *f == key)?;
            v.trim().eq_ignore_ascii_case("yes").then_some(*shown)
        })
        .collect()
}

/// Whether a trimmed one-line source line is an active entry.
fn is_entry(line: &str) -> bool {
    line.starts_with("deb ") || line.starts_with("deb-src ") || line.starts_with("deb[")
}

/// Every source entry that turns signature verification off, as (file,
/// what), whatever its host or scheme: a local `file:` source with
/// `trusted=yes` still installs unsigned packages.
pub fn verification_off_entries() -> Vec<(PathBuf, String)> {
    let mut found = Vec::new();
    for file in source_files() {
        let Ok(content) = std::fs::read_to_string(&file) else {
            continue;
        };
        found.extend(
            verification_off_in(&content, is_deb822(&file))
                .into_iter()
                .map(|what| (file.clone(), what)),
        );
    }
    found
}

/// The verification-disabling entries in one source file's text.
pub fn verification_off_in(content: &str, deb822: bool) -> Vec<String> {
    if deb822 {
        return content
            .split("\n\n")
            .flat_map(insecure_stanza_fields)
            .map(str::to_string)
            .collect();
    }
    content
        .lines()
        .map(str::trim)
        .filter(|l| is_entry(l) && !insecure_line_options(l).is_empty())
        .map(str::to_string)
        .collect()
}

/// Host suffixes for official RHEL-family and common vendor repositories.
const TRUSTED_RPM_HOST_SUFFIXES: &[&str] = &[
    ".rockylinux.org",
    "rockylinux.org",
    ".redhat.com",
    ".centos.org",
    ".almalinux.org",
    ".fedoraproject.org",
    ".microsoft.com", // packages.microsoft.com: dotnet for nopCommerce
    ".nginx.org",
    ".remirepo.net",
    ".mariadb.org",
];

/// One `[section]` of a .repo file.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct RepoSection {
    /// Section id.
    pub id: String,
    /// `enabled=` (defaults to true).
    pub enabled: bool,
    /// `gpgcheck=` value, if set.
    pub gpgcheck: Option<bool>,
    /// Hosts from `baseurl=` / `mirrorlist=` / `metalink=`.
    pub hosts: Vec<String>,
}

/// Parse a dnf/yum `.repo` (or dnf.conf) file into sections.
pub fn parse_repo_file(text: &str) -> Vec<RepoSection> {
    let mut out: Vec<RepoSection> = Vec::new();
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if let Some(id) = line.strip_prefix('[').and_then(|l| l.strip_suffix(']')) {
            out.push(RepoSection {
                id: id.to_string(),
                enabled: true,
                ..Default::default()
            });
            continue;
        }
        let Some(cur) = out.last_mut() else {
            continue;
        };
        let Some((k, v)) = line.split_once('=') else {
            // Continuation lines of a multi-URL baseurl.
            if let Some(h) = host_of(line) {
                cur.hosts.push(h);
            }
            continue;
        };
        let (k, v) = (k.trim().to_ascii_lowercase(), v.trim());
        let truthy = matches!(v.to_ascii_lowercase().as_str(), "1" | "yes" | "true" | "on");
        match k.as_str() {
            "enabled" => cur.enabled = truthy,
            "gpgcheck" => cur.gpgcheck = Some(truthy),
            "baseurl" | "mirrorlist" | "metalink" => {
                cur.hosts.extend(v.split_whitespace().filter_map(host_of));
            }
            _ => {}
        }
    }
    out
}

/// Audit /etc/yum.repos.d and dnf.conf.
fn audit_rpm_repos(ctx: &DefenderContext) {
    let mut files: Vec<PathBuf> = Vec::new();
    for f in ["/etc/dnf/dnf.conf", "/etc/yum.conf"] {
        if Path::new(f).is_file() {
            files.push(PathBuf::from(f));
        }
    }
    if let Ok(entries) = std::fs::read_dir("/etc/yum.repos.d") {
        files.extend(
            entries
                .flatten()
                .map(|e| e.path())
                .filter(|p| p.extension().is_some_and(|x| x == "repo")),
        );
    }
    for file in files {
        let Some(text) = crate::core::scan::read_text_lossy(&file) else {
            continue;
        };
        for sec in parse_repo_file(&text) {
            if !sec.enabled && sec.id != "main" {
                continue;
            }
            let mut reasons = Vec::new();
            let mut severity = Severity::High;
            if sec.gpgcheck == Some(false) {
                reasons.push("gpgcheck=0 (signature verification disabled)".to_string());
                severity = Severity::Critical;
            }
            for h in &sec.hosts {
                let lower = h.to_ascii_lowercase();
                if !TRUSTED_RPM_HOST_SUFFIXES
                    .iter()
                    .any(|s| lower.ends_with(s) || lower == s.trim_start_matches('.'))
                {
                    reasons.push(format!("host '{h}' is not a known distro/vendor mirror"));
                }
            }
            if reasons.is_empty() {
                continue;
            }
            ctx.emit(
                Finding::new(
                    severity,
                    "apt_sources",
                    format!("Suspicious package repo [{}] in {}", sec.id, file.display()),
                    format!(
                        "file: {}\nrepo: {}\nreasons: {}",
                        file.display(),
                        sec.id,
                        reasons.join("; ")
                    ),
                )
                .with_path(file.clone())
                .with_verdict(
                    Verdict::Investigate,
                    "A repo like this can feed attacker packages to the next dnf install. \
                     Disable it (`dnf config-manager --set-disabled <id>`) or fix gpgcheck.",
                ),
            );
        }
    }
}

/// True when `host` is not part of the official Debian/Ubuntu mirror network.
fn is_untrusted_host(host: &str) -> bool {
    let h = host.to_ascii_lowercase();
    !TRUSTED_HOST_SUFFIXES.iter().any(|s| h.ends_with(s))
}

/// Extract the host portion of a URI like `http://deb.debian.org/debian`.
fn host_of(uri: &str) -> Option<String> {
    let rest = uri.split_once("://").map(|(_, r)| r)?;
    let host = rest.split(['/', ':']).next()?;
    (!host.is_empty()).then(|| host.to_string())
}

/// Scheme of a URI (`http`, `https`, `file`, `cdrom`, ...).
fn scheme_of(uri: &str) -> Option<String> {
    uri.split_once("://").map(|(s, _)| s.to_ascii_lowercase())
}

/// Audit a classic one-line-per-source file.
fn audit_one_line(ctx: &DefenderContext, file: &Path, content: &str) -> u32 {
    let mut flagged = 0;
    for raw in content.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if !is_entry(line) {
            continue;
        }

        // Options live in a single [ ... ] group right after the type.
        let insecure = insecure_line_options(line);

        // The URI is the first whitespace token starting with a scheme.
        let uri = line.split_whitespace().find(|t| t.contains("://"));
        let (scheme, host) = match uri {
            Some(u) => (scheme_of(u), host_of(u)),
            None => (None, None),
        };

        emit_if_suspicious(ctx, file, line, scheme, host, &insecure, &mut flagged);
    }
    flagged
}

/// Audit a deb822 `.sources` file (stanzas of `Key: value`).
fn audit_deb822(ctx: &DefenderContext, file: &Path, content: &str) -> u32 {
    let mut flagged = 0;
    for stanza in content.split("\n\n") {
        if stanza.trim().is_empty() {
            continue;
        }
        let mut uris: Vec<String> = Vec::new();
        for line in stanza.lines() {
            let lower = line.to_ascii_lowercase();
            if let Some(v) = lower.strip_prefix("uris:") {
                uris.extend(v.split_whitespace().map(|s| s.to_string()));
            }
        }
        let insecure = insecure_stanza_fields(stanza);
        if uris.is_empty() {
            continue;
        }
        for uri in &uris {
            emit_if_suspicious(
                ctx,
                file,
                uri,
                scheme_of(uri),
                host_of(uri),
                &insecure,
                &mut flagged,
            );
        }
    }
    flagged
}

/// Emit a finding when an entry is on an untrusted host or disables verification.
fn emit_if_suspicious(
    ctx: &DefenderContext,
    file: &Path,
    entry: &str,
    scheme: Option<String>,
    host: Option<String>,
    insecure: &[&str],
    flagged: &mut u32,
) {
    // Local file:/cdrom sources carry no remote supply-chain risk.
    if matches!(scheme.as_deref(), Some("file") | Some("cdrom")) {
        return;
    }

    let untrusted_host = host.as_deref().map(is_untrusted_host).unwrap_or(false);
    let verification_off = !insecure.is_empty();
    if !untrusted_host && !verification_off {
        return;
    }

    *flagged += 1;
    let mut reasons = Vec::new();
    if untrusted_host {
        reasons.push(format!(
            "host '{}' is not an official Debian/Ubuntu mirror",
            host.as_deref().unwrap_or("?")
        ));
    }
    if verification_off {
        reasons.push(format!(
            "signature verification disabled ({})",
            insecure.join(", ")
        ));
    }

    // Disabled verification is unambiguous; an untrusted host alone warrants review.
    let severity = if verification_off {
        Severity::Critical
    } else {
        Severity::High
    };

    ctx.log_evidence_line(&file.display().to_string(), entry);
    ctx.emit(
        Finding::new(
            severity,
            "apt_sources",
            format!(
                "Suspicious apt source in {}: {}",
                file.display(),
                reasons.join("; ")
            ),
            format!(
                "file: {}\nentry: {}\nreasons: {}",
                file.display(),
                entry,
                reasons.join("; ")
            ),
        )
        .with_path(file.to_path_buf())
        .with_context("file", file.display().to_string())
        .with_context("entry", entry.to_string())
        .with_context("reasons", reasons.join("; "))
        .with_verdict(
            Verdict::Investigate,
            format!(
                "This apt source could pull attacker-controlled packages that run as root. \
                 {}. Remove the entry (or restore the clean sources.list) and run \
                 `apt-get update` before any install.",
                reasons.join("; ")
            ),
        )
        .with_action(Action::Manual(format!(
            "review and remove the offending line in {}",
            file.display()
        ))),
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn trusted_mirrors_pass() {
        assert!(!is_untrusted_host("deb.debian.org"));
        assert!(!is_untrusted_host("security.debian.org"));
        assert!(!is_untrusted_host("archive.ubuntu.com"));
        assert!(!is_untrusted_host("us.archive.ubuntu.com"));
    }

    #[test]
    fn rogue_hosts_flagged() {
        assert!(is_untrusted_host("evil.attacker.net"));
        assert!(is_untrusted_host("192.168.1.50"));
        assert!(is_untrusted_host("debian.org.evil.com"));
    }

    #[test]
    fn host_extraction() {
        assert_eq!(
            host_of("http://deb.debian.org/debian").as_deref(),
            Some("deb.debian.org")
        );
        assert_eq!(
            host_of("https://evil.net:8080/x").as_deref(),
            Some("evil.net")
        );
        assert_eq!(scheme_of("http://x/y").as_deref(), Some("http"));
        assert_eq!(host_of("notauri"), None);
    }

    #[test]
    fn deb822_trusted_yes_is_detected() {
        let ctx = DefenderContext::new(std::path::PathBuf::from("/dev/null"), false);
        let stanza = "Types: deb\nURIs: http://evil.net/debian\nSuites: bookworm\nTrusted: yes\n";
        let n = audit_deb822(&ctx, Path::new("/etc/apt/sources.list.d/x.sources"), stanza);
        assert_eq!(n, 1);
    }

    #[test]
    fn every_insecure_option_and_field_is_found_once() {
        let list = "deb [arch=amd64 trusted=yes] http://deb.debian.org/debian bookworm main\n\
                    # deb [trusted=yes] http://x/ y z\n\
                    deb [signed-by=/etc/apt/keyrings/x.gpg] http://ok/ stable main\n\
                    deb [allow-downgrade-to-insecure=yes] file:/srv/mirror ./\n";
        assert_eq!(verification_off_in(list, false).len(), 2);
        let deb822 = "Types: deb\nURIs: http://a/\nTrusted: yes\n\n\
                      Types: deb\nURIs: http://b/\nAllow-Weak: YES\nTrusted: no\n";
        assert_eq!(
            verification_off_in(deb822, true),
            vec!["Trusted: yes", "Allow-Weak: yes"]
        );
    }

    #[test]
    fn one_line_legit_mirror_not_flagged() {
        let ctx = DefenderContext::new(std::path::PathBuf::from("/dev/null"), false);
        let content = "deb http://deb.debian.org/debian bookworm main\n# comment\n";
        let n = audit_one_line(&ctx, Path::new("/etc/apt/sources.list"), content);
        assert_eq!(n, 0);
    }

    #[test]
    fn one_line_trusted_option_flagged() {
        let ctx = DefenderContext::new(std::path::PathBuf::from("/dev/null"), false);
        let content = "deb [trusted=yes] http://deb.debian.org/debian bookworm main\n";
        let n = audit_one_line(&ctx, Path::new("/etc/apt/sources.list"), content);
        assert_eq!(n, 1);
    }

    #[test]
    fn one_line_rogue_host_flagged() {
        let ctx = DefenderContext::new(std::path::PathBuf::from("/dev/null"), false);
        let content = "deb http://apt.evil.net/debian bookworm main\n";
        let n = audit_one_line(&ctx, Path::new("/etc/apt/sources.list"), content);
        assert_eq!(n, 1);
    }

    #[test]
    fn cdrom_and_file_sources_ignored() {
        let ctx = DefenderContext::new(std::path::PathBuf::from("/dev/null"), false);
        let content = "deb cdrom:[Debian]/ bookworm main\ndeb file:/srv/mirror bookworm main\n";
        let n = audit_one_line(&ctx, Path::new("/etc/apt/sources.list"), content);
        assert_eq!(n, 0);
    }

    #[test]
    fn rpm_repo_parsing_flags_gpgcheck_off_and_odd_hosts() {
        let text = "[baseos]\nbaseurl=https://dl.rockylinux.org/$contentdir/9/BaseOS/x86_64/os/\ngpgcheck=1\n\
[evil]\nbaseurl=http://10.9.9.9/repo/\ngpgcheck=0\nenabled=1\n[off]\nbaseurl=http://x/\nenabled=0\n";
        let secs = parse_repo_file(text);
        assert_eq!(secs.len(), 3);
        assert_eq!(secs[0].hosts, vec!["dl.rockylinux.org".to_string()]);
        assert_eq!(secs[1].gpgcheck, Some(false));
        assert!(!secs[2].enabled);
    }
}
