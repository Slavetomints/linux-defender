//! Deploy hardened system configurations.
//!
//! Applies targeted changes to `sshd_config`, kernel parameters via `sysctl`,
//! and cron access controls. Every change is logged before and after so the
//! operator can verify what happened and roll back if needed.
//!
//! The sysctl drop-in is applied on its own (`sysctl -p <file>`), not with
//! `sysctl --system`: that would also load every other drop-in, including
//! one an attacker planted (`kernel.core_pattern = |/tmp/x`, for one).
//! Drop-ins no package installed, or changed since, are listed with the
//! keys they set, since they still load at the next boot.
//!
//! Two settings carry a cost worth knowing before a scored check:
//! `kernel.yama.ptrace_scope = 2` stops non-root `gdb`/`strace -p`, and
//! `kernel.io_uring_disabled = 2` stops programs that need io_uring (some
//! databases and container runtimes fall back, a few fail).

use std::path::{Path, PathBuf};

use crate::core::pkg::PkgVerifier;
use crate::core::scan::{effective_line, read_text_file};
use crate::core::{Action, BoxType, DefenderContext, Finding, Result, Severity, Verdict};

/// Hardened sshd_config key-value pairs to enforce.
const SSH_SETTINGS: &[(&str, &str)] = &[
    ("PermitRootLogin", "no"),
    ("MaxAuthTries", "3"),
    ("LoginGraceTime", "30"),
    ("X11Forwarding", "no"),
    ("AllowAgentForwarding", "no"),
];

/// Kernel hardening parameters written as a sysctl drop-in, one
/// `key = value` per line. A leading `-` marks a key some kernels lack:
/// `sysctl` ignores a failure to set it, and the read-back skips it when
/// absent.
///
/// `log_martians` is left off too: on a network full of spoofed traffic it
/// fills the kernel ring buffer and journal, drowning out the messages
/// (module loads, segfaults) the monitoring checks read.
///
/// IP forwarding is deliberately absent: routers, Docker and VPN hosts need
/// it, and turning it off takes their scored services down. It is reported
/// instead, see [`forwarding_finding`].
const SYSCTL_CONF: &str = "\
net.ipv4.tcp_syncookies = 1
net.ipv4.conf.all.rp_filter = 1
net.ipv4.conf.default.rp_filter = 1
net.ipv4.conf.all.accept_source_route = 0
net.ipv4.conf.default.accept_source_route = 0
net.ipv6.conf.all.accept_source_route = 0
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.default.accept_redirects = 0
net.ipv4.conf.all.secure_redirects = 0
net.ipv6.conf.all.accept_redirects = 0
net.ipv6.conf.default.accept_redirects = 0
net.ipv4.conf.all.send_redirects = 0
net.ipv4.conf.default.send_redirects = 0
net.ipv4.icmp_echo_ignore_broadcasts = 1
net.ipv4.icmp_ignore_bogus_error_responses = 1
kernel.randomize_va_space = 2
kernel.kptr_restrict = 2
kernel.dmesg_restrict = 1
kernel.sysrq = 0
kernel.yama.ptrace_scope = 2
-dev.tty.legacy_tiocsti = 0
kernel.unprivileged_bpf_disabled = 1
net.core.bpf_jit_harden = 2
fs.suid_dumpable = 0
fs.protected_hardlinks = 1
fs.protected_symlinks = 1
fs.protected_fifos = 2
fs.protected_regular = 2
-net.mptcp.enabled = 0
-net.ipv4.tcp_migrate_req = 0
-kernel.kexec_load_disabled = 1
-kernel.perf_event_paranoid = 3
-kernel.io_uring_disabled = 2
-kernel.apparmor_restrict_unprivileged_userns = 1
";

/// Path for the sysctl hardening drop-in file. `sysctl --system` applies
/// files in name order and the last value wins, so the name must sort after
/// distribution files such as Ubuntu's `99-protect-links.conf`.
const SYSCTL_CONF_PATH: &str = "/etc/sysctl.d/zz-defender-hardening.conf";

/// Name earlier versions wrote; it lost to `99-protect-links.conf` and is
/// removed so two copies of the settings do not drift apart.
const OLD_SYSCTL_CONF_PATH: &str = "/etc/sysctl.d/99-defender-hardening.conf";

/// Where sysctl drop-ins are read from at boot, plus the legacy file.
const SYSCTL_SOURCES: &[&str] = &[
    "/etc/sysctl.conf",
    "/etc/sysctl.d",
    "/run/sysctl.d",
    "/usr/local/lib/sysctl.d",
    "/usr/lib/sysctl.d",
    "/lib/sysctl.d",
];

/// Disables core dumps, which can write a process's secrets to disk;
/// `fs.suid_dumpable` only covers setuid programs.
const NO_CORE_PATH: &str = "/etc/security/limits.d/99-defender-nocore.conf";

/// One sysctl key the drop-in sets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SysctlKey<'a> {
    /// Dotted key, e.g. `kernel.kptr_restrict`.
    pub key: &'a str,
    /// Value written.
    pub want: &'a str,
    /// Whether the key may be missing on this kernel.
    pub optional: bool,
}

/// Parse `key = value` lines, with the optional `-` prefix.
pub fn sysctl_keys(conf: &str) -> Vec<SysctlKey<'_>> {
    conf.lines()
        .filter_map(|line| {
            let (optional, line) = match line.trim().strip_prefix('-') {
                Some(l) => (true, l),
                None => (false, line.trim()),
            };
            let (key, want) = line.split_once('=')?;
            Some(SysctlKey {
                key: key.trim(),
                want: want.trim(),
                optional,
            })
        })
        .filter(|k| !k.key.is_empty() && !k.key.starts_with('#'))
        .collect()
}

/// Keys whose live value is not the one written, with that value (`None`
/// when unreadable). `read` returns a key's live value. Optional keys that
/// cannot be read are skipped: the kernel does not have them.
pub fn sysctl_mismatches<'a>(
    keys: &[SysctlKey<'a>],
    read: impl Fn(&str) -> Option<String>,
) -> Vec<(SysctlKey<'a>, Option<String>)> {
    keys.iter()
        .filter_map(|k| match read(k.key) {
            Some(v) if v.split_whitespace().eq(k.want.split_whitespace()) => None,
            Some(v) => Some((k.clone(), Some(v.trim().to_string()))),
            None if k.optional => None,
            None => Some((k.clone(), None)),
        })
        .collect()
}

/// Live value of a dotted sysctl key from `/proc/sys`.
fn read_sysctl(key: &str) -> Option<String> {
    std::fs::read_to_string(format!("/proc/sys/{}", key.replace('.', "/"))).ok()
}

/// Path to the main SSH daemon configuration file.
const SSHD_CONFIG_PATH: &str = "/etc/ssh/sshd_config";

/// Apply or update a single `key value` directive in an sshd_config-format string.
///
/// sshd uses the FIRST value it reads for a keyword, and `Include` pulls
/// drop-ins in wherever it appears. So every global occurrence of `key`
/// (active or commented, matched case-insensitively) is removed and the
/// directive is placed at the top of the global section: after the leading
/// comment header, before any `Include` and before the first `Match` block.
/// `Match` blocks are left untouched, and a directive never lands inside one.
pub(crate) fn apply_ssh_setting(contents: &str, key: &str, value: &str) -> String {
    let directive = format!("{} {}", key, value);
    let lines: Vec<&str> = contents.lines().collect();

    let match_start = lines
        .iter()
        .position(|l| ssh_keyword(l.trim()).is_some_and(|k| k.eq_ignore_ascii_case("match")))
        .unwrap_or(lines.len());

    let is_this_key = |line: &str| {
        let stripped = line.trim().trim_start_matches('#').trim();
        ssh_keyword(stripped).is_some_and(|k| k.eq_ignore_ascii_case(key))
    };

    let global: Vec<&str> = lines[..match_start]
        .iter()
        .copied()
        .filter(|l| !is_this_key(l))
        .collect();
    let insert_at = global
        .iter()
        .position(|l| {
            let t = l.trim();
            !t.is_empty() && !t.starts_with('#')
        })
        .unwrap_or(global.len());

    let mut output = String::new();
    for (i, line) in global.iter().enumerate() {
        if i == insert_at {
            output.push_str(&directive);
            output.push('\n');
        }
        output.push_str(line);
        output.push('\n');
    }
    if insert_at == global.len() {
        output.push_str(&directive);
        output.push('\n');
    }
    for line in &lines[match_start..] {
        output.push_str(line);
        output.push('\n');
    }
    output
}

/// The keyword of an sshd_config line (`Key value` or `Key=value`), if any.
fn ssh_keyword(line: &str) -> Option<&str> {
    let end = line
        .find(|c: char| c.is_whitespace() || c == '=')
        .unwrap_or(line.len());
    let kw = &line[..end];
    (!kw.is_empty() && kw.chars().all(|c| c.is_ascii_alphanumeric())).then_some(kw)
}

/// Apply all SSH hardening settings from [`SSH_SETTINGS`] to a config string.
pub(crate) fn apply_all_ssh_settings(contents: &str) -> String {
    let mut result = contents.to_string();
    for &(key, value) in SSH_SETTINGS {
        result = apply_ssh_setting(&result, key, value);
    }
    result
}

/// Write `contents` next to `path`, check it with `sshd -t`, save the original
/// to quarantine, then atomically replace `path`. Nothing changes on failure.
fn install_validated_sshd_config(
    path: &Path,
    contents: &str,
    ctx: &DefenderContext,
) -> std::result::Result<(), String> {
    use std::os::unix::fs::PermissionsExt;

    let tmp = path.with_extension("linux-defender.tmp");
    let mode = std::fs::metadata(path)
        .map(|m| m.permissions().mode() & 0o777)
        .unwrap_or(0o600);
    std::fs::write(&tmp, contents).map_err(|e| format!("write {}: {e}", tmp.display()))?;
    let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(mode));

    let sshd = ["/usr/sbin/sshd", "/usr/bin/sshd", "/sbin/sshd"]
        .into_iter()
        .find(|p| Path::new(p).exists())
        .unwrap_or("sshd");
    let check = std::process::Command::new(sshd)
        .arg("-t")
        .arg("-f")
        .arg(&tmp)
        .output();
    let verdict = match check {
        Ok(o) if o.status.success() => Ok(()),
        Ok(o) => Err(format!(
            "sshd -t rejected it: {}",
            String::from_utf8_lossy(&o.stderr).trim()
        )),
        Err(e) => Err(format!("could not run {sshd} -t to validate it: {e}")),
    };
    if let Err(e) = verdict {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }

    match crate::core::context::quarantine_copy(path) {
        Ok(saved) => ctx.log_msg(&format!(
            "[+] Original sshd_config saved to {}",
            saved.display()
        )),
        Err(e) => {
            let _ = std::fs::remove_file(&tmp);
            return Err(format!("could not back up the original: {e}"));
        }
    }

    std::fs::rename(&tmp, path).map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        format!("replace {}: {e}", path.display())
    })
}

/// Harden `/etc/ssh/sshd_config` and reload the SSH daemon.
fn harden_sshd(ctx: &DefenderContext) {
    ctx.log_msg("[+] Hardening sshd_config...");

    let path = Path::new(SSHD_CONFIG_PATH);
    let Ok(original) = std::fs::read_to_string(path) else {
        ctx.log_msg("[!] Could not read /etc/ssh/sshd_config — skipping SSH hardening");
        return;
    };

    ctx.log_evidence_line(
        SSHD_CONFIG_PATH,
        "(original config captured before hardening)",
    );

    let hardened = apply_all_ssh_settings(&original);

    if hardened == original {
        ctx.emit(Finding::new(
            Severity::Info,
            "configs",
            "sshd_config already has all hardened settings",
            "No changes were needed.",
        ));
        return;
    }

    ctx.log_evidence_line(SSHD_CONFIG_PATH, "(writing hardened config)");

    // Validate before installing: a config sshd rejects means no SSH at all
    // on the next restart, and SSH is scored.
    if let Err(e) = install_validated_sshd_config(path, &hardened, ctx) {
        ctx.log_msg(&format!("[!] sshd_config NOT changed: {e}"));
        ctx.emit(Finding::new(
            Severity::Medium,
            "configs",
            "sshd_config hardening skipped — the hardened config did not validate",
            format!("{e}\nThe original file was left in place."),
        ));
        return;
    }
    ctx.log_msg(&format!("[+] Wrote hardened {}", SSHD_CONFIG_PATH));

    // Reload — the daemon may be named sshd or ssh depending on the distro.
    let reloaded = ctx.run_remediation(&["systemctl", "reload", "sshd"])
        || ctx.run_remediation(&["systemctl", "reload", "ssh"]);

    let applied_settings: Vec<String> = SSH_SETTINGS
        .iter()
        .map(|(k, v)| format!("{} {}", k, v))
        .collect();

    ctx.emit(
        Finding::new(
            Severity::High,
            "configs",
            format!(
                "Hardened sshd_config ({} settings applied)",
                SSH_SETTINGS.len()
            ),
            format!(
                "Applied: {}\nSSH daemon reload: {}",
                applied_settings.join(", "),
                if reloaded {
                    "OK"
                } else {
                    "failed — restart sshd manually"
                }
            ),
        )
        .with_context("path", SSHD_CONFIG_PATH)
        .with_context("reloaded", if reloaded { "true" } else { "false" }),
    );
}

/// Write the sysctl hardening drop-in, apply it, and read every key back:
/// a later file or a running service may set a different value.
fn harden_sysctl(ctx: &DefenderContext) {
    ctx.log_msg("[+] Writing sysctl hardening configuration...");

    if let Err(e) = std::fs::write(SYSCTL_CONF_PATH, SYSCTL_CONF) {
        ctx.log_msg(&format!("[!] Failed to write {}: {}", SYSCTL_CONF_PATH, e));
        return;
    }
    ctx.log_msg(&format!("[+] Wrote {}", SYSCTL_CONF_PATH));
    if Path::new(OLD_SYSCTL_CONF_PATH).exists() {
        ctx.remove_path_logged(Path::new(OLD_SYSCTL_CONF_PATH));
    }
    if let Err(e) = std::fs::write(NO_CORE_PATH, "* hard core 0\n") {
        ctx.log_msg(&format!(
            "[!] Failed to write {}: {} — core dumps stay enabled",
            NO_CORE_PATH, e
        ));
    }

    report_foreign_sysctl(ctx);
    let applied = ctx.run_remediation(&["sysctl", "-p", SYSCTL_CONF_PATH]);
    let keys = sysctl_keys(SYSCTL_CONF);
    let mismatches = sysctl_mismatches(&keys, read_sysctl);

    ctx.emit(
        Finding::new(
            Severity::High,
            "configs",
            format!("Deployed sysctl hardening to {}", SYSCTL_CONF_PATH),
            format!(
                "Wrote {} kernel hardening parameters (syncookies, rp_filter, kptr_restrict, \
                 ptrace_scope, unprivileged BPF, protected links, etc.). ptrace_scope=2 stops \
                 non-root debuggers attaching; io_uring_disabled=2 stops io_uring users. \
                 Applied: {}. Live values differing: {}",
                keys.len(),
                if applied {
                    "yes"
                } else {
                    "no — run `sysctl -p` on the file manually"
                },
                mismatches.len()
            ),
        )
        .with_context("path", SYSCTL_CONF_PATH)
        .with_context("applied", if applied { "true" } else { "false" }),
    );

    for (k, live) in &mismatches {
        let now = live.as_deref().unwrap_or("unreadable");
        ctx.emit(
            Finding::new(
                Severity::Medium,
                "configs",
                format!("sysctl {} is {} not {}", k.key, now, k.want),
                format!("key: {}\nwanted: {}\nlive: {}", k.key, k.want, now),
            )
            .with_context("key", k.key)
            .with_verdict(
                Verdict::Investigate,
                format!(
                    "Another sysctl file, or something running, set {} after this tool. \
                     Find it with `grep -r {} /etc/sysctl.d /run/sysctl.d /usr/lib/sysctl.d \
                     /etc/sysctl.conf`.",
                    k.key, k.key
                ),
            )
            .with_action(Action::Manual(format!("sysctl -w {}={}", k.key, k.want))),
        );
    }

    if let Some(f) = forwarding_finding(ctx.box_type(), read_sysctl("net.ipv4.ip_forward")) {
        ctx.emit(f);
    }
}

/// Every sysctl config file read at boot other than this tool's own.
fn sysctl_files() -> Vec<PathBuf> {
    let mut files = Vec::new();
    for src in SYSCTL_SOURCES {
        let path = Path::new(src);
        if path.is_file() {
            files.push(path.to_path_buf());
            continue;
        }
        let mut found: Vec<PathBuf> = std::fs::read_dir(path)
            .into_iter()
            .flatten()
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.extension().is_some_and(|x| x == "conf") && p.is_file())
            .collect();
        found.sort();
        files.extend(found);
    }
    files.retain(|p| p != Path::new(SYSCTL_CONF_PATH));
    files
}

/// The `key = value` settings in sysctl config text.
pub fn sysctl_settings(text: &str) -> Vec<&str> {
    text.lines()
        .filter_map(effective_line)
        .filter(|l| l.contains('='))
        .collect()
}

/// Emit a finding for each sysctl file no package installed, or that
/// changed since, with the settings it makes.
fn report_foreign_sysctl(ctx: &DefenderContext) {
    let files = sysctl_files();
    let verifier = PkgVerifier::new();
    verifier.prime(&files);
    for file in files.iter().filter(|f| !verifier.is_pristine(f)) {
        let text = read_text_file(file).unwrap_or_default();
        let settings = sysctl_settings(&text);
        if settings.is_empty() {
            continue;
        }
        let owner = verifier.owner(file);
        ctx.emit(
            Finding::new(
                Severity::Medium,
                "configs",
                format!(
                    "sysctl file {} {}",
                    file.display(),
                    if owner.is_some() {
                        "changed since its package installed it"
                    } else {
                        "belongs to no package"
                    }
                ),
                format!("file: {}\n{}", file.display(), settings.join("\n")),
            )
            .with_path(file.clone())
            .with_verdict(
                Verdict::Investigate,
                "This file is applied at every boot. Admins add their own, but a planted \
                 one can point kernel.core_pattern or modprobe at a payload, or undo the \
                 hardening. It was not applied now; check every line.",
            )
            .with_action(Action::Manual(format!("cat {}", file.display()))),
        );
    }
}

/// A finding when IPv4 forwarding is on outside a router. Forwarding lets
/// the box route traffic between networks; Docker and VPNs turn it on too,
/// so it is reported rather than switched off.
fn forwarding_finding(box_type: BoxType, live: Option<String>) -> Option<Finding> {
    if box_type == BoxType::Router || live?.trim() != "1" {
        return None;
    }
    Some(
        Finding::new(
            Severity::Medium,
            "configs",
            "IPv4 forwarding is on",
            "net.ipv4.ip_forward = 1",
        )
        .with_context("key", "net.ipv4.ip_forward")
        .with_verdict(
            Verdict::Investigate,
            "This box routes packets between interfaces. Docker, libvirt and VPNs \
             need that; if none runs here, an attacker may be pivoting through it.",
        )
        .with_action(Action::Manual(
            "sysctl -w net.ipv4.ip_forward=0".to_string(),
        )),
    )
}

/// Restrict cron access so only root can schedule jobs.
fn harden_cron(ctx: &DefenderContext) {
    ctx.log_msg("[+] Hardening cron access control...");

    let allow_path = Path::new("/etc/cron.allow");
    if !allow_path.exists() {
        match std::fs::write(allow_path, "root\n") {
            Ok(()) => {
                ctx.log_msg("[+] Created /etc/cron.allow with 'root'");
                ctx.emit(Finding::new(
                    Severity::High,
                    "configs",
                    "Created /etc/cron.allow — only root may schedule cron jobs",
                    "When cron.allow exists, only listed users can use crontab. \
                     Restricting to root-only prevents attacker-scheduled persistence.",
                ));
            }
            Err(e) => {
                ctx.log_msg(&format!("[!] Failed to write /etc/cron.allow: {}", e));
            }
        }
    } else {
        ctx.emit(Finding::new(
            Severity::Info,
            "configs",
            "/etc/cron.allow already exists — no change made",
            "Review the file to ensure only expected users are listed.",
        ));
    }

    // Truncate /etc/cron.deny if it exists and is non-empty.
    // Deleting it would change semantics (absent deny = deny none).
    let deny_path = Path::new("/etc/cron.deny");
    if deny_path.exists() {
        let content = std::fs::read_to_string(deny_path).unwrap_or_default();
        if !content.trim().is_empty() {
            ctx.log_evidence_line(
                "/etc/cron.deny",
                &format!("(original content before truncation: {})", content.trim()),
            );
            match std::fs::write(deny_path, "") {
                Ok(()) => {
                    ctx.log_msg("[+] Truncated /etc/cron.deny (cron.allow takes precedence)");
                    ctx.emit(Finding::new(
                        Severity::High,
                        "configs",
                        "Truncated /etc/cron.deny",
                        "cron.deny was non-empty. Truncated (not deleted) since cron.allow \
                         now controls access. Deleting cron.deny would change its semantics.",
                    ));
                }
                Err(e) => {
                    ctx.log_msg(&format!("[!] Failed to truncate /etc/cron.deny: {}", e));
                }
            }
        }
    }
}

/// Restrict `at` to root, the same way as cron. Without /etc/at.allow any
/// user can queue a job, and at jobs were a favourite place to park a
/// payload that fires later.
fn harden_at(ctx: &DefenderContext) {
    let allow = Path::new("/etc/at.allow");
    if allow.exists() {
        ctx.emit(Finding::new(
            Severity::Info,
            "configs",
            "/etc/at.allow already exists — no change made",
            "Review it so only expected users are listed.",
        ));
        return;
    }
    match std::fs::write(allow, "root\n") {
        Ok(()) => ctx.emit(Finding::new(
            Severity::High,
            "configs",
            "Created /etc/at.allow — only root may queue at jobs",
            "When at.allow exists, only listed users can use at/batch.",
        )),
        Err(e) => ctx.log_msg(&format!("[!] Failed to write /etc/at.allow: {}", e)),
    }
}

/// Deploy hardened configurations for SSH, sysctl, and cron.
pub fn run(ctx: &DefenderContext) -> Result {
    ctx.log_msg("[+] Deploying hardened configurations...");
    harden_sshd(ctx);
    harden_sysctl(ctx);
    harden_cron(ctx);
    harden_at(ctx);
    ctx.log_msg("[✓] Configuration hardening complete");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A minimal sshd_config with default (insecure) values for all hardened keys.
    const SAMPLE_SSHD_CONFIG: &str = "# OpenSSH server configuration\n\
Port 22\n\
AddressFamily any\n\
ListenAddress 0.0.0.0\n\
\n\
PermitRootLogin yes\n\
MaxAuthTries 6\n\
LoginGraceTime 120\n\
X11Forwarding yes\n\
AllowAgentForwarding yes\n";

    #[test]
    fn apply_ssh_setting_replaces_active_value() {
        let result = apply_ssh_setting(SAMPLE_SSHD_CONFIG, "PermitRootLogin", "no");
        assert!(result.contains("PermitRootLogin no"));
        assert!(!result.contains("PermitRootLogin yes"));
    }

    #[test]
    fn apply_ssh_setting_replaces_commented_out_directive() {
        let config = "# PermitRootLogin yes\nPort 22\n";
        let result = apply_ssh_setting(config, "PermitRootLogin", "no");
        assert!(result.contains("PermitRootLogin no"));
        assert!(!result.contains("# PermitRootLogin"));
    }

    #[test]
    fn apply_ssh_setting_appends_when_absent() {
        let config = "Port 22\n";
        let result = apply_ssh_setting(config, "PermitRootLogin", "no");
        assert!(result.contains("PermitRootLogin no"));
        assert!(result.contains("Port 22"));
    }

    #[test]
    fn apply_all_ssh_settings_applies_every_key() {
        let result = apply_all_ssh_settings(SAMPLE_SSHD_CONFIG);
        assert!(result.contains("PermitRootLogin no"));
        assert!(result.contains("MaxAuthTries 3"));
        assert!(result.contains("LoginGraceTime 30"));
        assert!(result.contains("X11Forwarding no"));
        assert!(result.contains("AllowAgentForwarding no"));
    }

    #[test]
    fn apply_all_ssh_settings_preserves_unrelated_directives() {
        let result = apply_all_ssh_settings(SAMPLE_SSHD_CONFIG);
        assert!(result.contains("Port 22"));
        assert!(result.contains("ListenAddress 0.0.0.0"));
        assert!(result.contains("AddressFamily any"));
    }

    #[test]
    fn apply_ssh_setting_idempotent() {
        // Applying the same setting twice must not create duplicate lines.
        let config = "PermitRootLogin yes\n";
        let once = apply_ssh_setting(config, "PermitRootLogin", "no");
        let twice = apply_ssh_setting(&once, "PermitRootLogin", "no");
        let count = twice
            .lines()
            .filter(|l| l.contains("PermitRootLogin"))
            .count();
        assert_eq!(
            count, 1,
            "expected exactly one PermitRootLogin line, got:\n{}",
            twice
        );
    }

    #[test]
    fn apply_ssh_setting_on_empty_config() {
        let result = apply_ssh_setting("", "PermitRootLogin", "no");
        assert!(result.contains("PermitRootLogin no"));
    }

    #[test]
    fn settings_go_above_include_so_drop_ins_cannot_override_them() {
        let config = "# header\nInclude /etc/ssh/sshd_config.d/*.conf\nPort 22\n";
        let result = apply_all_ssh_settings(config);
        let pos = |needle: &str| result.find(needle).unwrap();
        assert!(pos("PermitRootLogin no") < pos("Include"));
        assert!(pos("# header") < pos("PermitRootLogin no"));
    }

    #[test]
    fn settings_never_land_inside_a_trailing_match_block() {
        let config = "Port 22\nMatch User backup\n    PermitRootLogin yes\n    X11Forwarding yes\n";
        let result = apply_all_ssh_settings(config);
        let match_at = result.find("Match User backup").unwrap();
        assert!(result.find("PermitRootLogin no").unwrap() < match_at);
        assert!(result.find("X11Forwarding no").unwrap() < match_at);
        // The Match block itself is preserved as written.
        assert!(result[match_at..].contains("    PermitRootLogin yes"));
    }

    #[test]
    fn keys_match_case_insensitively_and_with_equals() {
        let config = "permitrootlogin yes\nMaxAuthTries=6\n";
        let result = apply_all_ssh_settings(config);
        assert!(!result.contains("permitrootlogin yes"));
        assert!(!result.contains("MaxAuthTries=6"));
        assert!(result.contains("PermitRootLogin no"));
        assert!(result.contains("MaxAuthTries 3"));
    }

    #[test]
    fn applying_all_settings_is_idempotent() {
        let once = apply_all_ssh_settings(SAMPLE_SSHD_CONFIG);
        assert_eq!(apply_all_ssh_settings(&once), once);
    }

    #[test]
    fn sysctl_settings_skip_comments() {
        let text = "# kernel.x = 1\n; old\nkernel.core_pattern = |/tmp/x\n\n-net.y=0\n";
        assert_eq!(
            sysctl_settings(text),
            vec!["kernel.core_pattern = |/tmp/x", "-net.y=0"]
        );
    }

    #[test]
    fn sysctl_conf_contains_all_expected_parameters() {
        assert!(SYSCTL_CONF.contains("tcp_syncookies"));
        assert!(SYSCTL_CONF.contains("rp_filter"));
        assert!(SYSCTL_CONF.contains("ptrace_scope"));
        assert!(SYSCTL_CONF.contains("dmesg_restrict"));
        assert!(SYSCTL_CONF.contains("accept_redirects"));
        assert!(SYSCTL_CONF.contains("protected_hardlinks"));
        assert!(SYSCTL_CONF.contains("protected_symlinks"));
        assert!(SYSCTL_CONF.contains("fs.protected_fifos = 2"));
        assert!(
            !SYSCTL_CONF.contains("ip_forward"),
            "would take routers and Docker down"
        );
    }

    #[test]
    fn the_drop_in_sorts_after_distribution_files() {
        let name = SYSCTL_CONF_PATH.rsplit('/').next().unwrap();
        for distro in ["99-protect-links.conf", "99-sysctl.conf", "50-default.conf"] {
            assert!(name > distro, "{name} must sort after {distro}");
        }
    }

    #[test]
    fn every_conf_line_parses_and_optional_keys_are_marked() {
        let keys = sysctl_keys(SYSCTL_CONF);
        assert_eq!(keys.len(), SYSCTL_CONF.lines().count());
        let tiocsti = keys
            .iter()
            .find(|k| k.key == "dev.tty.legacy_tiocsti")
            .unwrap();
        assert!(tiocsti.optional);
        assert_eq!(tiocsti.want, "0");
        assert!(
            !keys
                .iter()
                .find(|k| k.key == "kernel.sysrq")
                .unwrap()
                .optional
        );
    }

    #[test]
    fn mismatches_report_overrides_and_missing_required_keys_only() {
        let keys = sysctl_keys("a.b = 1\n-c.d = 0\ne.f = 2\ng.h = 1 2\n");
        let live = |k: &str| match k {
            "a.b" => Some("1\n".to_string()),
            "e.f" => Some("1\n".to_string()),
            "g.h" => Some("1\t2\n".to_string()),
            _ => None,
        };
        let m = sysctl_mismatches(&keys, live);
        assert_eq!(m.len(), 1);
        assert_eq!(m[0].0.key, "e.f");
        assert_eq!(m[0].1.as_deref(), Some("1"));
        let required_missing = sysctl_mismatches(&sysctl_keys("x.y = 1"), |_| None);
        assert_eq!(required_missing[0].1, None);
    }

    #[test]
    fn forwarding_is_reported_except_on_routers() {
        assert!(forwarding_finding(BoxType::Web, Some("1\n".into())).is_some());
        assert!(forwarding_finding(BoxType::Web, Some("0\n".into())).is_none());
        assert!(forwarding_finding(BoxType::Router, Some("1\n".into())).is_none());
        assert!(forwarding_finding(BoxType::General, None).is_none());
    }

    #[test]
    fn apply_ssh_setting_does_not_match_prefix_of_longer_key() {
        // "PermitRootLogin" must not accidentally match "PermitRootLoginWithCert".
        let config = "PermitRootLoginWithCert yes\nPort 22\n";
        let result = apply_ssh_setting(config, "PermitRootLogin", "no");
        // The longer key must be preserved unchanged.
        assert!(result.contains("PermitRootLoginWithCert yes"));
        // The target key must be appended (it was absent).
        assert!(result.contains("PermitRootLogin no"));
    }
}
