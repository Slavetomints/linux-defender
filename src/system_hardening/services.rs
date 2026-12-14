//! Service allow-listing and bulk-disable hardening.
//!
//! Detects which services are enabled and compares them against a per-box-type
//! allow-list. Nothing is disabled blind: from the CLI each candidate is
//! prompted; in the TUI the candidates are listed as findings and each one is
//! disabled only when the operator presses `x` on it (twice, to confirm).
//! A unit whose process is listening on a port is never offered at all: it
//! is serving something, and on a competition box that may be scored.
//!
//! # Allow-lists
//!
//! All box types share a baseline: ssh/sshd, cron/crond, atd, nftables/ufw/iptables/firewalld,
//! rsyslog/syslog, auditd, fail2ban, apparmor, dbus/dbus-broker, getty (console
//! login), time sync, hypervisor guest agents, container runtimes, AD helpers,
//! storage/boot plumbing, and vendor-installed systemd-* units. Anything that would take the
//! console, the clock, or the VM tooling away from the operator stays enabled.
//!
//! Box-specific additions:
//! | Box type | Additional allowed services |
//! |----------|-----------------------------|
//! | Web      | nginx, apache2, httpd, php-fpm |
//! | Mail     | postfix, dovecot, roundcubemail, apache2/nginx, php-fpm, spamassassin, amavis |
//! | Splunk   | splunk, SplunkForwarder |
//! | General  | mysql/mariadb/postgresql, named/bind9 |

use std::path::Path;
use std::process::Command;

use crate::core::{
    Action, BoxType, DefenderContext, DefenderError, Finding, Result, Severity, Verdict,
    is_scored_unit, require_root,
};

/// Services that must never be disabled regardless of box type.
/// Disabling these would kill logging, the firewall, or audit trails mid-competition.
const BASELINE_ALLOW: &[&str] = &[
    // remote access
    "ssh",
    "sshd",
    // scheduling
    "cron",
    "crond",
    "atd",
    // firewall — NEVER disable; nftbuild writes rules then exits, the service keeps them loaded
    "nftables",
    "iptables",
    "ip6tables",
    "firewalld",
    "ufw",
    // logging
    "rsyslog",
    "syslog",
    "syslog-ng",
    // audit
    "auditd",
    // intrusion detection
    "fail2ban",
    // mandatory access control
    "apparmor",
    "selinux",
    // dbus (required by many systemd units); Rocky/Fedora ship dbus-broker
    "dbus",
    "dbus-broker",
    "dbus-daemon",
    "polkit",
    // console and serial logins: the fallback when SSH is lost
    "getty",
    "serial-getty",
    "autovt",
    "console-getty",
    "container-getty",
    // SSH host key generation (RHEL family)
    "sshd-keygen",
    // time sync: clock skew breaks Kerberos/AD auth and TLS
    "chronyd",
    "chrony",
    "ntpd",
    "ntp",
    "ntpsec",
    // hypervisor guest agents: the competition boxes are VMs
    "vmtoolsd",
    "open-vm-tools",
    "vgauthd",
    "qemu-guest-agent",
    "vboxadd",
    "vboxadd-service",
    "hv-kvp-daemon",
    "hv-vss-daemon",
    "hv-fcopy-daemon",
    "xe-linux-distribution",
    "cloud-init",
    "cloud-init-local",
    "cloud-config",
    "cloud-final",
    // container runtimes: scored services may live in containers
    "docker",
    "containerd",
    "podman",
    "podman-restart",
    "crio",
    // caches and queues commonly backing the web store or webmail
    "redis",
    "redis-server",
    "memcached",
    "valkey",
    // AD / directory helpers (home dir creation, realm join, name caching)
    "oddjobd",
    "realmd",
    "nscd",
    // storage and boot plumbing
    "lvm2-monitor",
    "lvm2-lvmpolld",
    "multipathd",
    "mdmonitor",
    "blk-availability",
    "dm-event",
    "iscsid",
    "open-iscsi",
    "irqbalance",
    "kdump",
    "tuned",
    "rngd",
    "haveged",
    "selinux-autorelabel-mark",
    "e2scrub_reap",
    "grub-common",
    "kmod-static-nodes",
    "keyboard-setup",
    "console-setup",
    "setvtrgb",
    "ifupdown-pre",
    "networkd-dispatcher",
    "networkmanager-dispatcher",
    "networkmanager-wait-online",
    "nis-domainname",
    "import-state",
    "loadmodules",
    "microcode",
    // mail auth plumbing: SASL for postfix (our own restore installs it),
    // mail filters commonly wired into master.cf
    "saslauthd",
    "opendkim",
    "opendmarc",
    "postgrey",
    "clamav-daemon",
    "clamav-freshclam",
    "clamd",
    "rspamd",
    // graphical console: disabling it kills the session the operator may be
    // running this tool in
    "gdm",
    "gdm3",
    "lightdm",
    "sddm",
    "display-manager",
    // scheduling / guest / network plumbing missed above
    "anacron",
    "vgauth",
    "dhcpcd",
    "systemd-timesyncd",
    // blue-team agents
    "wazuh-agent",
    "ossec",
    "osqueryd",
    "auditd-plugins",
    "splunkforwarder",
];

/// Services allowed on a Web box.
const WEB_ALLOW: &[&str] = &[
    "nginx",
    "apache2",
    "httpd",
    "php-fpm",
    "php8.1-fpm",
    "php8.2-fpm",
];

/// Services allowed on a Mail box.
const MAIL_ALLOW: &[&str] = &[
    "postfix",
    "dovecot",
    "roundcubemail",
    // roundcube needs a web server
    "apache2",
    "nginx",
    "httpd",
    "php-fpm",
    "php8.1-fpm",
    "php8.2-fpm",
    // spamassassin / amavis common on mail boxes
    "spamassassin",
    "amavis",
    "amavisd",
    // DNS resolver sometimes local on mail boxes for SPF checks
    "named",
    "bind9",
];

/// Services allowed on a Splunk box.
const SPLUNK_ALLOW: &[&str] = &["splunk", "SplunkForwarder"];

/// Services allowed on a General-purpose box.
const GENERAL_ALLOW: &[&str] = &[
    // common scored services that might appear on a general box
    "mysql",
    "mariadb",
    "postgresql",
    "mongod",
    "named",
    "bind9",
];

/// Return the allow-list for the given `box_type`.
pub fn allow_list(box_type: BoxType) -> &'static [&'static str] {
    match box_type {
        BoxType::Web => WEB_ALLOW,
        BoxType::Mail => MAIL_ALLOW,
        BoxType::Splunk => SPLUNK_ALLOW,
        BoxType::General | BoxType::Router => GENERAL_ALLOW,
    }
}

/// Where packages install unit files.
const VENDOR_UNIT_DIRS: &[&str] = &["/usr/lib/systemd/system", "/lib/systemd/system"];

/// Where local or runtime unit files live; a copy here shadows the vendor one.
const OVERRIDE_UNIT_DIRS: &[&str] = &["/etc/systemd/system", "/run/systemd/system"];

/// True for a `systemd-*` unit whose file exists in a vendor directory and is
/// not shadowed by a same-named file in an override directory.
fn is_vendor_systemd_unit(name: &str, vendor_dirs: &[&str], override_dirs: &[&str]) -> bool {
    if !name.starts_with("systemd-") || name.contains('/') {
        return false;
    }
    // Templates (`systemd-fsck@`) and their instances (`systemd-fsck@sda1`)
    // both live in the template file `systemd-fsck@.service`.
    let file = match name.split_once('@') {
        Some((template, _)) => format!("{template}@.service"),
        None => format!("{name}.service"),
    };
    let in_dir = |d: &&str| Path::new(d).join(&file).exists();
    vendor_dirs.iter().any(in_dir) && !override_dirs.iter().any(in_dir)
}

/// Return `true` when `service_name` is allowed on `box_type`.
pub fn is_allowed(service_name: &str, box_type: BoxType) -> bool {
    // Core systemd units are kept on every box, but only genuine ones: the
    // unit file must be the vendor copy. A `systemd-update.service` an
    // attacker dropped in /etc/systemd/system gets no free pass.
    if is_vendor_systemd_unit(service_name, VENDOR_UNIT_DIRS, OVERRIDE_UNIT_DIRS) {
        return true;
    }
    // Scored services and their dependencies (Splunkd, mariadb, NetworkManager,
    // sssd, ...) are never disabled, whatever box type we think this is.
    if is_scored_unit(service_name) {
        return true;
    }
    // `systemctl list-unit-files` reports templates as `getty@` and instances
    // as `getty@tty1`; match both on the template name. Compare lowercased so
    // `NetworkManager-dispatcher` matches its entry.
    let lower = service_name.to_ascii_lowercase();
    let base = lower.split('@').next().unwrap_or(&lower);
    // Baseline services that must never be disabled regardless of box type.
    if BASELINE_ALLOW.contains(&base) {
        return true;
    }
    // Box-specific services.
    allow_list(box_type)
        .iter()
        .any(|allowed| allowed.eq_ignore_ascii_case(base))
}

/// Disable services that are not on the allow-list for this box's type.
pub fn run(ctx: &DefenderContext) -> Result {
    if require_root().is_err() {
        if !ctx.in_tui() {
            eprintln!("[!] Not running as root — services hardening skipped");
        }
        ctx.emit(Finding::new(
            Severity::Medium,
            "services",
            "Not running as root — services hardening skipped",
            "Run as root to disable unnecessary services.",
        ));
        return Err(DefenderError::NotRoot);
    }

    ctx.log_msg("[+] Hardening enabled services...");

    // Use the box type the operator confirmed in the TUI when there is one;
    // detection alone can be wrong (a forwarder on a web box, say).
    let box_type = ctx.box_type();
    ctx.log_msg(&format!(
        "[+] Detected box type: {} — using {} allow-list",
        box_type.label(),
        box_type.label()
    ));

    let enabled = list_enabled_services(ctx)?;
    ctx.log_msg(&format!(
        "[+] {} enabled service units found",
        enabled.len()
    ));

    let listening = listening_pids();
    for svc in &enabled {
        if is_allowed(svc, box_type) {
            ctx.emit(Finding::new(
                Severity::Info,
                "services",
                format!("Service '{}' is on the allow-list — keeping", svc),
                format!("service: {}\nbox_type: {}", svc, box_type.label()),
            ));
            continue;
        }

        // A unit that owns a listening socket is serving something. Whatever
        // its name, disabling it may take a scored service down.
        if main_pid(svc).is_some_and(|pid| listening.contains(&pid)) {
            ctx.emit(
                Finding::new(
                    Severity::Medium,
                    "services",
                    format!(
                        "Service '{}' is not allow-listed but is listening — kept",
                        svc
                    ),
                    format!("service: {}\nbox_type: {}", svc, box_type.label()),
                )
                .with_verdict(
                    Verdict::Investigate,
                    format!(
                        "'{}' owns a listening socket, so it was not offered for disabling. \
                         Check `ss -ltnp` and disable it by hand if it is not needed.",
                        svc
                    ),
                ),
            );
            continue;
        }

        ctx.log_evidence_line("systemctl list-unit-files", svc);

        let approved = ctx.interactive()
            && crate::core::prompt_yes(&format!(
                "[?] '{}' is not on the {} allow-list. Disable and stop it? (y/N)",
                svc,
                box_type.label()
            ))?;
        if !approved {
            ctx.emit(
                Finding::new(
                    Severity::Medium,
                    "services",
                    format!("Service '{}' is not on the allow-list — not disabled", svc),
                    format!(
                        "service: {}\nbox_type: {}\ndisabled: false",
                        svc,
                        box_type.label()
                    ),
                )
                .with_context("service", svc.as_str())
                .with_verdict(
                    Verdict::Disable,
                    format!(
                        "'{}' is not expected on a {} box. Press x on this finding to disable \
                         it, or leave it if it is needed.",
                        svc,
                        box_type.label()
                    ),
                )
                .with_action(Action::DisableService(svc.clone())),
            );
            continue;
        }

        let disabled = ctx.run_remediation(&["systemctl", "disable", "--now", svc]);

        // Verify: check whether the service is still active.
        let still_active = check_active(svc);
        ctx.log_msg(&format!("PROOF: {} still active: {}", svc, still_active));

        ctx.emit(
            Finding::new(
                Severity::High,
                "services",
                format!("Service '{}' is not on the allow-list — disabled", svc),
                format!(
                    "service: {}\ndisabled: {}\nstill_active: {}",
                    svc, disabled, still_active
                ),
            )
            .with_context("service", svc.as_str())
            .with_context("box_type", box_type.label())
            .with_context("disabled", disabled.to_string())
            .with_context("still_active", still_active.to_string())
            .with_verdict(
                Verdict::Disable,
                format!(
                    "Service '{}' is not required on a {} box. \
                     It has been disabled. Confirm with `systemctl status {}`.",
                    svc,
                    box_type.label(),
                    svc
                ),
            )
            .with_action(Action::Manual(format!("systemctl disable --now {}", svc))),
        );
    }

    check_masked_scored_units(ctx, box_type);

    ctx.log_msg("[✓] Service hardening complete");
    Ok(())
}

/// Whether a masked unit `svc` should be unmasked and started automatically:
/// it must back one of `box_type`'s scored checks, and no other unit for that
/// check may already be active (nginx masked while apache serves port 80).
fn should_auto_unmask(svc: &str, box_type: BoxType, is_active: impl Fn(&str) -> bool) -> bool {
    let base = |u: &str| u.trim_end_matches(".service").to_ascii_lowercase();
    let svc = base(svc);
    box_type.checks().iter().any(|check| {
        check.units.iter().any(|u| base(u) == svc)
            && !check.units.iter().any(|u| base(u) != svc && is_active(u))
    })
}

/// Detect scored services that have been masked and unmask them.
///
/// `systemctl mask <svc>` symlinks the unit to /dev/null, so the service can't
/// start and never shows up as "enabled". It's a one-command way to take a
/// scored service offline, and nothing else in the hardening loop catches it
/// (masked units aren't enabled). We list masked units; one that backs a scored
/// check on this box type is unmasked and started, unless another unit is
/// already serving that check. Other masked scored-adjacent units (networkd,
/// resolved, databases, FTP) may have been masked on purpose and are only
/// reported.
fn check_masked_scored_units(ctx: &DefenderContext, box_type: BoxType) {
    ctx.log_msg("[+] Checking for masked scored services...");
    let output = Command::new("systemctl")
        .args([
            "list-unit-files",
            "--state=masked",
            "--no-legend",
            "--plain",
        ])
        .output();

    let Ok(out) = output else {
        ctx.log_msg("[!] Could not list masked units");
        return;
    };
    let stdout = String::from_utf8_lossy(&out.stdout);

    for svc in stdout.lines().filter_map(parse_unit_line) {
        if !is_scored_unit(&svc) {
            continue;
        }
        ctx.log_evidence_line("systemctl list-unit-files --state=masked", &svc);
        if !should_auto_unmask(&svc, box_type, check_active) {
            ctx.emit(
                Finding::new(
                    Severity::High,
                    "services",
                    format!("Scored-adjacent service '{}' is MASKED (left as is)", svc),
                    format!(
                        "service: {}\nwas: masked\nunmasked: false\nbox_type: {}",
                        svc,
                        box_type.label()
                    ),
                )
                .with_context("service", svc.as_str())
                .with_verdict(
                    Verdict::Investigate,
                    format!(
                        "'{}' is masked. It does not back a scored check on a {} box, or \
                         another unit already serves that check, so it may have been masked \
                         on purpose and was not touched. If it should run: \
                         `systemctl unmask {} && systemctl enable --now {}`.",
                        svc,
                        box_type.label(),
                        svc,
                        svc
                    ),
                )
                .with_action(Action::Manual(format!(
                    "systemctl unmask {} && systemctl enable --now {}",
                    svc, svc
                ))),
            );
            continue;
        }
        let unmasked = ctx.run_remediation(&["systemctl", "unmask", &svc]);
        // Bring it back up after unmasking.
        let started = unmasked && ctx.run_remediation(&["systemctl", "enable", "--now", &svc]);
        let still_active = check_active(&svc);
        ctx.log_msg(&format!(
            "PROOF: {} unmasked: {}, active after restart: {}",
            svc, unmasked, still_active
        ));

        ctx.emit(
            Finding::new(
                Severity::Critical,
                "services",
                format!(
                    "Scored service '{}' was MASKED — unmasked and restarted",
                    svc
                ),
                format!(
                    "service: {}\nwas: masked (unit symlinked to /dev/null)\nunmasked: {}\n\
                     restarted: {}\nactive_now: {}",
                    svc, unmasked, started, still_active
                ),
            )
            .with_context("service", svc.as_str())
            .with_context("unmasked", unmasked.to_string())
            .with_context("active_now", still_active.to_string())
            .with_verdict(
                Verdict::Investigate,
                format!(
                    "'{}' backs a scored service and had been masked, which takes it offline \
                     and blocks restart. It has been unmasked and started. Confirm with \
                     `systemctl status {}` and investigate who masked it.",
                    svc, svc
                ),
            )
            .with_action(Action::Manual(format!(
                "systemctl unmask {} && systemctl enable --now {}",
                svc, svc
            ))),
        );
    }
}

/// Return the list of enabled service *base names* (without the `.service` suffix)
/// by running `systemctl list-unit-files`.
fn list_enabled_services(ctx: &DefenderContext) -> Result<Vec<String>> {
    let output = Command::new("systemctl")
        .args([
            "list-unit-files",
            "--state=enabled",
            "--no-legend",
            "--plain",
        ])
        .output();

    match output {
        Err(e) => {
            ctx.log_msg(&format!("[!] Could not run systemctl: {}", e));
            Ok(Vec::new())
        }
        Ok(out) => {
            let stdout = String::from_utf8_lossy(&out.stdout);
            let services = stdout.lines().filter_map(parse_unit_line).collect();
            Ok(services)
        }
    }
}

/// Parse one line from `systemctl list-unit-files --no-legend --plain`.
///
/// Lines look like `sshd.service   enabled   enabled`.  Returns the base name
/// (e.g. `sshd`) or `None` if the line does not name a `.service` unit.
fn parse_unit_line(line: &str) -> Option<String> {
    let unit = line.split_whitespace().next()?;
    let name = unit.strip_suffix(".service")?;
    Some(name.to_string())
}

/// Main PID of `unit`, if it is running.
fn main_pid(unit: &str) -> Option<u32> {
    let out = Command::new("systemctl")
        .args(["show", "-p", "MainPID", "--value", unit])
        .output()
        .ok()?;
    String::from_utf8_lossy(&out.stdout)
        .trim()
        .parse::<u32>()
        .ok()
        .filter(|p| *p != 0)
}

/// PIDs that hold a listening TCP socket.
fn listening_pids() -> std::collections::HashSet<u32> {
    let sockets = crate::core::procnet::all_sockets();
    let inodes: std::collections::HashSet<u64> = sockets
        .iter()
        .filter(|s| s.is_listen())
        .map(|s| s.inode)
        .collect();
    crate::core::procnet::inode_owners(&inodes)
        .into_values()
        .collect()
}

/// Return `true` if `service` is currently active according to systemctl.
pub(crate) fn check_active(service: &str) -> bool {
    Command::new("systemctl")
        .args(["is-active", "--quiet", service])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn web_allow_list_contains_expected_services() {
        assert!(is_allowed("nginx", BoxType::Web));
        assert!(is_allowed("apache2", BoxType::Web));
        assert!(is_allowed("ssh", BoxType::Web));
        assert!(is_allowed("sshd", BoxType::Web));
        assert!(is_allowed("cron", BoxType::Web));
    }

    #[test]
    fn mail_allow_list_contains_expected_services() {
        assert!(is_allowed("postfix", BoxType::Mail));
        assert!(is_allowed("dovecot", BoxType::Mail));
        assert!(is_allowed("roundcubemail", BoxType::Mail));
        assert!(is_allowed("sshd", BoxType::Mail));
    }

    #[test]
    fn splunk_allow_list_contains_expected_services() {
        assert!(is_allowed("splunk", BoxType::Splunk));
        assert!(is_allowed("ssh", BoxType::Splunk));
        assert!(is_allowed("cron", BoxType::Splunk));
    }

    #[test]
    fn general_allow_list_contains_base_services() {
        assert!(is_allowed("ssh", BoxType::General));
        assert!(is_allowed("sshd", BoxType::General));
        assert!(is_allowed("cron", BoxType::General));
        assert!(is_allowed("crond", BoxType::General));
    }

    #[test]
    fn baseline_services_allowed_on_all_box_types() {
        for box_type in [
            BoxType::Web,
            BoxType::Mail,
            BoxType::Splunk,
            BoxType::General,
        ] {
            assert!(
                is_allowed("nftables", box_type),
                "nftables must be allowed on {:?}",
                box_type
            );
            assert!(
                is_allowed("rsyslog", box_type),
                "rsyslog must be allowed on {:?}",
                box_type
            );
            assert!(
                is_allowed("auditd", box_type),
                "auditd must be allowed on {:?}",
                box_type
            );
            assert!(
                is_allowed("fail2ban", box_type),
                "fail2ban must be allowed on {:?}",
                box_type
            );
            assert!(
                is_allowed("apparmor", box_type),
                "apparmor must be allowed on {:?}",
                box_type
            );
            assert!(
                is_allowed("atd", box_type),
                "atd must be allowed on {:?}",
                box_type
            );
        }
    }

    #[test]
    fn is_allowed_returns_true_for_listed_service() {
        assert!(is_allowed("nginx", BoxType::Web));
        assert!(is_allowed("postfix", BoxType::Mail));
        assert!(is_allowed("splunk", BoxType::Splunk));
        assert!(is_allowed("sshd", BoxType::General));
    }

    #[test]
    fn is_allowed_returns_false_for_unlisted_service() {
        assert!(!is_allowed("telnet", BoxType::Web));
        assert!(!is_allowed("nc", BoxType::Mail));
        assert!(!is_allowed("rsyncd", BoxType::Splunk));
        assert!(!is_allowed("cups", BoxType::General));
    }

    #[test]
    fn console_dbus_time_and_vm_services_are_never_disabled() {
        for svc in [
            "getty@",
            "getty@tty1",
            "serial-getty@",
            "dbus-broker",
            "chronyd",
            "vmtoolsd",
            "qemu-guest-agent",
            "docker",
            "containerd",
            "redis-server",
            "memcached",
            "oddjobd",
            "NetworkManager-dispatcher",
            "sshd-keygen@",
            "lvm2-monitor",
        ] {
            for box_type in BoxType::ALL {
                assert!(
                    is_allowed(svc, *box_type),
                    "{svc} must be allowed on {box_type:?}"
                );
            }
        }
    }

    #[test]
    fn only_units_behind_this_box_scored_checks_are_auto_unmasked() {
        let none_active = |_: &str| false;
        assert!(should_auto_unmask("postfix", BoxType::Mail, none_active));
        assert!(should_auto_unmask("sshd", BoxType::General, none_active));
        assert!(!should_auto_unmask(
            "systemd-networkd",
            BoxType::Mail,
            none_active
        ));
        assert!(!should_auto_unmask(
            "systemd-resolved",
            BoxType::Web,
            none_active
        ));
        assert!(!should_auto_unmask("mysql", BoxType::Web, none_active));
        assert!(!should_auto_unmask("vsftpd", BoxType::Web, none_active));
        assert!(!should_auto_unmask("postfix", BoxType::Splunk, none_active));
    }

    #[test]
    fn a_masked_alternative_is_left_alone_when_another_unit_serves() {
        let apache_up = |u: &str| u == "apache2";
        assert!(!should_auto_unmask("nginx", BoxType::Web, apache_up));
        assert!(should_auto_unmask("nginx", BoxType::Web, |_| false));
    }

    #[test]
    fn systemd_units_are_allowed_only_when_they_are_vendor_files() {
        let vendor = tempfile::TempDir::new().unwrap();
        let local = tempfile::TempDir::new().unwrap();
        for f in [
            "systemd-journald.service",
            "systemd-fsck@.service",
            "systemd-resolved.service",
        ] {
            std::fs::write(vendor.path().join(f), "").unwrap();
        }
        // An attacker unit with a systemd- name, and a local copy shadowing a
        // vendor unit.
        std::fs::write(local.path().join("systemd-update.service"), "").unwrap();
        std::fs::write(local.path().join("systemd-resolved.service"), "").unwrap();
        let v = [vendor.path().to_str().unwrap()];
        let o = [local.path().to_str().unwrap()];

        assert!(is_vendor_systemd_unit("systemd-journald", &v, &o));
        assert!(is_vendor_systemd_unit("systemd-fsck@", &v, &o));
        assert!(is_vendor_systemd_unit("systemd-fsck@dev-sda1", &v, &o));
        assert!(!is_vendor_systemd_unit("systemd-update", &v, &o));
        assert!(!is_vendor_systemd_unit("systemd-resolved", &v, &o));
        assert!(!is_vendor_systemd_unit("journald", &v, &o));
        assert!(!is_vendor_systemd_unit("systemd-../../tmp/x", &v, &o));
    }

    #[test]
    fn parse_unit_line_extracts_service_name() {
        assert_eq!(
            parse_unit_line("sshd.service                       enabled  enabled"),
            Some("sshd".to_string())
        );
        assert_eq!(
            parse_unit_line("nginx.service                      enabled  enabled"),
            Some("nginx".to_string())
        );
    }

    #[test]
    fn parse_unit_line_ignores_non_service_units() {
        assert_eq!(parse_unit_line("sshd.socket    enabled  enabled"), None);
        assert_eq!(
            parse_unit_line("multi-user.target    enabled  enabled"),
            None
        );
        assert_eq!(parse_unit_line(""), None);
    }

    #[test]
    fn parse_unit_line_handles_no_suffix() {
        assert_eq!(parse_unit_line("bare-name"), None);
    }

    #[test]
    fn scored_units_are_never_disabled_on_any_box() {
        for box_type in BoxType::ALL {
            for svc in [
                "Splunkd",
                "mariadb",
                "mysql",
                "NetworkManager",
                "networking",
                "sssd",
                "php8.1-fpm",
            ] {
                assert!(
                    is_allowed(svc, *box_type),
                    "{} disabled on {:?}",
                    svc,
                    box_type
                );
            }
        }
    }

    #[test]
    fn cups_not_allowed_on_splunk_box() {
        assert!(!is_allowed("cups", BoxType::Splunk));
    }

    #[test]
    fn avahi_not_allowed_on_web_box() {
        assert!(!is_allowed("avahi-daemon", BoxType::Web));
    }
}
