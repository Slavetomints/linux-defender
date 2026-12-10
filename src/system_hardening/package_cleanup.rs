//! Package-level cleanup on Debian and Ubuntu: unscored remote-access
//! packages, snapd, and pending security updates.
//!
//! - **`--purge-remote-tools`** purges installed telnet, rsh, inetd, TFTP,
//!   FTP, netcat, socat, tmate, VNC, RDP, Cockpit, Webmin, Samba, NFS, SNMP,
//!   OpenVPN, TeamViewer and AnyDesk packages, one at a time.
//! - **`--remove-snap`** removes every snap and purges snapd, then holds and
//!   pins it so apt does not bring it back. Snaps bypass dpkg ownership and
//!   integrity checks, and the daemon is a persistence vector.
//! - **`--security-upgrade`** installs pending `-security` updates for
//!   packages that matter (kernel, OpenSSH, OpenSSL, sudo, polkit, libc,
//!   systemd, PAM, mail and web stacks, ...) and lists the rest. A new kernel
//!   still needs a reboot.
//!
//! A purge target that ships a scored unit ([`is_scored_unit`]: vsftpd,
//! proftpd, pure-ftpd, ...) or a unit that is running right now is never
//! offered: it is reported for a human to decide, since any of Samba, NFS,
//! SNMP or FTP may be what a box is scored on.
//!
//! Every removal, snapd's included, is simulated with `apt-get -s` first. If
//! it would also take a scored package (one whose name contains a scored unit
//! from `core::box_type`, one that ships a scored unit, or one of
//! [`SCORED_DEPENDENCIES`]), it is refused. The same happens when the
//! simulation cannot be read, since nothing is then known about what would
//! go. Each action needs an explicit yes; without root or a terminal (the
//! TUI), what would be done is reported.

use std::collections::HashSet;
use std::path::Path;
use std::process::{Command, Stdio};

use crate::core::box_type::{is_scored_unit, scored_unit_names};
use crate::core::pkg::{APT_LOCK_WAIT, PkgManager, detect_package_manager};
use crate::core::scan::read_text_file;
use crate::core::{
    Action, DefenderContext, Finding, Result, Severity, Verdict, prompt_yes, require_root,
};
use crate::system_hardening::packages::installed_in;
use crate::system_hardening::services::check_active;

/// Remote-access and file-sharing packages a hardened box should not run
/// unless they are scored. One that ships a scored or running service is
/// reported instead of offered (see [`service_block`]).
pub const PURGE_PACKAGES: &[&str] = &[
    "telnet",
    "telnetd",
    "inetutils-telnetd",
    "telnetd-ssl",
    "rsh-client",
    "rsh-server",
    "rsh-redone-client",
    "rsh-redone-server",
    "xinetd",
    "openbsd-inetd",
    "inetutils-inetd",
    "tftpd",
    "tftpd-hpa",
    "atftpd",
    "vsftpd",
    "proftpd-basic",
    "pure-ftpd",
    "netcat",
    "netcat-openbsd",
    "netcat-traditional",
    "ncat",
    "socat",
    "tmate",
    "autossh",
    "sshfs",
    "tightvncserver",
    "x11vnc",
    "tigervnc-standalone-server",
    "tigervnc-scraping-server",
    "vino",
    "xrdp",
    "cockpit",
    "webmin",
    "samba",
    "nfs-kernel-server",
    "snmpd",
    "openvpn",
    "teamviewer",
    "anydesk",
];

/// Substrings of package names that back a scored service but ship no unit of
/// their own, so [`scored_unit_names`] cannot name them: libraries, the PHP
/// runtime, webmail and auth plumbing. Scored services themselves come from
/// `core::box_type`'s list, the one source of truth.
pub const SCORED_DEPENDENCIES: &[&str] = &[
    "roundcube",
    "krb5",
    "kerberos",
    "php",
    "apache",
    "libpam",
    "sudo",
    "ldap",
    "nftables",
];

/// Prefixes of packages worth a targeted security upgrade. The kernel
/// metapackages are included: upgrading the image pulls them in anyway.
pub const THREAT_PREFIXES: &[&str] = &[
    "linux-image",
    "linux-modules",
    "linux-headers",
    "linux-generic",
    "openssh",
    "openssl",
    "libssl",
    "sudo",
    "polkit",
    "pkexec",
    "libpolkit",
    "policykit",
    "libc6",
    "libc-bin",
    "systemd",
    "libsystemd",
    "udev",
    "libudev",
    "dbus",
    "libpam",
    "libnss",
    "libldap",
    "libsasl2",
    "libkrb5",
    "krb5",
    "libgssapi",
    "sssd",
    "postfix",
    "dovecot",
    "php",
    "libapache2-mod-php",
    "apache2",
    "nginx",
    "roundcube",
    "mariadb",
    "mysql",
    "libsqlite",
    "sqlite",
    "libcurl",
    "curl",
    "libxml2",
    "libexpat",
    "zlib1g",
    "libgnutls",
    "gnutls",
    "libgcrypt",
    "gnupg",
    "bash",
    "util-linux",
    "mount",
    "libmount",
    "login",
    "passwd",
    "libcap",
    "libseccomp",
    "git",
    "python3",
    "perl",
    "libperl",
    "vim",
    "tar",
    "cpio",
    "needrestart",
    "grub",
    "shim",
    "ca-certificates",
    "apt",
    "libapt",
];

/// Snap names that back a scored service; snapd is kept while one exists.
const SCORED_SNAPS: &[&str] = &[
    "postfix",
    "dovecot",
    "roundcube",
    "ssh",
    "krb5",
    "kerberos",
    "sssd",
    "php",
    "apache",
    "nginx",
    "mysql",
    "mariadb",
    "postgres",
];

/// Pin that stops apt reinstalling snapd as a dependency.
const NOSNAP_PIN: &str = "/etc/apt/preferences.d/nosnap.pref";

/// apt-get options shared by every real run: no prompts, keep conffiles.
/// The dpkg lock wait ([`APT_LOCK_WAIT`]) is added in [`apt`].
const APT_OPTS: &[&str] = &["-y", "-o", "Dpkg::Options::=--force-confold"];

/// Purge installed remote-access packages, one explicit yes each.
pub fn run_purge(ctx: &DefenderContext) -> Result {
    if !dpkg_box(ctx) {
        return Ok(());
    }
    let installed = installed_packages();
    let targets: Vec<&str> = PURGE_PACKAGES
        .iter()
        .copied()
        .filter(|p| installed.contains(*p))
        .collect();
    if targets.is_empty() {
        ctx.log_msg("[✓] No listed remote-access packages are installed");
        return Ok(());
    }
    let can_change = can_change(ctx);
    for pkg in targets {
        if let Some(why) = service_block(&package_units(pkg), is_scored_unit, check_active) {
            report_package(ctx, pkg, &format!("not purged: {why}"));
            continue;
        }
        let (scored, extras) = match guarded_removal(pkg) {
            Ok(c) => c,
            Err(why) => {
                report_package(ctx, pkg, &format!("not purged: {why}"));
                continue;
            }
        };
        if !scored.is_empty() {
            report_package(
                ctx,
                pkg,
                &format!("not purged: it would also remove {}", scored.join(" ")),
            );
            continue;
        }
        let also = if extras.is_empty() {
            String::new()
        } else {
            format!(" It also removes: {}.", extras.join(" "))
        };
        let approved = can_change
            && prompt_yes(&format!(
                "[?] Purge {pkg}?{also} Anything scored that uses it stops. (y/N)"
            ))?;
        if !(approved && apt(ctx, &["purge", pkg])) {
            report_package(ctx, pkg, "installed");
        }
    }
    Ok(())
}

/// Remove every snap and purge snapd, unless a scored service is a snap.
pub fn run_snap(ctx: &DefenderContext) -> Result {
    if !dpkg_box(ctx) {
        return Ok(());
    }
    let has_snapd = installed_packages().contains("snapd");
    let snaps = list_snaps();
    if !has_snapd && snaps.is_empty() {
        ctx.log_msg("[✓] snapd is not installed");
        return Ok(());
    }
    let scored: Vec<&String> = snaps
        .iter()
        .filter(|s| SCORED_SNAPS.iter().any(|r| s.contains(r)))
        .collect();
    if !scored.is_empty() {
        ctx.emit(
            Finding::new(
                Severity::Medium,
                "package_cleanup",
                "snapd kept: a scored service runs as a snap",
                format!("scored snaps: {}", names(&scored)),
            )
            .with_verdict(
                Verdict::Investigate,
                "Move the service to the apt package (and copy its data) before \
                 removing snapd.",
            ),
        );
        return Ok(());
    }

    // The same apt-get -s guard as --purge-remote-tools, before anything is
    // touched: removing snaps first and then finding snapd cannot go safely
    // would leave the box half done.
    let mut also = String::new();
    if has_snapd {
        match guarded_removal("snapd") {
            Ok((scored, _)) if !scored.is_empty() => {
                report_snapd_kept(
                    ctx,
                    &format!("purging snapd would also remove {}", scored.join(" ")),
                );
                return Ok(());
            }
            Ok((_, extras)) if !extras.is_empty() => {
                also = format!(" It also removes: {}.", extras.join(" "));
            }
            Ok(_) => {}
            Err(why) => {
                report_snapd_kept(ctx, &why);
                return Ok(());
            }
        }
    }

    let approved = can_change(ctx)
        && prompt_yes(&format!(
            "[?] Remove every snap ({}) and purge snapd?{also} (y/N)",
            if snaps.is_empty() {
                "none installed".to_string()
            } else {
                snaps.join(" ")
            }
        ))?;
    if !approved {
        ctx.emit(
            Finding::new(
                Severity::Medium,
                "package_cleanup",
                "snapd is installed",
                format!("snaps: {}", snaps.join(" ")),
            )
            .with_verdict(
                Verdict::Investigate,
                "Snaps bypass dpkg ownership and integrity checks, and snapd is a \
                 persistence vector. Remove it unless something scored needs it.",
            )
            .with_action(Action::Manual(
                "linux-defender system-hardening --remove-snap".into(),
            )),
        );
        return Ok(());
    }

    // Apps first, then base snaps, then snapd: each depends on the next.
    for snap in removal_order(&snaps) {
        ctx.run_remediation(&["timeout", "300", "snap", "remove", "--purge", snap]);
    }
    ctx.run_remediation(&[
        "systemctl",
        "disable",
        "--now",
        "snapd.service",
        "snapd.socket",
        "snapd.seeded.service",
    ]);
    let mounts = read_text_file(Path::new("/proc/mounts")).unwrap_or_default();
    for mount in snap_mounts(&mounts) {
        ctx.run_remediation(&["umount", "-l", &mount]);
    }
    apt(ctx, &["purge", "snapd"]);
    if installed_packages().contains("snapd") {
        // A hold or pin on an installed snapd would only block its fixes.
        ctx.log_msg("[!] snapd is still installed; it is not held or pinned");
        return Ok(());
    }
    ctx.run_remediation(&["apt-mark", "hold", "snapd"]);
    match std::fs::write(
        NOSNAP_PIN,
        "Package: snapd\nPin: release a=*\nPin-Priority: -10\n",
    ) {
        Ok(()) => ctx.log_msg(&format!(
            "[+] snapd purged, held and pinned in {NOSNAP_PIN}"
        )),
        Err(e) => ctx.log_msg(&format!("[!] Could not write {NOSNAP_PIN}: {e}")),
    }
    Ok(())
}

/// Emit a finding for snapd left in place because purging it is not safe.
fn report_snapd_kept(ctx: &DefenderContext, why: &str) {
    ctx.emit(
        Finding::new(
            Severity::Medium,
            "package_cleanup",
            "snapd kept: purging it is not safe",
            why.to_string(),
        )
        .with_verdict(
            Verdict::Investigate,
            "The apt-get dry run says purging snapd would take something scored, or \
             could not be read. Check `apt-get -s purge snapd` by hand.",
        ),
    );
}

/// Simulate purging `pkg` and split what else would go into (scored, other).
/// `Err` when the simulation fails or cannot be read.
fn guarded_removal(pkg: &str) -> std::result::Result<(Vec<String>, Vec<String>), String> {
    let sim = simulate(&["-s", "purge", pkg])?;
    Ok(split_collateral(
        &checked_removals(&sim)?,
        &[pkg.to_string()],
        package_is_scored,
    ))
}

/// Whether removing `pkg` would take out something scored: its name contains
/// a scored unit or a [`SCORED_DEPENDENCIES`] entry, or it ships a scored unit.
fn package_is_scored(pkg: &str) -> bool {
    name_is_scored(pkg) || package_units(pkg).iter().any(|u| is_scored_unit(u))
}

/// The name-only half of `package_is_scored`: the name contains a scored unit
/// or a [`SCORED_DEPENDENCIES`] entry.
pub fn name_is_scored(pkg: &str) -> bool {
    let base = pkg.split(':').next().unwrap_or(pkg);
    scored_unit_names()
        .iter()
        .chain(SCORED_DEPENDENCIES)
        .any(|s| base.contains(s))
}

/// Service units `pkg` installs, from `dpkg -L`. Empty when dpkg fails.
fn package_units(pkg: &str) -> Vec<String> {
    Command::new("dpkg")
        .args(["-L", pkg])
        .stderr(Stdio::null())
        .output()
        .map(|o| units_in_file_list(&String::from_utf8_lossy(&o.stdout)))
        .unwrap_or_default()
}

/// Unit names in a package file list: `.service` and `.socket` files in a
/// systemd unit directory, and SysV scripts in `/etc/init.d` (systemd wraps
/// those in a unit of the same name). Sorted, without duplicates.
pub fn units_in_file_list(list: &str) -> Vec<String> {
    let mut units: Vec<String> = list
        .lines()
        .map(str::trim)
        .filter_map(|path| {
            let (dir, file) = path.rsplit_once('/')?;
            if dir == "/etc/init.d" && !file.is_empty() {
                return Some(file.to_string());
            }
            let unit_dir = dir.ends_with("/systemd/system");
            let is_unit = file.ends_with(".service") || file.ends_with(".socket");
            (unit_dir && is_unit).then(|| file.to_string())
        })
        .collect();
    units.sort();
    units.dedup();
    units
}

/// Why a package that ships `units` must not be offered for purge: one is
/// scored, or one is running (it may be what the box is scored on even if
/// the scored list does not name it). `None` when it may be offered.
pub fn service_block(
    units: &[String],
    scored: impl Fn(&str) -> bool,
    active: impl Fn(&str) -> bool,
) -> Option<String> {
    if let Some(u) = units.iter().find(|u| scored(u)) {
        return Some(format!("it ships {u}, which backs a scored service"));
    }
    units.iter().find(|u| active(u)).map(|u| {
        format!(
            "{u} is running, so it may be scored. If it is not, stop it \
             (systemctl disable --now {u}) and run this again"
        )
    })
}

/// Install pending security updates for the packages that matter.
pub fn run_upgrade(ctx: &DefenderContext) -> Result {
    if !dpkg_box(ctx) {
        return Ok(());
    }
    let sim = match simulate(&["-s", "--with-new-pkgs", "upgrade"]) {
        Ok(s) => s,
        Err(why) => {
            ctx.log_msg(&format!("[!] Cannot list pending updates: {why}"));
            return Ok(());
        }
    };
    let security: Vec<String> = simulated_installs(&sim)
        .into_iter()
        .filter(|(_, sec)| *sec)
        .map(|(p, _)| p)
        .collect();
    let (targets, rest): (Vec<String>, Vec<String>) =
        security.into_iter().partition(|p| is_threat(p));
    if !rest.is_empty() {
        ctx.log_msg(&format!(
            "[+] Other pending security updates (not installed): {}",
            rest.join(" ")
        ));
    }
    if targets.is_empty() {
        ctx.log_msg(
            "[✓] No pending security updates for critical packages (per the current lists)",
        );
        return Ok(());
    }

    let approved = can_change(ctx)
        && prompt_yes(&format!(
            "[?] Install {} security update(s) now? A new kernel needs a reboot.\n    {}\n    (y/N)",
            targets.len(),
            targets.join(" ")
        ))?;
    let mut args = vec!["install", "--only-upgrade"];
    args.extend(targets.iter().map(String::as_str));
    if approved && apt(ctx, &args) {
        ctx.log_msg(&format!(
            "[+] Installed {} security update(s)",
            targets.len()
        ));
        return Ok(());
    }
    ctx.emit(
        Finding::new(
            Severity::High,
            "package_cleanup",
            format!(
                "{} security update(s) pending for critical packages",
                targets.len()
            ),
            targets.join("\n"),
        )
        .with_verdict(
            Verdict::Investigate,
            "Known, fixed vulnerabilities in login, privilege, kernel or service \
             packages. Install the updates once scoring allows a restart.",
        )
        .with_action(Action::Manual(format!(
            "apt-get install --only-upgrade {}",
            targets.join(" ")
        ))),
    );
    Ok(())
}

/// Whether this is a dpkg box; logs why not otherwise.
fn dpkg_box(ctx: &DefenderContext) -> bool {
    let ok = detect_package_manager() == PkgManager::Dpkg;
    if !ok {
        ctx.log_msg("[!] Needs dpkg and apt — skipped");
    }
    ok
}

/// Whether changes may be made, telling the operator if not.
fn can_change(ctx: &DefenderContext) -> bool {
    let ok = ctx.interactive() && require_root().is_ok();
    if ctx.interactive() && !ok {
        println!("[!] Not running as root — packages are listed, not changed.");
    }
    ok
}

/// Installed package names from dpkg's status file.
fn installed_packages() -> HashSet<String> {
    installed_in(&read_text_file(Path::new("/var/lib/dpkg/status")).unwrap_or_default())
        .into_iter()
        .collect()
}

/// Installed snaps, from `snap list`; empty if snap is absent or hung.
fn list_snaps() -> Vec<String> {
    Command::new("timeout")
        .args(["15", "snap", "list"])
        .stderr(Stdio::null())
        .output()
        .map(|o| parse_snap_list(&String::from_utf8_lossy(&o.stdout)))
        .unwrap_or_default()
}

/// Snap names from `snap list` output (header skipped).
pub fn parse_snap_list(out: &str) -> Vec<String> {
    out.lines()
        .skip(1)
        .filter_map(|l| l.split_whitespace().next().map(str::to_string))
        .collect()
}

/// Apps first, then base and core snaps, then snapd itself.
pub fn removal_order(snaps: &[String]) -> Vec<&str> {
    let rank = |s: &str| match s {
        "snapd" => 2,
        s if s.starts_with("core") || s == "bare" => 1,
        _ => 0,
    };
    let mut order: Vec<&str> = snaps.iter().map(String::as_str).collect();
    order.sort_by_key(|s| rank(s));
    order
}

/// `/snap/...` mountpoints, deepest first so nested mounts go before
/// their parents.
pub fn snap_mounts(mounts: &str) -> Vec<String> {
    let mut found: Vec<String> = mounts
        .lines()
        .filter_map(|l| l.split_whitespace().nth(1))
        .filter(|m| m.starts_with("/snap/"))
        .map(str::to_string)
        .collect();
    found.sort();
    found.reverse();
    found
}

/// Run `apt-get` with `args`; `Err` with the last output line on failure.
fn simulate(args: &[&str]) -> std::result::Result<String, String> {
    let out = Command::new("apt-get")
        .args(args)
        .output()
        .map_err(|e| format!("cannot run apt-get: {e}"))?;
    let text =
        String::from_utf8_lossy(&out.stdout).into_owned() + &String::from_utf8_lossy(&out.stderr);
    if out.status.success() {
        Ok(text)
    } else {
        Err(format!(
            "`apt-get {}` failed: {}",
            args.join(" "),
            text.lines().last().unwrap_or("no output").trim()
        ))
    }
}

/// Run apt-get for real, non-interactively, keeping conffiles.
fn apt(ctx: &DefenderContext, args: &[&str]) -> bool {
    let mut cmd = vec!["env", "DEBIAN_FRONTEND=noninteractive", "apt-get"];
    cmd.extend_from_slice(&APT_LOCK_WAIT);
    cmd.extend_from_slice(APT_OPTS);
    cmd.extend_from_slice(args);
    ctx.run_remediation(&cmd)
}

/// Packages an `apt-get -s` run would remove (`Remv` or `Purg` lines).
pub fn simulated_removals(sim: &str) -> Vec<String> {
    sim.lines()
        .filter(|l| l.starts_with("Remv ") || l.starts_with("Purg "))
        .filter_map(|l| l.split_whitespace().nth(1).map(str::to_string))
        .collect()
}

/// The "N to remove" count from apt's summary line.
pub fn simulated_remove_count(sim: &str) -> Option<usize> {
    sim.lines().find_map(|l| {
        l.split_once(" to remove and ")?
            .0
            .rsplit(' ')
            .next()?
            .parse()
            .ok()
    })
}

/// [`simulated_removals`], but an error when apt's summary promises
/// removals none of which could be read: then the format was not
/// understood, and "nothing" would be a dangerous answer.
pub fn checked_removals(sim: &str) -> std::result::Result<Vec<String>, String> {
    let removals = simulated_removals(sim);
    match simulated_remove_count(sim) {
        Some(n) if n > 0 && removals.is_empty() => Err(format!(
            "apt reports {n} package(s) to remove but none could be read from its output"
        )),
        _ => Ok(removals),
    }
}

/// Split removals other than `requested` into (scored, others), using
/// `is_scored` to judge each.
pub fn split_collateral(
    removals: &[String],
    requested: &[String],
    is_scored: impl Fn(&str) -> bool,
) -> (Vec<String>, Vec<String>) {
    let base = |p: &str| p.split(':').next().unwrap_or(p).to_string();
    removals
        .iter()
        .filter(|p| !requested.iter().any(|r| base(r) == base(p)))
        .cloned()
        .partition(|p| is_scored(p))
}

/// Packages an `apt-get -s upgrade` would install, each with whether the
/// version comes from a `-security` pocket.
pub fn simulated_installs(sim: &str) -> Vec<(String, bool)> {
    sim.lines()
        .filter(|l| l.starts_with("Inst "))
        .filter_map(|l| {
            l.split_whitespace()
                .nth(1)
                .map(|p| (p.to_string(), l.contains("-security")))
        })
        .collect()
}

/// Whether a package is on [`THREAT_PREFIXES`].
pub fn is_threat(pkg: &str) -> bool {
    THREAT_PREFIXES.iter().any(|t| pkg.starts_with(t))
}

/// Comma-free list of names.
fn names(list: &[&String]) -> String {
    list.iter()
        .map(|s| s.as_str())
        .collect::<Vec<_>>()
        .join(" ")
}

/// Emit a finding for a remote-access package left installed.
fn report_package(ctx: &DefenderContext, pkg: &str, state: &str) {
    ctx.emit(
        Finding::new(
            Severity::Medium,
            "package_cleanup",
            format!("Remote-access package {pkg} is {state}"),
            format!("package: {pkg}"),
        )
        .with_context("package", pkg)
        .with_verdict(
            Verdict::Investigate,
            "Unscored remote-access and file-sharing services are ways in. Purge it \
             unless a scored service needs it.",
        )
        .with_action(Action::Manual(format!("apt-get purge {pkg}"))),
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Real `apt-get -s purge curl` output.
    const SIM_PURGE: &str = "NOTE: This is only a simulation!\n      apt-get needs root privileges for real execution.\nReading package lists...\nBuilding dependency tree...\nReading state information...\nSolving dependencies...\nThe following packages will be REMOVED:\n  curl* ubuntu-wsl*\n0 upgraded, 0 newly installed, 2 to remove and 101 not upgraded.\nPurg ubuntu-wsl [1.570.4]\nPurg curl [8.18.0-1ubuntu2.8]\n";
    /// Real `apt-get -s remove curl` output.
    const SIM_REMOVE: &str = "Reading package lists...\nThe following packages will be REMOVED:\n  curl ubuntu-wsl\n0 upgraded, 0 newly installed, 2 to remove and 101 not upgraded.\nRemv ubuntu-wsl [1.570.4]\nRemv curl [8.18.0-1ubuntu2.8]\n";
    /// Real `apt-get -s autoremove --purge` with nothing to do.
    const SIM_NOTHING: &str = "Reading package lists...\nBuilding dependency tree...\nReading state information...\nSolving dependencies...\n0 upgraded, 0 newly installed, 0 to remove and 101 not upgraded.\n";

    fn names_of(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn purge_and_remove_simulations_are_both_read() {
        assert_eq!(
            simulated_removals(SIM_PURGE),
            names_of(&["ubuntu-wsl", "curl"])
        );
        assert_eq!(
            simulated_removals(SIM_REMOVE),
            names_of(&["ubuntu-wsl", "curl"])
        );
        assert_eq!(checked_removals(SIM_NOTHING).unwrap(), Vec::<String>::new());
    }

    #[test]
    fn an_unreadable_simulation_is_an_error_not_nothing() {
        let unknown = "0 upgraded, 0 newly installed, 2 to remove and 101 not upgraded.\nDele ubuntu-wsl [1]\n";
        assert!(
            checked_removals(unknown)
                .unwrap_err()
                .contains("2 package(s)")
        );
    }

    #[test]
    fn scored_collateral_is_picked_out_and_requested_packages_are_not_collateral() {
        let rem = names_of(&[
            "telnet",
            "openssh-server",
            "sssd-common:amd64",
            "squashfs-tools",
        ]);
        let (scored, others) = split_collateral(&rem, &names_of(&["telnet"]), name_is_scored);
        assert_eq!(scored, names_of(&["openssh-server", "sssd-common:amd64"]));
        assert_eq!(others, names_of(&["squashfs-tools"]));
    }

    #[test]
    fn scored_names_come_from_the_scored_unit_list() {
        // FTP was missing from the old hand-kept list.
        for pkg in [
            "vsftpd",
            "proftpd-core",
            "pure-ftpd-common",
            "postfix",
            "php8.1-fpm",
        ] {
            assert!(name_is_scored(pkg), "{pkg}");
        }
        assert!(name_is_scored("libpam-modules:amd64"));
        assert!(!name_is_scored("squashfs-tools"));
    }

    #[test]
    fn units_are_read_from_a_package_file_list() {
        let list = "/.\n/lib/systemd/system\n/lib/systemd/system/vsftpd.service\n\
                    /usr/lib/systemd/system/smbd.socket\n/etc/init.d\n/etc/init.d/vsftpd\n\
                    /usr/share/doc/vsftpd/x.service\n/etc/vsftpd.conf\n";
        assert_eq!(
            units_in_file_list(list),
            names_of(&["smbd.socket", "vsftpd", "vsftpd.service"])
        );
    }

    #[test]
    fn scored_or_running_services_block_a_purge() {
        let units = names_of(&["vsftpd.service"]);
        let never = |_: &str| false;
        let always = |_: &str| true;
        assert!(
            service_block(&units, is_scored_unit, never)
                .unwrap()
                .contains("scored")
        );
        let smb = names_of(&["smbd.service"]);
        assert!(service_block(&smb, is_scored_unit, never).is_none());
        assert!(
            service_block(&smb, is_scored_unit, always)
                .unwrap()
                .contains("running")
        );
        assert!(service_block(&[], always, always).is_none());
    }

    #[test]
    fn only_security_pocket_installs_are_marked() {
        let sim = "\
Inst udev [249.11-0ubuntu3.22] (249.11-0ubuntu3.23 Ubuntu:22.04/jammy-updates, Ubuntu:22.04/jammy-security [amd64])
Inst initramfs-tools [0.140ubuntu13.4] (0.140ubuntu13.5 Ubuntu:22.04/jammy-updates [all])
Conf udev (249.11-0ubuntu3.23 Ubuntu:22.04/jammy-security [amd64])
";
        assert_eq!(
            simulated_installs(sim),
            vec![
                ("udev".to_string(), true),
                ("initramfs-tools".to_string(), false)
            ]
        );
    }

    #[test]
    fn threat_list_covers_kernels_and_services_but_not_desktop_noise() {
        for p in [
            "linux-image-6.8.0-50-generic",
            "openssl",
            "libssl3",
            "sudo",
            "apache2-bin",
        ] {
            assert!(is_threat(p), "{p}");
        }
        for p in ["htop", "fonts-dejavu-core", "tzdata"] {
            assert!(!is_threat(p), "{p}");
        }
    }

    #[test]
    fn snaps_go_apps_then_bases_then_snapd() {
        let list = "Name Version Rev Tracking Publisher Notes\ncore22 1 1 latest canonical base\nsnapd 2 2 latest canonical snapd\nlxd 5 5 latest canonical -\nbare 1 1 latest canonical base\n";
        let snaps = parse_snap_list(list);
        assert_eq!(
            removal_order(&snaps),
            vec!["lxd", "core22", "bare", "snapd"]
        );
    }

    #[test]
    fn nested_snap_mounts_unmount_first() {
        let mounts = "/dev/loop0 /snap/core22/1 squashfs ro 0 0\n/dev/loop1 /snap/core22/1/x squashfs ro 0 0\n/dev/sda1 / ext4 rw 0 0\n";
        assert_eq!(
            snap_mounts(mounts),
            vec!["/snap/core22/1/x", "/snap/core22/1"]
        );
    }
}
