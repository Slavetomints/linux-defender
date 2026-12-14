/// Curated list of tools the operator can download from the Tools tab.
use super::downloader::{InstallMethod, ToolDef};

/// UW-Stout CCDC nftables ruleset builder.
pub const NFTBUILD: ToolDef = ToolDef {
    name: "nftbuild",
    description: "UW-Stout CCDC nftables ruleset generator (does not auto-apply rules)",
    url: "https://github.com/UWStout-CCDC/CCDC-scripts/raw/refs/heads/master/firewall/host_firewall/nftbuild",
    mirrors: &[],
    known_sha256: Some("8cb9971513af7346400fc53b9a386bd7469f66b79432f03a9b9421de540724a2"),
    install: InstallMethod::Binary,
};

/// DominicBreuker's process spy — watches /proc for short-lived processes without root.
pub const PSPY64: ToolDef = ToolDef {
    name: "pspy64",
    description: "Watch /proc for short-lived processes and cron activity without root",
    url: "https://github.com/DominicBreuker/pspy/releases/download/v1.2.1/pspy64",
    mirrors: &[],
    known_sha256: None,
    install: InstallMethod::Binary,
};

/// UW-Stout CCDC mail hardening package (Rust port of megascript.sh).
pub const PARANOIA: ToolDef = ToolDef {
    name: "paranoia",
    description: "UW-Stout CCDC mail hardening and audit tool (installs via dpkg)",
    url: "https://github.com/UWStout-CCDC/CCDC-scripts/raw/refs/heads/master/linux/mail/paranoia.deb",
    mirrors: &[],
    known_sha256: Some("071a006909b5c5b200320ed5219bd550a26f61c55f37e60bd8bd4dc5071585c6"),
    install: InstallMethod::Deb {
        installed_path: "/usr/sbin/paranoia",
    },
};

/// UW-Stout CCDC Sliver C2 implant hunter and killer.
pub const SLIVER_HUNT: ToolDef = ToolDef {
    name: "sliver-hunt",
    description: "Hunt and kill Sliver C2 implants — YARA + heuristic scan; use --kill to remediate",
    url: "https://github.com/UWStout-CCDC/CCDC-scripts/raw/refs/heads/master/linux/sliver-hunting/sliver-hunt-kill.sh",
    mirrors: &[],
    known_sha256: Some("8970403b97df14e6f07183533ebf3ff0bedb11d0c84ec23dabe36baca3c05942"),
    install: InstallMethod::Binary,
};

/// Every tool available for download in the Tools tab.
pub const ALL_TOOLS: &[&ToolDef] = &[&NFTBUILD, &PSPY64, &PARANOIA, &SLIVER_HUNT];

/// Metadata for a TUI-native wizard available in the Tools tab.
pub struct WizardDef {
    /// Short identifier, used to launch the wizard.
    pub name: &'static str,
    /// One-line description shown in the Tools tab.
    pub description: &'static str,
}

/// fail2ban deployment wizard.
pub const WIZARD_FAIL2BAN: WizardDef = WizardDef {
    name: "deploy_fail2ban",
    description: "Install and configure fail2ban with per-service jails",
};

/// Firewall assessment and hardening wizard.
pub const WIZARD_FIREWALL: WizardDef = WizardDef {
    name: "firewall_assessment",
    description: "Assess and harden IPv4 firewall (iptables/firewalld/nftables)",
};

/// IPv6 static address configuration wizard.
pub const WIZARD_IPV6: WizardDef = WizardDef {
    name: "deploy_ipv6",
    description: "Configure static IPv6 address (nmcli/netplan/interfaces/sysconfig)",
};

/// Splunk Universal Forwarder deployment wizard.
pub const WIZARD_SPLUNK: WizardDef = WizardDef {
    name: "splunk_forwarder",
    description: "Install and configure Splunk Universal Forwarder with per-box-type inputs",
};

/// Paranoia hardening tool wizard.
pub const WIZARD_PARANOIA: WizardDef = WizardDef {
    name: "paranoia",
    description: "Run the paranoia hardening tool with selected flags and start phase",
};

/// Sliver C2 implant hunter wizard.
pub const WIZARD_SLIVER_HUNT: WizardDef = WizardDef {
    name: "sliver_hunt",
    description: "Hunt (and optionally kill) Sliver C2 implants via YARA + heuristics",
};

/// Mail AD integration (SSSD) check and repair wizard.
pub const WIZARD_SSSD_MAIL: WizardDef = WizardDef {
    name: "sssd_mail",
    description: "Check the mail box's AD integration and repair what drifted (SSSD, PAM, Dovecot, Postfix)",
};

/// nopCommerce check, repair and reinstall wizard.
pub const WIZARD_NOPCOMMERCE: WizardDef = WizardDef {
    name: "nopcommerce",
    description: "Check, repair or reinstall nopCommerce on Ecom, including its MSSQL login",
};

/// Every TUI wizard available in the Tools tab. The order is the index
/// `ActiveWizard::new` matches on.
pub const ALL_WIZARDS: &[&WizardDef] = &[
    &WIZARD_FAIL2BAN,
    &WIZARD_FIREWALL,
    &WIZARD_IPV6,
    &WIZARD_SPLUNK,
    &WIZARD_PARANOIA,
    &WIZARD_SLIVER_HUNT,
    &WIZARD_SSSD_MAIL,
    &WIZARD_NOPCOMMERCE,
];
