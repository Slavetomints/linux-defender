//! Live monitoring: port mapping, hidden binaries, suspicious services.
//!
//! The CLI surface preserves the original stub flags for backwards
//! compatibility. The real detection modules are wired to the TUI scan tab
//! via `run_module`.

use clap::Args;

use crate::core::{DefenderContext, DefenderError, Result};

pub mod access_log;
pub mod ai_artifacts;
pub mod apt_sources;
pub mod attacker_tools;
pub mod auth_log;
pub mod auth_log_watch;
pub mod binary_integrity;
pub mod bind_mounts;
pub mod c2_detection;
pub mod deleted_binaries;
pub mod elf_disguise;
pub mod error_log;
pub mod fail2ban;
pub mod git_hooks;
pub mod hidden_elf;
pub mod hidden_pids;
pub mod keyloggers;
pub mod malicious_binaries;
pub mod network_watch;
pub mod outbound_connections;
pub mod perm_anomalies;
pub mod php_modules;
pub mod port_map;
pub mod proc_maps;
pub mod process_tree;
pub mod pspy;
pub mod recently_modified;
pub mod rootkit_cross_check;
pub mod suspicious_services;
pub mod webserver_config;
pub mod world_writable;

/// Which monitoring checks to run.
#[derive(Args, Debug)]
#[command(arg_required_else_help = true)]
pub struct CliArgs {
    // ── Real detection modules ────────────────────────────────────────────
    /// Analyse auth.log / secure for brute-force and credential-stuffing
    #[arg(long)]
    pub auth_log_analysis: bool,

    /// Map listening TCP ports to their owning binaries
    #[arg(long)]
    pub port_map: bool,

    /// Audit PHP extensions for unpackaged or modified .so files
    #[arg(long)]
    pub php_modules: bool,

    /// Scan for hidden ELF binaries in web roots and temp directories
    #[arg(long)]
    pub hidden_elf: bool,

    /// Find processes whose on-disk executable has been deleted
    #[arg(long)]
    pub deleted_binaries: bool,

    /// Detect parent→child process anomalies (web server spawning shell, etc.)
    #[arg(long)]
    pub process_tree: bool,

    /// Find system binaries modified after competition start (or last hour)
    #[arg(long)]
    pub recently_modified: bool,

    /// Scan systemd units for suspicious ExecStart paths
    #[arg(long)]
    pub suspicious_services: bool,

    /// Find world-writable directories and files outside expected locations
    #[arg(long)]
    pub world_writable: bool,

    /// Detect established TCP connections from service accounts to unexpected ports
    #[arg(long)]
    pub outbound_connections: bool,

    /// Check fail2ban daemon, active jails, and recent bans
    #[arg(long)]
    pub fail2ban_status: bool,

    /// Scan scripts and executables for AI-generation tells
    #[arg(long)]
    pub ai_artifacts: bool,

    /// Detect ELF binaries and scripts masquerading as other file types
    #[arg(long)]
    pub elf_disguise: bool,

    /// Detect permission/ownership anomalies: orphaned UIDs, SUID outside standard paths, etc.
    #[arg(long)]
    pub perm_anomalies: bool,

    /// Detect attacker tools in temp dirs, hidden executables, double-extension files
    #[arg(long)]
    pub attacker_tools: bool,

    /// Detect C2 implants and beacons (memfd execution, deleted-temp exe, C2 ports, Go implants)
    #[arg(long)]
    pub c2_detection: bool,

    /// Cross-check /proc PID list and listening ports against ps/ss for rootkit evidence
    #[arg(long)]
    pub rootkit_cross_check: bool,

    /// Find live PIDs (kill 0, then getpgid/getsid) that the /proc listing hides
    #[arg(long)]
    pub hidden_pids: bool,

    /// Find ptrace tracers attached to other processes, running keystroke recorders, and
    /// unexpected readers of /dev/input devices
    #[arg(long)]
    pub keyloggers: bool,

    /// Verify critical package file checksums and audit PHP extensions for unpackaged .so files
    #[arg(long)]
    pub malicious_binaries: bool,

    /// Scan /proc/*/maps for anonymous rwxp mappings (shellcode injection)
    #[arg(long)]
    pub proc_maps: bool,

    /// Verify SHA-256 hashes of system binaries against a stored baseline
    #[arg(long)]
    pub binary_integrity: bool,

    /// Scan git repos for malicious hook scripts
    #[arg(long)]
    pub git_hooks: bool,

    /// Audit nginx, Apache, and PHP config for webshell enablers
    #[arg(long)]
    pub webserver_config: bool,

    /// Audit apt sources for untrusted mirrors and disabled signature verification
    #[arg(long)]
    pub apt_sources: bool,

    /// Detect bind mounts and overlay/tmpfs hiding system paths
    #[arg(long)]
    pub bind_mounts: bool,

    /// Analyse web server access log for traversal, webshells, and scanners
    #[arg(long)]
    pub access_log: bool,

    /// Analyse web server error log for exploitation indicators
    #[arg(long)]
    pub error_log: bool,

    /// Scan the last hour of auth.log for account changes and sudo commands
    #[arg(long)]
    pub auth_log: bool,

    /// Snapshot short-lived and deleted-binary processes
    #[arg(long)]
    pub pspy: bool,

    /// Snapshot listening ports and active connections
    #[arg(long)]
    pub network: bool,

    /// Run all monitoring checks
    #[arg(long)]
    pub all: bool,
}

/// Run each requested monitoring check, reporting failures without aborting the run.
pub fn run(ctx: &DefenderContext, args: &CliArgs) -> Result {
    let wanted: &[(&str, bool)] = &[
        ("auth_log", args.all || args.auth_log_analysis),
        ("port_map", args.all || args.port_map),
        ("php_modules", args.all || args.php_modules),
        // Covered by elf_disguise (hidden ELF, wrong extension, web roots)
        // and attacker_tools (temp dirs); kept for an explicit request.
        ("hidden_elf", args.hidden_elf),
        ("deleted_binaries", args.all || args.deleted_binaries),
        ("process_tree", args.all || args.process_tree),
        ("recently_modified", args.all || args.recently_modified),
        ("suspicious_services", args.all || args.suspicious_services),
        ("world_writable", args.all || args.world_writable),
        (
            "outbound_connections",
            args.all || args.outbound_connections,
        ),
        ("fail2ban", args.all || args.fail2ban_status),
        ("ai_artifacts", args.all || args.ai_artifacts),
        ("elf_disguise", args.all || args.elf_disguise),
        ("perm_anomalies", args.all || args.perm_anomalies),
        ("attacker_tools", args.all || args.attacker_tools),
        ("c2_detection", args.all || args.c2_detection),
        ("rootkit_cross_check", args.all || args.rootkit_cross_check),
        ("hidden_pids", args.all || args.hidden_pids),
        ("keyloggers", args.all || args.keyloggers),
        ("malicious_binaries", args.all || args.malicious_binaries),
        ("proc_maps", args.all || args.proc_maps),
        ("binary_integrity", args.all || args.binary_integrity),
        ("git_hooks", args.all || args.git_hooks),
        ("webserver_config", args.all || args.webserver_config),
        ("apt_sources", args.all || args.apt_sources),
        ("bind_mounts", args.all || args.bind_mounts),
        ("access_log", args.all || args.access_log),
        ("error_log", args.all || args.error_log),
        ("auth_log_watch", args.all || args.auth_log),
        // Point-in-time snapshots, only on request.
        ("pspy", args.pspy),
        ("network_watch", args.network),
    ];

    for (name, enabled) in wanted {
        if !enabled {
            continue;
        }
        // One failing module (a tool missing, not root) must not stop the
        // rest, the same as anti_persistence::run.
        if let Err(e) = run_module(name, ctx) {
            ctx.emit(crate::core::Finding::new(
                crate::core::Severity::Medium,
                "monitoring",
                format!("{} module failed: {}", name, e),
                "",
            ));
            let _ = ctx.log(&format!("[fail] {}: {}", name, e));
        }
    }

    Ok(())
}

/// Run a single named monitoring module by id. Used by the TUI scan tab.
pub fn run_module(name: &str, ctx: &DefenderContext) -> Result {
    match name {
        "auth_log" => auth_log::run(ctx),
        "port_map" => port_map::run(ctx),
        "hidden_elf" => hidden_elf::run(ctx),
        "php_modules" => php_modules::run(ctx),
        "deleted_binaries" => deleted_binaries::run(ctx),
        "process_tree" => process_tree::run(ctx),
        "recently_modified" => recently_modified::run(ctx),
        "suspicious_services" => suspicious_services::run(ctx),
        "world_writable" => world_writable::run(ctx),
        "outbound_connections" => outbound_connections::run(ctx),
        "fail2ban" => fail2ban::run(ctx),
        "ai_artifacts" => ai_artifacts::run(ctx),
        "elf_disguise" => elf_disguise::run(ctx),
        "perm_anomalies" => perm_anomalies::run(ctx),
        "attacker_tools" => attacker_tools::run(ctx),
        "c2_detection" => c2_detection::run(ctx),
        "rootkit_cross_check" => rootkit_cross_check::run(ctx),
        "hidden_pids" => hidden_pids::run(ctx),
        "keyloggers" => keyloggers::run(ctx),
        "malicious_binaries" => malicious_binaries::run(ctx),
        "proc_maps" => proc_maps::run(ctx),
        "binary_integrity" => binary_integrity::run(ctx),
        "git_hooks" => git_hooks::run(ctx),
        "webserver_config" => webserver_config::run(ctx),
        "apt_sources" => apt_sources::run(ctx),
        "bind_mounts" => bind_mounts::run(ctx),
        "pspy" => pspy::run(ctx),
        "network_watch" => network_watch::run(ctx),
        "access_log" => access_log::run(ctx),
        "error_log" => error_log::run(ctx),
        "auth_log_watch" => auth_log_watch::run(ctx),
        _ => Err(DefenderError::Command(format!(
            "unknown monitoring module: {}",
            name
        ))),
    }
}
