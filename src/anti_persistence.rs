//! Finding and removing attacker persistence.
//!
//! Each submodule covers one persistence vector and exposes
//! `run(&DefenderContext) -> Result`. [`run`] maps CLI flags onto them through
//! a dispatch table, and a check that fails is reported without aborting the
//! rest of the run.

use clap::Args;

use crate::core::{DefenderContext, DefenderError, Result};

pub mod apt_hooks;
pub mod at_jobs;
pub mod capabilities;
pub mod cron;
pub mod cron_system;
pub mod grub;
pub mod hidden_sweep;
pub mod immutable;
pub mod initramfs;
pub mod kernel_modules;
pub mod ld_preload;
pub mod ld_so_conf;
pub mod login_hooks;
pub mod logrotate;
pub mod mail_intercept;
pub mod pam;
pub mod pam_modules;
pub mod polkit;
pub mod prompt_command;
pub mod python_startup;
pub mod rc_local;
pub mod shell_aliases;
pub mod ssh_config;
pub mod ssh_keys;
pub mod startup_scripts;
pub mod sudoers;
pub mod suid;
pub mod systemd;
pub mod systemd_timers;
pub mod udev;
pub mod users;
pub mod webshells;
pub mod xdg_autostart;

/// Which persistence checks to run.
#[derive(Args, Debug, Default)]
#[command(arg_required_else_help = true)]
pub struct CliArgs {
    /// Check user and system crontabs for malicious jobs
    #[arg(long)]
    pub cron: bool,
    /// Scan systemd unit files for backdoor services
    #[arg(long)]
    pub systemd: bool,
    /// Scan web root for PHP webshells
    #[arg(long)]
    pub webshells: bool,
    /// Check PROMPT_COMMAND and shell hook variables
    #[arg(long)]
    pub prompt_command: bool,
    /// Review local accounts and offer to remove suspicious ones
    #[arg(long)]
    pub users: bool,
    /// Review SSH authorized_keys for all accounts
    #[arg(long)]
    pub ssh_keys: bool,
    /// Check SysV init scripts and /etc/rc.local equivalents
    #[arg(long)]
    pub startup_scripts: bool,
    /// Check LD_PRELOAD / ld.so.preload for injected libraries
    #[arg(long)]
    pub ld_preload: bool,
    /// Check ld.so.conf for library search paths an attacker can write to
    #[arg(long)]
    pub ld_so_conf: bool,
    /// Check ssh rc, update-motd.d, environment.d, fish and X session login hooks
    #[arg(long)]
    pub login_hooks: bool,
    /// Find unpackaged Python startup hooks (.pth, sitecustomize, usercustomize), virtualenvs included
    #[arg(long)]
    pub python_startup: bool,
    /// Check /etc/rc.local for malicious commands
    #[arg(long)]
    pub rc_local: bool,
    /// Check XDG autostart entries
    #[arg(long)]
    pub xdg_autostart: bool,
    /// List SUID/SGID binaries, rated by package ownership and location
    #[arg(long)]
    pub suid: bool,
    /// Check process capabilities for unexpected grants
    #[arg(long)]
    pub capabilities: bool,
    /// Review PAM configuration for backdoor modules
    #[arg(long)]
    pub pam: bool,
    /// Check PAM module files are packaged, referenced modules exist, none are diverted, and no tty audit
    #[arg(long)]
    pub pam_modules: bool,
    /// List loaded kernel modules and boot-load config
    #[arg(long)]
    pub kernel_modules: bool,
    /// Check udev rules for malicious RUN+= hooks
    #[arg(long)]
    pub udev: bool,
    /// Check logrotate config for post-rotate persistence
    #[arg(long)]
    pub logrotate: bool,
    /// Check GRUB configuration for kernel parameter tampering
    #[arg(long)]
    pub grub: bool,
    /// Check initramfs for injected scripts
    #[arg(long)]
    pub initramfs: bool,
    /// Find unpackaged or modified apt hooks (Pre-Invoke, Post-Invoke, Dir::Bin, #include ...),
    /// signing keys, and apt.conf options or inline keys that bypass signature checks
    #[arg(long)]
    pub apt_hooks: bool,
    /// Review pending at(1) jobs
    #[arg(long)]
    pub at_jobs: bool,
    /// Detect postfix mail intercept: hidden files in system lib dirs, suspicious pipe transports in master.cf, immutable postfix configs
    #[arg(long)]
    pub mail_intercept: bool,
    /// Checks for immutable/append-only flags on sensitive files
    #[arg(long)]
    pub immutable: bool,
    /// Check sshd_config for dangerous directives (ForceCommand, AuthorizedKeysCommand, etc.)
    #[arg(long)]
    pub ssh_config: bool,
    /// Audit /etc/sudoers and sudoers.d for NOPASSWD, LD_PRELOAD, and wildcard rules
    #[arg(long)]
    pub sudoers: bool,
    /// Check system cron directories (/etc/cron.d, periodic scripts) for malicious jobs
    #[arg(long)]
    pub cron_system: bool,
    /// Scan systemd timer units for suspicious short-interval or malicious ExecStart
    #[arg(long)]
    pub systemd_timers: bool,
    /// Detect malicious shell aliases in global and per-user dotfiles
    #[arg(long)]
    pub shell_aliases: bool,
    /// Audit polkit rules and pkla files for unconditional privilege grants
    #[arg(long)]
    pub polkit: bool,
    /// Runs all persistence checks
    #[arg(long)]
    pub all: bool,
}

/// (module_id, enabled_flag, run_fn) tuple used to dispatch anti-persistence checks.
type Module = (&'static str, bool, fn(&DefenderContext) -> Result);

/// Run each requested check, reporting failures without aborting the run.
///
/// When `--all` is active, `immutable` always runs first so that `chattr +i`
/// flags are cleared before any module attempts to remove or rewrite files.
pub fn run(ctx: &DefenderContext, args: &CliArgs) -> Result {
    // immutable must precede any module that removes files so that a red-team
    // chattr +i does not silently defeat those removals.
    let modules: &[Module] = &[
        ("immutable", args.immutable, immutable::run),
        ("apt_hooks", args.apt_hooks, apt_hooks::run),
        ("at_jobs", args.at_jobs, at_jobs::run),
        ("capabilities", args.capabilities, capabilities::run),
        ("cron", args.cron, cron::run),
        ("cron_system", args.cron_system, cron_system::run),
        ("grub", args.grub, grub::run),
        ("initramfs", args.initramfs, initramfs::run),
        ("kernel_modules", args.kernel_modules, kernel_modules::run),
        ("ld_preload", args.ld_preload, ld_preload::run),
        ("ld_so_conf", args.ld_so_conf, ld_so_conf::run),
        ("login_hooks", args.login_hooks, login_hooks::run),
        ("logrotate", args.logrotate, logrotate::run),
        ("mail_intercept", args.mail_intercept, mail_intercept::run),
        ("pam", args.pam, pam::run),
        ("pam_modules", args.pam_modules, pam_modules::run),
        ("webshells", args.webshells, webshells::run),
        ("polkit", args.polkit, polkit::run),
        ("prompt_command", args.prompt_command, prompt_command::run),
        ("python_startup", args.python_startup, python_startup::run),
        ("rc_local", args.rc_local, rc_local::run),
        ("shell_aliases", args.shell_aliases, shell_aliases::run),
        ("ssh_config", args.ssh_config, ssh_config::run),
        ("ssh_keys", args.ssh_keys, ssh_keys::run),
        (
            "startup_scripts",
            args.startup_scripts,
            startup_scripts::run,
        ),
        ("sudoers", args.sudoers, sudoers::run),
        ("suid", args.suid, suid::run),
        ("systemd", args.systemd, systemd::run),
        ("systemd_timers", args.systemd_timers, systemd_timers::run),
        ("udev", args.udev, udev::run),
        ("users", args.users, users::run),
        ("xdg_autostart", args.xdg_autostart, xdg_autostart::run),
    ];

    for (name, enabled, module_fn) in modules {
        if !args.all && !enabled {
            continue;
        }

        ctx.log_msg(&format!("[+] Running {} module", name));

        match module_fn(ctx) {
            Ok(()) => {
                ctx.log_msg(&format!("[+] {} module complete", name));
                // A report-file write error must not stop the remaining checks.
                let _ = ctx.log(&format!("[ok] {}", name));
            }
            Err(e) => {
                ctx.emit(crate::core::Finding::new(
                    crate::core::Severity::Medium,
                    "anti_persistence",
                    format!("{} module failed: {}", name, e),
                    "",
                ));
                let _ = ctx.log(&format!("[fail] {}: {}", name, e));
            }
        }
    }

    Ok(())
}

/// Run a single named anti-persistence module by id. Used by the TUI scan tab.
pub fn run_module(name: &str, ctx: &DefenderContext) -> Result {
    match name {
        "apt_hooks" => apt_hooks::run(ctx),
        "at_jobs" => at_jobs::run(ctx),
        "capabilities" => capabilities::run(ctx),
        "cron" => cron::run(ctx),
        "cron_system" => cron_system::run(ctx),
        "grub" => grub::run(ctx),
        "immutable" => immutable::run(ctx),
        "initramfs" => initramfs::run(ctx),
        "kernel_modules" => kernel_modules::run(ctx),
        "ld_preload" => ld_preload::run(ctx),
        "ld_so_conf" => ld_so_conf::run(ctx),
        "login_hooks" => login_hooks::run(ctx),
        "logrotate" => logrotate::run(ctx),
        "mail_intercept" => mail_intercept::run(ctx),
        "pam" => pam::run(ctx),
        "pam_modules" => pam_modules::run(ctx),
        "webshells" => webshells::run(ctx),
        "polkit" => polkit::run(ctx),
        "prompt_command" => prompt_command::run(ctx),
        "python_startup" => python_startup::run(ctx),
        "rc_local" => rc_local::run(ctx),
        "shell_aliases" => shell_aliases::run(ctx),
        "ssh_config" => ssh_config::run(ctx),
        "ssh_keys" => ssh_keys::run(ctx),
        "startup_scripts" => startup_scripts::run(ctx),
        "sudoers" => sudoers::run(ctx),
        "suid" => suid::run(ctx),
        "systemd" => systemd::run(ctx),
        "systemd_timers" => systemd_timers::run(ctx),
        "udev" => udev::run(ctx),
        "users" => users::run(ctx),
        "xdg_autostart" => xdg_autostart::run(ctx),
        _ => Err(DefenderError::Command(format!(
            "unknown anti_persistence module: {}",
            name
        ))),
    }
}
