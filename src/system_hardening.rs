//! Proactive hardening of the host.
//!
//! Each flag maps to one sub-module that performs the corresponding hardening
//! step. All destructive actions prompt before running.

use clap::Args;

use crate::core::{DefenderContext, Result};

pub mod configs;
pub mod install_tools;
pub mod lpe_modules;
pub mod memory_only;
pub mod mounts;
pub mod package_cleanup;
pub mod packages;
pub mod passwords;
pub mod programs;
pub mod schedulers;
pub mod services;
pub mod sessions;
pub mod shell_profiles;
pub mod temp_cleanup;
pub mod user_perms;

#[derive(Args, Debug)]
/// Which hardening steps to apply.
#[command(arg_required_else_help = true)]
pub struct CliArgs {
    /// Tighten user and file permissions
    #[arg(long)]
    pub user_permissions: bool,

    /// Disable unnecessary services
    #[arg(long)]
    pub services: bool,

    /// Remove dangerous programs
    #[arg(long)]
    pub programs: bool,

    /// Deploy hardened service configs
    #[arg(long)]
    pub configs: bool,

    /// Verify login, privilege and boot packages; offer to reinstall tampered ones
    #[arg(long)]
    pub package_integrity: bool,

    /// Compare critical packages byte for byte with signed copies from the mirror (dpkg)
    #[arg(long)]
    pub verify_signed_packages: bool,

    /// Change root's and the invoking user's passwords after a keystroke-capture check (CLI only)
    #[arg(long)]
    pub change_passwords: bool,

    /// Archive every scheduled job, then stop cron/at/anacron, mask timers and delete jobs, asking first
    #[arg(long)]
    pub purge_schedulers: bool,

    /// Reset account shell startup files to their packaged defaults (skel, or base-files for root)
    /// and /etc/environment to a root-only PATH, asking first
    #[arg(long)]
    pub reset_shell_profiles: bool,

    /// Purge unscored remote-access packages (telnet, FTP, VNC, netcat...), asking for each (apt)
    #[arg(long)]
    pub purge_remote_tools: bool,

    /// Remove every snap and purge, hold and pin snapd, asking first (apt)
    #[arg(long)]
    pub remove_snap: bool,

    /// Install pending security updates for kernel, auth and service packages, asking first (apt)
    #[arg(long)]
    pub security_upgrade: bool,

    /// Kill processes running from memfd, deleted or unpackaged temp/home binaries, asking for each
    #[arg(long)]
    pub stop_memory_only: bool,

    /// Quarantine the contents of /tmp, /var/tmp, /dev/shm, /var/crash and /root/.cache, asking first
    #[arg(long)]
    pub clean_temp: bool,

    /// Block kernel modules with known privilege escalations until reboot, asking first
    #[arg(long)]
    pub block_lpe_modules: bool,

    /// Mount /tmp, /var/tmp and /dev/shm noexec,nosuid,nodev and /proc hidepid=2,gid=proc, keep
    /// debconf working and persist it in fstab, asking first
    #[arg(long)]
    pub mounts: bool,

    /// List other login sessions (including ttyless ssh and tmux) and offer to kill each
    #[arg(long)]
    pub kill_sessions: bool,

    /// Download the hardening toolchain used by the team
    #[arg(long)]
    pub install_tools: bool,
}

/// Apply each hardening step the operator asked for.
pub fn run(ctx: &DefenderContext, args: &CliArgs) -> Result {
    if args.user_permissions {
        user_perms::run(ctx)?;
    }
    if args.services {
        services::run(ctx)?;
    }
    if args.programs {
        programs::run(ctx)?;
    }
    if args.configs {
        configs::run(ctx)?;
    }
    if args.package_integrity {
        packages::run(ctx)?;
    }
    if args.verify_signed_packages {
        packages::run_signed(ctx)?;
    }
    // Sessions before passwords: an intruder still logged in can read a
    // password typed at a prompt, so they are offered for removal first.
    if args.kill_sessions {
        sessions::run(ctx)?;
    }
    if args.change_passwords {
        passwords::run(ctx)?;
    }
    if args.purge_schedulers {
        schedulers::run(ctx)?;
    }
    if args.reset_shell_profiles {
        shell_profiles::run(ctx)?;
    }
    if args.purge_remote_tools {
        package_cleanup::run_purge(ctx)?;
    }
    if args.remove_snap {
        package_cleanup::run_snap(ctx)?;
    }
    if args.security_upgrade {
        package_cleanup::run_upgrade(ctx)?;
    }
    if args.stop_memory_only {
        memory_only::run(ctx)?;
    }
    if args.clean_temp {
        temp_cleanup::run(ctx)?;
    }
    if args.block_lpe_modules {
        lpe_modules::run(ctx)?;
    }
    if args.mounts {
        mounts::run(ctx)?;
    }
    if args.install_tools {
        ctx.progress("[+] Installing hardening tools");
        install_tools::run(ctx)?;
    }

    Ok(())
}
