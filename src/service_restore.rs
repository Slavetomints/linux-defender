//! Recreating scored services from scratch when no backup exists.
//!
//! Each submodule handles one service and exposes a `run` entry point that
//! downloads, installs, and configures the service in one pass.
//!
//! System services (Postfix, Dovecot) are reinstalled via the host's package
//! manager. Splunk is reset by wiping its local-override layer. Web
//! applications (OpenCart, PrestaShop) are downloaded from their GitHub
//! release pages, extracted onto the web root, and installed headlessly via
//! each project's CLI installer — the operator is prompted for database
//! credentials and admin account details.
//!
//! There is deliberately no `--all` flag: each service lives on a specific
//! machine in a CCDC topology, and a catch-all would waste time on services
//! that are not present.

use std::path::PathBuf;

use clap::Args;

use crate::core::{DefenderContext, Result};

pub mod distro;
pub mod dovecot;
pub mod network;
pub mod nopcommerce;
pub mod opencart;
pub mod postfix;
pub mod prestashop;
pub mod roundcube;
pub mod splunk;
pub mod ssh;
pub mod sssd_mail;
pub mod webserver;

/// Pre-supplied credentials for web-app restores (avoids blocking stdin prompts).
///
/// The TUI collects these via a dialog before spawning the restore thread.
/// The CLI path leaves both fields as `None` and prompts interactively.
pub struct RestoreCredentials {
    /// Credentials for a Splunk admin user seed on fresh install.
    pub splunk: Option<splunk::SplunkCredentials>,
    /// Credentials for an OpenCart restore, or `None` to prompt interactively.
    pub opencart: Option<opencart::OpenCartCredentials>,
    /// Credentials for a PrestaShop restore, or `None` to prompt interactively.
    pub prestashop: Option<prestashop::PrestaShopCredentials>,
}

/// Which service to restore.
#[derive(Args, Debug)]
#[command(arg_required_else_help = true)]
pub struct CliArgs {
    /// Reinstall OpenSSH server and restart the service
    #[arg(long)]
    pub ssh: bool,

    /// Reinstall Postfix and restart the service
    #[arg(long)]
    pub postfix: bool,

    /// Reinstall Dovecot and restart the service
    #[arg(long)]
    pub dovecot: bool,

    /// Wipe Splunk's local-override layer and restart the daemon (or install from scratch)
    #[arg(long)]
    pub splunk: bool,

    /// Override the Splunk installer URL (defaults to pinned 10.0.2 release)
    #[arg(long)]
    pub splunk_url: Option<String>,

    /// Download and reinstall OpenCart, preserving config.php if present
    #[arg(long)]
    pub opencart: bool,

    /// Web root for the OpenCart installation
    #[arg(long, default_value = "/var/www/html")]
    pub opencart_path: PathBuf,

    /// Override the OpenCart download URL (defaults to pinned release)
    #[arg(long)]
    pub opencart_url: Option<String>,

    /// Reinstall Roundcube webmail and restart Apache
    #[arg(long)]
    pub roundcube: bool,

    /// Download and reinstall PrestaShop, preserving parameters.php if present
    #[arg(long)]
    pub prestashop: bool,

    /// Web root for the PrestaShop installation
    #[arg(long, default_value = "/var/www/html")]
    pub prestashop_path: PathBuf,

    /// Override the PrestaShop download URL (defaults to pinned release)
    #[arg(long)]
    pub prestashop_url: Option<String>,

    /// Restore IP addressing from the oldest backup, or the team topology
    /// when no backup holds the network config. A revert is armed first.
    #[arg(long)]
    pub network: bool,

    /// Interface for --network (default: the one on the LAN)
    #[arg(long)]
    pub network_iface: Option<String>,

    /// Seconds before an unconfirmed --network change reverts itself
    #[arg(long, default_value_t = 120)]
    pub network_timeout: u64,

    /// Force where --network takes the desired state from
    #[arg(long, value_enum)]
    pub network_from: Option<network::Source>,

    /// Keep the backup's DNS servers even when the topology names others
    #[arg(long)]
    pub network_keep_backup_dns: bool,

    /// Check the mail box's AD integration (SSSD, Kerberos, PAM, Dovecot and
    /// Postfix auth) against the known-good setup and repair what drifted
    #[arg(long)]
    pub sssd_mail: bool,

    /// With --sssd-mail: report drift, change nothing
    #[arg(long)]
    pub sssd_mail_check: bool,

    /// With --sssd-mail: AD account for a rejoin (password from a hidden
    /// prompt or LINUX_DEFENDER_AD_PASSWORD)
    #[arg(long)]
    pub sssd_admin: Option<String>,

    /// With --sssd-mail: AD user to verify lookups and IMAP login with
    /// (password from a hidden prompt or LINUX_DEFENDER_TEST_PASSWORD)
    #[arg(long)]
    pub sssd_test_user: Option<String>,

    /// Check nopCommerce (unit, nginx, TLS, SELinux, firewalld, ownership,
    /// the MSSQL login) and repair what drifted
    #[arg(long)]
    pub nopcommerce: bool,

    /// With --nopcommerce: report only, change nothing
    #[arg(long)]
    pub nopcommerce_check: bool,

    /// With --nopcommerce: reinstall the pinned release under the existing
    /// App_Data and wwwroot/images, then repair
    #[arg(long)]
    pub nopcommerce_reinstall: bool,

    /// nopCommerce install root
    #[arg(long, default_value = nopcommerce::DEFAULT_PATH)]
    pub nopcommerce_path: PathBuf,

    /// Release to reinstall (pinned: 5.00.1, which Ecom ran; 5.00.0; 5.00.2)
    #[arg(long, default_value = nopcommerce::DEFAULT_VERSION)]
    pub nopcommerce_version: String,

    /// Another URL for the release zip (still checked against the pin)
    #[arg(long)]
    pub nopcommerce_url: Option<String>,

    /// With --nopcommerce: prompt for new database connection values
    /// (tested with a real login before they are written)
    #[arg(long)]
    pub nopcommerce_set_db: bool,
}

impl Default for CliArgs {
    /// Nothing selected, with the same defaults as the command line.
    fn default() -> Self {
        Self {
            ssh: false,
            postfix: false,
            dovecot: false,
            splunk: false,
            splunk_url: None,
            opencart: false,
            opencart_path: PathBuf::from("/var/www/html"),
            opencart_url: None,
            roundcube: false,
            prestashop: false,
            prestashop_path: PathBuf::from("/var/www/html"),
            prestashop_url: None,
            network: false,
            network_iface: None,
            network_timeout: 120,
            network_from: None,
            network_keep_backup_dns: false,
            sssd_mail: false,
            sssd_mail_check: false,
            sssd_admin: None,
            sssd_test_user: None,
            nopcommerce: false,
            nopcommerce_check: false,
            nopcommerce_reinstall: false,
            nopcommerce_path: PathBuf::from(nopcommerce::DEFAULT_PATH),
            nopcommerce_version: nopcommerce::DEFAULT_VERSION.to_string(),
            nopcommerce_url: None,
            nopcommerce_set_db: false,
        }
    }
}

/// Run each requested service restore in flag order.
///
/// `creds` carries pre-supplied credentials for web-app restores (TUI path).
/// Pass `None` from the CLI to fall back to interactive prompts.
pub fn run(
    ctx: &DefenderContext,
    args: &CliArgs,
    creds: Option<&RestoreCredentials>,
) -> Result<()> {
    if args.network {
        ctx.progress("[+] Restoring IP addressing");
        network::run(
            ctx,
            &network::Options {
                iface: args.network_iface.clone(),
                timeout_secs: args.network_timeout,
                from: args.network_from,
                keep_backup_dns: args.network_keep_backup_dns,
            },
        )?;
    }
    if args.sssd_mail {
        ctx.progress("[+] Mail AD integration (SSSD)");
        sssd_mail::run(
            ctx,
            &sssd_mail::Options {
                check_only: args.sssd_mail_check,
                admin: args.sssd_admin.clone(),
                test_user: args.sssd_test_user.clone(),
            },
        )?;
    }
    if args.nopcommerce {
        ctx.progress("[+] nopCommerce");
        let mode = if args.nopcommerce_check {
            nopcommerce::Mode::Check
        } else if args.nopcommerce_reinstall {
            nopcommerce::Mode::Reinstall
        } else {
            nopcommerce::Mode::Repair
        };
        nopcommerce::run(
            ctx,
            &nopcommerce::Options {
                mode,
                path: args.nopcommerce_path.clone(),
                version: args.nopcommerce_version.clone(),
                url: args.nopcommerce_url.clone(),
                set_db: args.nopcommerce_set_db,
            },
        )?;
    }
    if args.ssh {
        ctx.progress("[+] Restoring SSH");
        ssh::run(ctx)?;
    }
    if args.postfix {
        ctx.progress("[+] Restoring Postfix");
        postfix::run(ctx)?;
    }
    if args.dovecot {
        ctx.progress("[+] Restoring Dovecot");
        dovecot::run(ctx)?;
    }
    if args.roundcube {
        ctx.progress("[+] Restoring Roundcube");
        roundcube::run(ctx)?;
    }
    if args.splunk {
        ctx.progress("[+] Restoring Splunk");
        let splunk_creds = creds.and_then(|c| c.splunk.as_ref());
        splunk::run(ctx, args.splunk_url.as_deref(), splunk_creds)?;
    }
    if args.opencart {
        ctx.progress(&format!(
            "[+] Restoring OpenCart at {}",
            args.opencart_path.display()
        ));
        let oc_creds = creds.and_then(|c| c.opencart.as_ref());
        opencart::run(
            ctx,
            &args.opencart_path,
            args.opencart_url.as_deref(),
            oc_creds,
        )?;
    }
    if args.prestashop {
        ctx.progress(&format!(
            "[+] Restoring PrestaShop at {}",
            args.prestashop_path.display()
        ));
        let ps_creds = creds.and_then(|c| c.prestashop.as_ref());
        prestashop::run(
            ctx,
            &args.prestashop_path,
            args.prestashop_url.as_deref(),
            ps_creds,
        )?;
    }
    Ok(())
}
