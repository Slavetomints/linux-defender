//! VyOS router hardening, firewalling, and forensic audit tooling.

use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};

use clap::Args;

use crate::core::{DefenderContext, DefenderError, Result};

/// Embedded VyOS consolidated script.
pub const VYOS_SCRIPT: &str = include_str!("../scripts/VyOS_LockdownAndFirewall.sh");

/// Metadata for a router action available in the Router tab.
pub struct RouterStepDef {
    /// Short identifier passed to execution runner.
    pub id: &'static str,
    /// Display label shown in TUI.
    pub label: &'static str,
    /// One-line description of the step.
    pub description: &'static str,
}

/// All available router operations in display order.
pub const ROUTER_STEPS: &[RouterStepDef] = &[
    RouterStepDef {
        id: "audit",
        label: "Forensic Audit & Baseline",
        description: "12-section non-destructive persistence check & baseline capture",
    },
    RouterStepDef {
        id: "diff",
        label: "Diff Against Baseline",
        description: "Compare current router configuration/state against last baseline",
    },
    RouterStepDef {
        id: "harden",
        label: "Phase 1: Hardening & Password Rotation",
        description: "Rotate vyos password, lock SSH to Workstations (172.17.0.0/24), firewall",
    },
    RouterStepDef {
        id: "console_lockdown",
        label: "Phase 2: Console Lockdown (Nuke SSH)",
        description: "Pull SSH service from vyos, drop port 22, terminate running daemons",
    },
];

/// Default commit-confirm rollback timeout in minutes when none is explicitly specified.
pub const DEFAULT_COMMIT_TIMEOUT_MINUTES: u32 = 5;

/// Progress channel sentinel indicating a router operation completed successfully.
pub const ROUTER_PROGRESS_DONE_OK: &str = "__ROUTER_DONE_OK__";

/// Progress channel sentinel indicating a router operation completed with an error.
pub const ROUTER_PROGRESS_DONE_ERROR: &str = "__ROUTER_DONE_ERROR__";

/// Progress channel sentinel sent the moment VyOS starts its commit-confirm
/// rollback timer, so the TUI countdown starts then and not when the script
/// exits (which can be much later).
pub const ROUTER_PROGRESS_COMMIT_STARTED: &str = "__ROUTER_COMMIT_STARTED__";

/// The script line that marks the start of the commit-confirm timer.
pub fn is_commit_confirm_line(line: &str) -> bool {
    line.contains("applied with commit-confirm")
}

/// A fresh, private (0700) directory for the script when /etc is not
/// usable. A fixed `/tmp/defender/vyos` let any local user pre-create it or
/// plant a symlink and have root run their file.
fn private_work_dir() -> std::io::Result<PathBuf> {
    use std::os::unix::fs::DirBuilderExt;
    let base = std::env::var_os("XDG_RUNTIME_DIR")
        .map(PathBuf::from)
        .filter(|p| p.is_dir())
        .unwrap_or_else(std::env::temp_dir);
    let dir = base.join(format!(
        "linux-defender-vyos-{}-{}",
        nix::unistd::getuid(),
        std::process::id()
    ));
    // create (not create_all): fails if anything already sits there.
    fs::DirBuilder::new().mode(0o700).create(&dir)?;
    Ok(dir)
}

/// Format a remaining duration in seconds as an `mm:ss` countdown string.
///
/// # Examples
/// ```
/// use linux_defender::router::format_countdown;
/// assert_eq!(format_countdown(299), "04:59");
/// assert_eq!(format_countdown(0), "00:00");
/// ```
pub fn format_countdown(seconds: u64) -> String {
    let minutes = seconds / 60;
    let secs = seconds % 60;
    format!("{:02}:{:02}", minutes, secs)
}

/// Check whether a pending confirmation deadline has expired given the current instant.
pub fn is_pending_expired(now: std::time::Instant, deadline: std::time::Instant) -> bool {
    now >= deadline
}

/// Calculate remaining duration before a deadline, returning zero duration if already passed.
pub fn remaining_time(
    now: std::time::Instant,
    deadline: std::time::Instant,
) -> std::time::Duration {
    deadline.saturating_duration_since(now)
}

/// Determine whether a completed router operation should transition into pending-confirmation state.
///
/// Only a successful Phase 1 harden run without `--no-confirm` enters pending confirmation.
pub fn should_enter_pending_state(step_id: &str, no_confirm: bool, success: bool) -> bool {
    step_id == "harden" && !no_confirm && success
}

/// Command-line arguments for router mode.
#[derive(Args, Debug, Default, Clone)]
#[command(arg_required_else_help = true)]
pub struct CliArgs {
    /// Run non-destructive forensic audit and capture baseline
    #[arg(long)]
    pub audit: bool,

    /// Diff current state against previous baseline
    #[arg(long)]
    pub diff: Option<Option<String>>,

    /// Phase 1: Rotate vyos password, harden SSH, apply firewall
    #[arg(long)]
    pub harden: bool,

    /// Phase 2: Pull SSH from vyos (Console-Only Administration)
    #[arg(long)]
    pub console_lockdown: bool,

    /// Confirm and save pending commit-confirm changes
    #[arg(long)]
    pub confirm: bool,

    /// Interactive configuration wizard
    #[arg(long)]
    pub interactive: bool,

    /// CCDC Team number (derives WAN subnet 172.31.{20+T}.2/29)
    #[arg(long)]
    pub team: Option<u8>,

    /// Trusted management subnet (default: 172.17.0.0/24)
    #[arg(long)]
    pub mgmt_subnet: Option<String>,

    /// Target admin username (default: vyos, per CCDC rules)
    #[arg(long)]
    pub user: Option<String>,

    /// New password for vyos (prompted securely if omitted)
    #[arg(long)]
    pub pass: Option<String>,

    /// SSH public key string (e.g. 'AAAAC3NzaC1...')
    #[arg(long)]
    pub ssh_key: Option<String>,

    /// Rollback timer for commit-confirm in minutes (default: 5)
    #[arg(long)]
    pub commit_timeout: Option<u32>,

    /// Bypass commit-confirm rollback (Instant commit; DANGEROUS)
    #[arg(long)]
    pub no_confirm: bool,

    /// Bypass safety checks (e.g. running --console-lockdown over SSH)
    #[arg(long)]
    pub force: bool,

    /// Display commands without applying changes
    #[arg(long)]
    pub dry_run: bool,
}

/// Execute the embedded VyOS script with the given command-line arguments and environment variables.
pub fn run_script(
    ctx: &DefenderContext,
    script_args: &[&str],
    env_vars: &[(&str, &str)],
) -> Result {
    let etc_dir = PathBuf::from("/etc/linux-defender/vyos");
    let target_dir = if nix::unistd::geteuid().is_root() && fs::create_dir_all(&etc_dir).is_ok() {
        let _ = fs::set_permissions(&etc_dir, fs::Permissions::from_mode(0o700));
        etc_dir
    } else {
        private_work_dir().map_err(DefenderError::Io)?
    };

    let script_path = target_dir.join("VyOS_LockdownAndFirewall.sh");
    {
        use std::os::unix::fs::OpenOptionsExt;
        // Replace, never follow: remove whatever is there, then create.
        let _ = fs::remove_file(&script_path);
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o700)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&script_path)
            .map_err(DefenderError::Io)?;
        f.write_all(VYOS_SCRIPT.as_bytes())
            .map_err(DefenderError::Io)?;
    }

    let sanitized_args: Vec<String> = {
        let mut out = Vec::new();
        let mut skip_next = false;
        for arg in script_args {
            if skip_next {
                out.push("******".to_string());
                skip_next = false;
            } else if *arg == "--pass" {
                out.push(arg.to_string());
                skip_next = true;
            } else {
                out.push(arg.to_string());
            }
        }
        out
    };

    ctx.progress(&format!(
        "→ Executing VyOS script with args: {:?}",
        sanitized_args
    ));

    let shell = if std::path::Path::new("/bin/vbash").exists() {
        "/bin/vbash"
    } else {
        "bash"
    };

    let log_file = crate::core::open_private_append(&target_dir.join("last_execution.log"))
        .ok()
        .map(|f| Arc::new(Mutex::new(f)));

    if let Some(ref f) = log_file
        && let Ok(mut file) = f.lock()
    {
        let _ = writeln!(
            file,
            "\n=== [{}] Shell: {} | Args: {:?} ===",
            chrono::Local::now().format("%Y-%m-%d %H:%M:%S"),
            shell,
            sanitized_args
        );
    }

    let mut cmd = Command::new(shell);
    cmd.arg(&script_path).args(script_args);
    for (k, v) in env_vars {
        cmd.env(k, v);
    }
    cmd.stdin(Stdio::null());
    cmd.stdout(Stdio::piped()).stderr(Stdio::piped());

    // On VyOS, ensure the process runs under group 'vyattacfg' so VyOS config APIs succeed
    if let Ok(Some(group)) = nix::unistd::Group::from_name("vyattacfg") {
        use std::os::unix::process::CommandExt;
        cmd.gid(group.gid.as_raw());
    }

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => return Err(DefenderError::Io(e)),
    };

    let log_file_err = log_file.clone();
    let ctx_err = ctx.clone();
    let stderr_handle = child.stderr.take().map(|stderr| {
        std::thread::spawn(move || {
            let reader = BufReader::new(stderr);
            for line in reader.lines().map_while(std::result::Result::ok) {
                ctx_err.progress(&format!("[err] {}", line));
                if let Some(ref f) = log_file_err
                    && let Ok(mut file) = f.lock()
                {
                    let _ = writeln!(file, "[err] {}", line);
                }
            }
        })
    });

    if let Some(stdout) = child.stdout.take() {
        let reader = BufReader::new(stdout);
        for line in reader.lines().map_while(std::result::Result::ok) {
            if is_commit_confirm_line(&line) {
                ctx.progress(ROUTER_PROGRESS_COMMIT_STARTED);
            }
            ctx.progress(&line);
            if let Some(ref f) = log_file
                && let Ok(mut file) = f.lock()
            {
                let _ = writeln!(file, "{}", line);
            }
        }
    }

    if let Some(handle) = stderr_handle {
        let _ = handle.join();
    }

    let status = match child.wait() {
        Ok(s) => s,
        Err(e) => return Err(DefenderError::Io(e)),
    };

    if status.success() {
        ctx.progress("✓ Execution completed successfully.");
        if let Some(ref f) = log_file
            && let Ok(mut file) = f.lock()
        {
            let _ = writeln!(file, "=== Status: SUCCESS ===");
        }
        Ok(())
    } else {
        let code = status.code().unwrap_or(-1);
        ctx.progress(&format!("✗ Execution failed with exit code {}.", code));
        if let Some(ref f) = log_file
            && let Ok(mut file) = f.lock()
        {
            let _ = writeln!(file, "=== Status: FAILED (exit code: {}) ===", code);
        }
        Err(DefenderError::Command(format!(
            "Script failed with exit code {}",
            code
        )))
    }
}

/// Build the list of command-line arguments to pass to the VyOS shell script.
pub fn build_script_args(args: &CliArgs) -> Vec<String> {
    let mut script_args: Vec<String> = Vec::new();

    if args.confirm {
        script_args.push("--confirm".into());
    } else if args.audit {
        script_args.push("--audit".into());
    } else if let Some(ref diff_opt) = args.diff {
        script_args.push("--diff".into());
        if let Some(path) = diff_opt {
            script_args.push(path.clone());
        }
    } else if args.harden {
        script_args.push("--harden".into());
    } else if args.console_lockdown {
        script_args.push("--console-lockdown".into());
    } else if args.interactive {
        script_args.push("--interactive".into());
    }

    if let Some(t) = args.team {
        script_args.push("--team".into());
        script_args.push(t.to_string());
    }
    if let Some(ref m) = args.mgmt_subnet {
        script_args.push("--mgmt-subnet".into());
        script_args.push(m.clone());
    }
    if let Some(ref u) = args.user {
        script_args.push("--user".into());
        script_args.push(u.clone());
    }
    if let Some(ref k) = args.ssh_key {
        script_args.push("--ssh-key".into());
        script_args.push(k.clone());
    }
    if let Some(timeout) = args.commit_timeout {
        script_args.push("--commit-timeout".into());
        script_args.push(timeout.to_string());
    }
    if args.no_confirm {
        script_args.push("--no-confirm".into());
    }
    if args.force {
        script_args.push("--force".into());
    }
    if args.dry_run {
        script_args.push("--dry-run".into());
    }

    script_args
}

/// Run router commands based on CLI flags.
pub fn run(ctx: &DefenderContext, args: &CliArgs) -> Result {
    let script_args = build_script_args(args);
    let mut env_vars: Vec<(&str, &str)> = Vec::new();

    if let Some(ref p) = args.pass {
        env_vars.push(("DEFENDER_ADMIN_PASS", p.as_str()));
    }

    let str_args: Vec<&str> = script_args.iter().map(|s| s.as_str()).collect();
    run_script(ctx, &str_args, &env_vars)
}
