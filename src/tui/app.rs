use std::collections::{HashMap, HashSet};
use std::io::Stdout;
use std::path::PathBuf;
use std::sync::mpsc::{self, Receiver, Sender};
use std::time::{Duration, Instant};

use anyhow::Context;
use crossterm::event::{self, Event, KeyCode, KeyEventKind};
use crossterm::execute;
use crossterm::terminal::{
    EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode,
};
use ratatui::Terminal;
use ratatui::backend::CrosstermBackend;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Clear, List, ListItem, Paragraph};

use chrono::Local;

use crate::core::{BoxType, DefenderContext, Finding, Severity, detect_box_type, execute_action};
use crate::score_check::{ServiceHistory, build_histories, poll_all};
use crate::tui::logs::dashboard::LogDashboard as LogDash;

mod views;

use self::views::JobTab;
use super::confirm::{ConfirmGate, Confirmable};
use super::dashboard::{SessionInfo, poll_auth_events, poll_sessions, render as render_dashboard};
use super::jobs::{JobEvent, JobSlot};
use super::logs::preserve;
use super::text::{sanitize, sanitize_finding};
use super::widgets::{FormField, centered, cursor_list, form, notice_style, output_window, popup};

/// Which pane of the Scan tab currently has keyboard focus.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ScanFocus {
    /// The module checklist on the left.
    Modules,
    /// The findings list on the right.
    Findings,
}

/// How often a module runs in auto-scan mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ScanInterval {
    /// Re-runs every 30 seconds — ephemeral state an attacker can change in real time.
    Continuous,
    /// Re-runs every 5 minutes — filesystem changes that take time to appear.
    Frequent,
    /// Manual only — expensive filesystem walks or rarely-changing config.
    OnDemand,
}

/// Registry of monitoring modules available from the Monitor tab: (id, display label).
const MONITOR_MODULES: &[(&str, &str)] = &[
    ("access_log", "Access log analysis"),
    ("error_log", "Error log analysis"),
    ("auth_log_watch", "Auth log watch (1h)"),
    ("pspy", "Process spy"),
    ("network_watch", "Network snapshot"),
    ("auth_log", "Auth log brute-force analysis"),
    ("deleted_binaries", "Deleted running binaries"),
    ("process_tree", "Process tree anomalies"),
    ("recently_modified", "Recently-modified binaries"),
    ("suspicious_services", "Suspicious service units"),
    ("world_writable", "World-writable paths"),
    ("outbound_connections", "Outbound svc-acct connections"),
    ("fail2ban", "Fail2ban status"),
    ("ai_artifacts", "AI-generated script tells"),
    ("elf_disguise", "ELF/script disguise check"),
    ("perm_anomalies", "Permission/ownership anomalies"),
    ("attacker_tools", "Attacker tool detection"),
    ("c2_detection", "C2/implant detection"),
    ("rootkit_cross_check", "Rootkit PID/port cross-check"),
    ("hidden_pids", "PIDs hidden from /proc"),
    ("keyloggers", "ptrace tracers and key loggers"),
    ("proc_maps", "RWX anonymous memory maps"),
    ("binary_integrity", "Binary integrity baseline"),
    ("git_hooks", "Malicious git hooks"),
    ("webserver_config", "Webserver config audit"),
    ("php_modules", "PHP extension audit"),
    ("apt_sources", "Package source integrity (apt/dnf)"),
    ("bind_mounts", "Bind/overlay mount detection"),
];

/// Backup operations: (id, display label).
const BACKUP_STEPS: &[(&str, &str)] = &[
    ("all", "Full Config Backup"),
    ("mail", "Mail Stack"),
    ("splunk", "Splunk Config"),
    ("users", "User/Group/Shadow DBs"),
    ("ecomm", "E-Commerce Stack"),
];

/// Service restore operations: (id, display label).
const RESTORE_SERVICES: &[(&str, &str)] = &[
    ("network", "IP addressing (auto-reverts)"),
    ("ssh", "OpenSSH server"),
    ("postfix", "Postfix (SMTP)"),
    ("dovecot", "Dovecot (IMAP/POP3)"),
    ("roundcube", "Roundcube (Webmail)"),
    ("splunk", "Splunk"),
    ("opencart", "OpenCart"),
    ("prestashop", "PrestaShop"),
    ("nopcommerce", "nopCommerce (check + repair)"),
];

/// Registry of all scan modules: (id, display label, is_anti_persistence, auto-scan interval).
///
/// Modules that change the system (quarantine files, rewrite crontabs or rc
/// files, stop units) are `OnDemand`: they only run when the operator starts a
/// scan, never from the background auto-scan. See `REMEDIATING_MODULES`.
const SCAN_MODULES: &[(&str, &str, bool, ScanInterval)] = &[
    // ── Anti-persistence ─────────────────────────────────────────────────
    (
        "ssh_keys",
        "SSH authorized_keys",
        true,
        ScanInterval::OnDemand,
    ),
    ("cron", "Cron jobs", true, ScanInterval::OnDemand),
    ("at_jobs", "AT job queue", true, ScanInterval::OnDemand),
    ("users", "User accounts", true, ScanInterval::OnDemand),
    (
        "webshells",
        "Web shells (PHP/ASP/ASPX/Python/Ruby)",
        true,
        ScanInterval::OnDemand,
    ),
    ("suid", "SUID binaries", true, ScanInterval::OnDemand),
    (
        "capabilities",
        "Binary capabilities",
        true,
        ScanInterval::OnDemand,
    ),
    ("systemd", "Systemd services", true, ScanInterval::OnDemand),
    (
        "kernel_modules",
        "Kernel modules",
        true,
        ScanInterval::OnDemand,
    ),
    (
        "ld_preload",
        "LD_PRELOAD hijacking",
        true,
        ScanInterval::OnDemand,
    ),
    (
        "ld_so_conf",
        "Loader search path (ld.so.conf)",
        true,
        ScanInterval::Frequent,
    ),
    (
        "login_hooks",
        "Login hooks (ssh rc, motd, env)",
        true,
        ScanInterval::Frequent,
    ),
    (
        "python_startup",
        "Python startup hooks",
        true,
        ScanInterval::OnDemand,
    ),
    (
        "apt_hooks",
        "apt hooks and signing keys",
        true,
        ScanInterval::Frequent,
    ),
    (
        "immutable",
        "Immutable file flags",
        true,
        ScanInterval::OnDemand,
    ),
    (
        "startup_scripts",
        "Startup scripts + skel",
        true,
        ScanInterval::OnDemand,
    ),
    (
        "rc_local",
        "rc.local / rc.d scripts",
        true,
        ScanInterval::OnDemand,
    ),
    (
        "prompt_command",
        "PROMPT_COMMAND backdoors",
        true,
        ScanInterval::Frequent,
    ),
    ("pam", "PAM configuration", true, ScanInterval::OnDemand),
    (
        "pam_modules",
        "PAM module integrity",
        true,
        ScanInterval::Frequent,
    ),
    ("grub", "GRUB bootloader", true, ScanInterval::OnDemand),
    (
        "initramfs",
        "initramfs integrity",
        true,
        ScanInterval::OnDemand,
    ),
    (
        "logrotate",
        "logrotate scripts",
        true,
        ScanInterval::OnDemand,
    ),
    ("udev", "udev rules", true, ScanInterval::OnDemand),
    (
        "xdg_autostart",
        "XDG autostart entries",
        true,
        ScanInterval::OnDemand,
    ),
    (
        "ssh_config",
        "sshd_config audit",
        true,
        ScanInterval::Frequent,
    ),
    ("sudoers", "sudoers audit", true, ScanInterval::Frequent),
    (
        "cron_system",
        "System cron dirs",
        true,
        ScanInterval::OnDemand,
    ),
    (
        "systemd_timers",
        "Systemd timers",
        true,
        ScanInterval::OnDemand,
    ),
    (
        "shell_aliases",
        "Shell alias backdoors",
        true,
        ScanInterval::OnDemand,
    ),
    ("polkit", "polkit rules audit", true, ScanInterval::OnDemand),
    (
        "mail_intercept",
        "Mail intercept (postfix)",
        true,
        ScanInterval::OnDemand,
    ),
    // ── Monitoring ─────────────────────────────────────────────────────────
    (
        "deleted_binaries",
        "Deleted running binaries",
        false,
        ScanInterval::Continuous,
    ),
    (
        "suspicious_services",
        "Suspicious service units",
        false,
        ScanInterval::OnDemand,
    ),
    (
        "auth_log",
        "Auth log analysis",
        false,
        ScanInterval::Frequent,
    ),
    (
        "process_tree",
        "Process tree anomalies",
        false,
        ScanInterval::Continuous,
    ),
    (
        "recently_modified",
        "Recently-modified binaries",
        false,
        ScanInterval::Frequent,
    ),
    (
        "world_writable",
        "World-writable paths",
        false,
        ScanInterval::Frequent,
    ),
    (
        "outbound_connections",
        "Outbound svc-acct connections",
        false,
        ScanInterval::Continuous,
    ),
    ("fail2ban", "Fail2ban status", false, ScanInterval::Frequent),
    (
        "ai_artifacts",
        "AI-generated script tells",
        false,
        ScanInterval::Frequent,
    ),
    (
        "elf_disguise",
        "ELF/script disguise check",
        false,
        ScanInterval::Frequent,
    ),
    (
        "perm_anomalies",
        "Permission/ownership anomalies",
        false,
        ScanInterval::OnDemand,
    ),
    (
        "attacker_tools",
        "Attacker tool detection",
        false,
        ScanInterval::Frequent,
    ),
    (
        "c2_detection",
        "C2/implant detection",
        false,
        ScanInterval::Continuous,
    ),
    (
        "rootkit_cross_check",
        "Rootkit PID/port cross-check",
        false,
        ScanInterval::Continuous,
    ),
    (
        "hidden_pids",
        "PIDs hidden from /proc",
        false,
        ScanInterval::Frequent,
    ),
    (
        "keyloggers",
        "ptrace tracers and key loggers",
        false,
        ScanInterval::Continuous,
    ),
    (
        "proc_maps",
        "RWX anonymous memory maps",
        false,
        ScanInterval::Frequent,
    ),
    (
        "binary_integrity",
        "Binary integrity baseline",
        false,
        ScanInterval::OnDemand,
    ),
    (
        "git_hooks",
        "Malicious git hooks",
        false,
        ScanInterval::OnDemand,
    ),
    (
        "webserver_config",
        "Webserver config audit",
        false,
        ScanInterval::Frequent,
    ),
    (
        "apt_sources",
        "Package source integrity (apt/dnf)",
        false,
        ScanInterval::Frequent,
    ),
    (
        "bind_mounts",
        "Bind/overlay mount detection",
        false,
        ScanInterval::Continuous,
    ),
    (
        "malicious_binaries",
        "Malicious/modified binaries",
        false,
        ScanInterval::OnDemand,
    ),
    (
        "php_modules",
        "PHP extension audit",
        false,
        ScanInterval::OnDemand,
    ),
];

/// Hardening steps with their IDs and display labels.
const HARDENING_STEPS: &[(&str, &str)] = &[
    ("user_permissions", "User & File Permissions"),
    ("services", "Disable Unnecessary Services"),
    ("programs", "Restrict Dangerous Programs"),
    ("configs", "Deploy Hardened Configs"),
    ("package_integrity", "Verify Critical Packages"),
    ("verify_signed_packages", "Compare Packages With Mirror"),
    ("purge_remote_tools", "Purge Remote-Access Packages"),
    ("remove_snap", "Remove snapd"),
    ("security_upgrade", "Pending Security Updates"),
    ("reset_shell_profiles", "Reset Shell Startup Files"),
    ("purge_schedulers", "Archive & Stop Schedulers"),
    ("block_lpe_modules", "Block Kernel LPE Modules"),
    ("stop_memory_only", "Memory-Only Processes"),
    ("clean_temp", "Clean Temp Directories"),
    ("mounts", "Harden Temp & /proc Mounts"),
    ("kill_sessions", "Other Login Sessions"),
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tab {
    Dashboard,
    Logs,
    Scan,
    Hardening,
    Backups,
    Monitor,
    Tools,
    ServiceRestore,
    Router,
}

impl Tab {
    /// All tabs for non-router boxes (Web, Mail, Splunk, General):
    /// Router tab is omitted, leaving 8 active tabs.
    pub const NON_ROUTER: &'static [Tab] = &[
        Tab::Dashboard,
        Tab::Logs,
        Tab::Scan,
        Tab::Hardening,
        Tab::Backups,
        Tab::Monitor,
        Tab::Tools,
        Tab::ServiceRestore,
    ];

    /// All tabs for Router box type:
    /// Router is placed at tab 2, and Svc Restore is hidden,
    /// keeping all 8 remaining tabs accessible.
    pub const ROUTER: &'static [Tab] = &[
        Tab::Dashboard,
        Tab::Router,
        Tab::Logs,
        Tab::Scan,
        Tab::Hardening,
        Tab::Backups,
        Tab::Monitor,
        Tab::Tools,
    ];

    /// All tabs in default display order — used as a complete list of known tabs.
    pub const ALL: &'static [Tab] = &[
        Tab::Dashboard,
        Tab::Logs,
        Tab::Scan,
        Tab::Hardening,
        Tab::Backups,
        Tab::Monitor,
        Tab::Tools,
        Tab::ServiceRestore,
        Tab::Router,
    ];

    /// Return the slice of tabs displayed for the given box type.
    pub fn for_box_type(box_type: BoxType) -> &'static [Tab] {
        match box_type {
            BoxType::Router => Self::ROUTER,
            _ => Self::NON_ROUTER,
        }
    }

    /// Human-readable name shown in the tab bar.
    pub fn label(self) -> &'static str {
        match self {
            Tab::Dashboard => "Dashboard",
            Tab::Logs => "Logs",
            Tab::Scan => "Scan",
            Tab::Hardening => "Hardening",
            Tab::Backups => "Backups",
            Tab::Monitor => "Monitor",
            Tab::Tools => "Tools",
            Tab::ServiceRestore => "Svc Restore",
            Tab::Router => "Router",
        }
    }

    /// Map a `1`–`9` digit keypress to the corresponding tab for the given box type, or `None` if out of range.
    pub fn from_digit(d: char, box_type: BoxType) -> Option<Tab> {
        let tabs = Self::for_box_type(box_type);
        let idx = d.to_digit(10)?.checked_sub(1)? as usize;
        tabs.get(idx).copied()
    }
}

/// Which service is waiting for credential input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RestoreCredService {
    /// Splunk Enterprise.
    Splunk,
    /// OpenCart web storefront.
    OpenCart,
    /// PrestaShop web storefront.
    PrestaShop,
}

/// Which field is currently focused in the credential dialog.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RestoreCredField {
    /// Field index 0.
    F0,
    /// Field index 1.
    F1,
    /// Field index 2.
    F2,
    /// Field index 3.
    F3,
    /// Field index 4.
    F4,
    /// Field index 5.
    F5,
    /// Field index 6.
    F6,
    /// Field index 7.
    F7,
    /// Field index 8.
    F8,
}

impl RestoreCredField {
    /// Advance to the next field, clamping at the last field for the given service.
    fn next(self, service: RestoreCredService) -> Self {
        let max = match service {
            RestoreCredService::Splunk => 1,
            RestoreCredService::OpenCart => 8,
            RestoreCredService::PrestaShop => 6,
        };
        let idx = (self as usize + 1).min(max);
        Self::from_idx(idx)
    }
    /// Move to the previous field, stopping at F0.
    fn prev(self) -> Self {
        let idx = (self as usize).saturating_sub(1);
        Self::from_idx(idx)
    }
    /// Convert a numeric index to the corresponding variant, clamping at F8.
    fn from_idx(idx: usize) -> Self {
        match idx {
            0 => Self::F0,
            1 => Self::F1,
            2 => Self::F2,
            3 => Self::F3,
            4 => Self::F4,
            5 => Self::F5,
            6 => Self::F6,
            7 => Self::F7,
            _ => Self::F8,
        }
    }
}

/// State for the credential-input modal shown before a web-app restore.
pub(crate) struct RestoreCredDialog {
    /// Which service these credentials are for.
    service: RestoreCredService,
    /// Input buffer for each form field; length is always 9 (unused slots stay empty).
    fields: [String; 9],
    /// Which field currently has keyboard focus.
    focused: RestoreCredField,
}

/// Return `http://<primary-ip>/` using `hostname -I`, falling back to `localhost`.
fn detect_http_base_url() -> String {
    use std::process::Command;
    let out = Command::new("hostname").arg("-I").output().ok();
    if let Some(o) = out {
        let s = String::from_utf8_lossy(&o.stdout);
        if let Some(ip) = s.split_whitespace().next() {
            return format!("http://{ip}/");
        }
    }
    "http://localhost/".into()
}

impl RestoreCredDialog {
    /// Build a new dialog pre-populated with sensible defaults for `service`.
    fn new(service: RestoreCredService) -> Self {
        // Fields are indexed 0..=8 and must match field_label() and into_credentials() exactly.
        let fields = match service {
            RestoreCredService::Splunk => [
                "admin".into(), // 0  Admin Username
                String::new(),  // 1  Admin Password
                String::new(),  // 2  (unused)
                String::new(),  // 3  (unused)
                String::new(),  // 4  (unused)
                String::new(),  // 5  (unused)
                String::new(),  // 6  (unused)
                String::new(),  // 7  (unused)
                String::new(),  // 8  (unused)
            ],
            RestoreCredService::OpenCart => [
                "localhost".into(),         // 0  DB Hostname
                "root".into(),              // 1  DB Username
                String::new(),              // 2  DB Password
                "opencart".into(),          // 3  DB Name
                "3306".into(),              // 4  DB Port
                detect_http_base_url(),     // 5  HTTP base URL
                "admin".into(),             // 6  Admin Username
                String::new(),              // 7  Admin Password
                "admin@example.com".into(), // 8  Admin Email
            ],
            RestoreCredService::PrestaShop => [
                "localhost".into(),         // 0  Shop Domain
                "localhost".into(),         // 1  DB Server
                "prestashop".into(),        // 2  DB Name
                "root".into(),              // 3  DB Username
                String::new(),              // 4  DB Password
                "admin@example.com".into(), // 5  Admin Email
                String::new(),              // 6  Admin Password
                String::new(),              // 7  (unused)
                String::new(),              // 8  (unused)
            ],
        };
        Self {
            service,
            fields,
            focused: RestoreCredField::F0,
        }
    }

    /// Labels for each field depending on the service.
    fn field_label(&self, idx: usize) -> &'static str {
        match self.service {
            RestoreCredService::Splunk => match idx {
                0 => "Admin Username",
                1 => "Admin Password",
                _ => "",
            },
            RestoreCredService::OpenCart => match idx {
                0 => "DB Hostname",
                1 => "DB Username",
                2 => "DB Password",
                3 => "DB Name",
                4 => "DB Port",
                5 => "HTTP base URL",
                6 => "Admin Username",
                7 => "Admin Password",
                8 => "Admin Email",
                _ => "",
            },
            RestoreCredService::PrestaShop => match idx {
                0 => "Shop Domain (no http://)",
                1 => "DB Server",
                2 => "DB Name",
                3 => "DB Username",
                4 => "DB Password",
                5 => "Admin Email",
                6 => "Admin Password",
                _ => "",
            },
        }
    }

    /// Number of active fields for this service (unused trailing slots are hidden).
    fn field_count(&self) -> usize {
        match self.service {
            RestoreCredService::Splunk => 2,
            RestoreCredService::OpenCart => 9,
            RestoreCredService::PrestaShop => 7,
        }
    }

    /// Consume the dialog and return typed credentials ready for the restore thread.
    fn into_credentials(self) -> crate::service_restore::RestoreCredentials {
        let [f0, f1, f2, f3, f4, f5, f6, f7, f8] = self.fields;
        match self.service {
            RestoreCredService::Splunk => crate::service_restore::RestoreCredentials {
                splunk: Some(crate::service_restore::splunk::SplunkCredentials {
                    admin_user: f0,
                    admin_pass: f1,
                }),
                opencart: None,
                prestashop: None,
            },
            RestoreCredService::OpenCart => crate::service_restore::RestoreCredentials {
                splunk: None,
                opencart: Some(crate::service_restore::opencart::OpenCartCredentials {
                    db_host: f0,
                    db_user: f1,
                    db_pass: f2,
                    db_name: f3,
                    db_port: f4,
                    http_server: f5,
                    admin_user: f6,
                    admin_pass: f7,
                    admin_email: f8,
                }),
                prestashop: None,
            },
            RestoreCredService::PrestaShop => crate::service_restore::RestoreCredentials {
                splunk: None,
                opencart: None,
                prestashop: Some(crate::service_restore::prestashop::PrestaShopCredentials {
                    domain: f0,
                    db_server: f1,
                    db_name: f2,
                    db_user: f3,
                    db_pass: f4,
                    admin_email: f5,
                    admin_pass: f6,
                }),
            },
        }
    }
}

/// What one background poll of services, sessions and the auth log found.
struct PollResult {
    /// Service histories with this poll's results appended.
    services: Vec<ServiceHistory>,
    /// Current logged-in sessions.
    sessions: Vec<SessionInfo>,
    /// Latest relevant auth log lines.
    auth_events: Vec<String>,
}

/// Which router phase the configuration dialog is prompting for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RouterDialogStep {
    /// Phase 1 hardening: rotate admin password, harden SSH, apply control plane firewall.
    Harden,
    /// Phase 2 console lockdown: disable SSH entirely and terminate active sessions.
    ConsoleLockdown,
}

/// Modal configuration dialog for Router Phase 1 & Phase 2 operations.
pub(crate) struct RouterConfigDialog {
    /// Active router operation step being configured.
    step: RouterDialogStep,
    /// Input field string values.
    fields: [String; 4],
    /// Index of the currently focused input field.
    focused: usize,
}

impl RouterConfigDialog {
    /// Create a new modal configuration dialog for the given step with sensible defaults.
    fn new(step: RouterDialogStep) -> Self {
        let fields = match step {
            RouterDialogStep::Harden => {
                let team_str =
                    crate::core::topology::team_from_addrs(&crate::core::netconfig::live_addrs())
                        .map(|t| t.to_string())
                        .unwrap_or_default();
                [
                    team_str,
                    String::new(),
                    "172.17.0.0/24".into(),
                    String::new(),
                ]
            }
            RouterDialogStep::ConsoleLockdown => {
                [String::new(), "no".into(), String::new(), String::new()]
            }
        };
        Self {
            step,
            fields,
            focused: 0,
        }
    }

    /// Return the number of input fields used by the current dialog step.
    fn field_count(&self) -> usize {
        match self.step {
            RouterDialogStep::Harden => 4,
            RouterDialogStep::ConsoleLockdown => 2,
        }
    }

    /// Return the display label for an input field at `idx`.
    fn field_label(&self, idx: usize) -> &'static str {
        match self.step {
            RouterDialogStep::Harden => match idx {
                0 => "CCDC Team Number [1-20]",
                1 => "New 'vyos' Admin Password",
                2 => "Management Subnet (wkst)",
                3 => "SSH Public Key (optional)",
                _ => "",
            },
            RouterDialogStep::ConsoleLockdown => match idx {
                0 => "New 'vyos' Console Password",
                1 => "Force Override Active SSH Check? (yes/no)",
                _ => "",
            },
        }
    }

    /// Convert dialog form inputs into a step identifier and CLI arguments.
    fn into_cli_args(self) -> (&'static str, crate::router::CliArgs) {
        match self.step {
            RouterDialogStep::Harden => {
                let team: Option<u8> = self.fields[0].trim().parse().ok();
                let pass = self.fields[1].clone();
                let mgmt = if self.fields[2].trim().is_empty() {
                    "172.17.0.0/24".to_string()
                } else {
                    self.fields[2].trim().to_string()
                };
                let ssh_key = if self.fields[3].trim().is_empty() {
                    None
                } else {
                    Some(self.fields[3].trim().to_string())
                };
                (
                    "harden",
                    crate::router::CliArgs {
                        harden: true,
                        team,
                        pass: Some(pass),
                        mgmt_subnet: Some(mgmt),
                        ssh_key,
                        ..Default::default()
                    },
                )
            }
            RouterDialogStep::ConsoleLockdown => {
                let pass = self.fields[0].clone();
                let force = self.fields[1].trim().eq_ignore_ascii_case("yes");
                (
                    "console_lockdown",
                    crate::router::CliArgs {
                        console_lockdown: true,
                        pass: Some(pass),
                        force,
                        ..Default::default()
                    },
                )
            }
        }
    }
}

pub struct App {
    pub box_type: BoxType,
    pub tab: Tab,
    /// Hardening tab: cursor, output and job.
    pub(crate) hardening: JobTab,
    /// Monitor tab: cursor, output and job.
    pub(crate) monitor: JobTab,
    /// Backups tab: cursor, output and job.
    pub(crate) backups: JobTab,
    /// Service Restore tab: cursor, output and job.
    pub(crate) restore: JobTab,
    /// Router tab: cursor, output and job.
    pub(crate) router: JobTab,
    pub findings: Vec<Finding>,
    /// Index into `findings` by [`Finding::identity`], so a re-scan updates
    /// a finding instead of adding a copy.
    finding_index: HashMap<FindingKey, usize>,
    /// Diagnostic `ctx.log_msg` lines from scan workers, capped.
    pub scan_log: std::collections::VecDeque<String>,
    /// Scored-service check histories (latency, uptime %, last result).
    pub services: Vec<ServiceHistory>,
    pub log_dashboard: LogDash,
    pub finding_tx: Sender<Finding>,
    pub finding_rx: Receiver<Finding>,
    pub last_service_check: Instant,
    /// Results of the in-flight background poll, if one is running.
    poll_rx: Option<Receiver<PollResult>>,
    // Scan tab state
    /// The manual scan; each output line is the module now running.
    pub(crate) scan_job: JobSlot<()>,
    pub scan_progress: String,
    pub scan_selected: Vec<bool>,
    pub scan_cursor: usize,
    /// Which pane in the Scan tab currently has keyboard focus.
    pub(crate) scan_focus: ScanFocus,
    pub findings_cursor: usize,
    pub show_finding_detail: bool,
    pub action_feedback: Option<String>,
    /// Generated nftables config from nftbuild (not yet applied).
    pub nft_config: Option<String>,
    /// The one confirmation step for destructive keys (q while busy, x, nftbuild r, S).
    confirm: ConfirmGate,
    /// Status message shown in the Tools tab during downloads.
    pub download_status: Option<String>,
    /// Tool download; the result is the status line (Ok or Err).
    pub(crate) download_job: JobSlot<String>,
    /// nftbuild apply; Ok carries (ruleset now loaded, if it was kept; summary).
    pub(crate) nftbuild_job: JobSlot<(Option<String>, String)>,
    /// A finding's action run with `x`; Ok carries the result message.
    pub(crate) action_job: JobSlot<String>,
    /// Identity of the finding `action_job` acts on, to mark it resolved.
    action_target: Option<FindingKey>,
    /// Flat cursor in the Tools tab (binaries first, then wizards).
    pub tools_cursor: usize,
    /// Currently open TUI wizard overlay, if any.
    pub active_wizard: Option<crate::wizards::ActiveWizard>,
    /// Currently logged-in sessions, polled every 5s.
    pub sessions: Vec<SessionInfo>,
    /// Recent auth log events, polled every 5s.
    pub auth_events: Vec<String>,
    /// Whether auto-scan (continuous + frequent) is running in the background.
    pub auto_scan_enabled: bool,
    /// When each module was last auto-scanned.
    pub auto_scan_last_run: HashMap<&'static str, Instant>,
    /// Module IDs currently being scanned in a background auto-scan thread.
    pub auto_scan_running: HashSet<&'static str>,
    /// Channel used by background auto-scan threads to signal completion.
    auto_scan_done_tx: Sender<&'static str>,
    /// Receiver end of the auto-scan completion channel.
    auto_scan_done_rx: Receiver<&'static str>,
    /// Automatically restart scored services that go down.
    pub watchdog_enabled: bool,
    /// Consecutive restart attempts per service since it was last seen up.
    pub watchdog_restart_count: HashMap<&'static str, u32>,
    /// When each service was last restarted by the watchdog.
    watchdog_last_restart: HashMap<&'static str, Instant>,
    /// Usernames that are permitted to be logged in (not flagged in Sessions pane).
    pub authorized_users: Vec<String>,
    /// True while the "add authorized user" text-input overlay is showing.
    pub user_input_active: bool,
    /// Buffer for the in-progress username being typed.
    pub user_input_buf: String,
    // ── Hardening tab state ──────────────────────────────────────────────────
    // ── Monitor tab state ────────────────────────────────────────────────────
    // ── Backups tab state ────────────────────────────────────────────────────
    // ── Service Restore tab state ────────────────────────────────────────────
    /// True if at least one backup directory exists under the known backup roots.
    pub baseline_present: bool,
    /// Credential input dialog shown before OpenCart / PrestaShop restore.
    restore_cred_dialog: Option<RestoreCredDialog>,
    // ── Router tab state ─────────────────────────────────────────────────────
    /// Modal dialog for collecting Phase 1/2 router credentials.
    pub(crate) router_config_dialog: Option<RouterConfigDialog>,
    /// Active pending commit-confirm state on the router, if any.
    pub(crate) router_pending_confirm: Option<RouterPendingConfirm>,
    /// When the armed network revert fires, while a `--network` restore
    /// waits for keep or revert.
    pub(crate) net_revert_deadline: Option<Instant>,
    /// Step ID of the currently active router background run.
    pub(crate) router_active_step: Option<&'static str>,
    /// CliArgs of the currently active router background run.
    pub(crate) router_active_args: Option<crate::router::CliArgs>,
    /// When the active router run started (fallback countdown anchor).
    router_started_at: Option<Instant>,
    /// When VyOS reported starting its commit-confirm timer.
    router_commit_at: Option<Instant>,
}

/// State for tracking a pending VyOS commit-confirm rollback window.
#[derive(Debug, Clone)]
pub(crate) struct RouterPendingConfirm {
    /// Instant when the commit-confirm will automatically roll back if not confirmed.
    pub(crate) deadline: Instant,
    /// Whether the confirmation modal dialog is currently visible.
    pub(crate) modal_open: bool,
}

impl App {
    /// Construct a new [`App`] with the given box type and channel endpoints.
    fn new(
        box_type: BoxType,
        log_dashboard: LogDash,
        finding_tx: Sender<Finding>,
        finding_rx: Receiver<Finding>,
        nft_config: Option<String>,
    ) -> Self {
        if box_type == BoxType::Mail {
            crate::score_check::ensure_mail_test_account();
        }
        let services = build_histories(&box_type.live_checks());
        let (auto_scan_done_tx, auto_scan_done_rx) = mpsc::channel::<&'static str>();
        // Modules that change the system start unticked: one `s` must never
        // wipe every authorized_keys file or crontab. Tick them on purpose.
        let scan_selected = default_scan_selection();
        let authorized_users = vec!["root".to_string()];
        let sessions = poll_sessions(&authorized_users);
        Self {
            box_type,
            tab: Tab::Dashboard,
            hardening: JobTab::default(),
            monitor: JobTab::default(),
            backups: JobTab::default(),
            restore: JobTab::default(),
            router: JobTab::default(),
            findings: Vec::new(),
            finding_index: HashMap::new(),
            scan_log: std::collections::VecDeque::new(),
            services,
            log_dashboard,
            finding_tx,
            finding_rx,
            last_service_check: Instant::now(),
            poll_rx: None,
            scan_job: JobSlot::default(),
            scan_progress: String::new(),
            scan_selected,
            scan_cursor: 0,
            scan_focus: ScanFocus::Modules,
            findings_cursor: 0,
            show_finding_detail: false,
            action_feedback: None,
            nft_config,
            confirm: ConfirmGate::default(),
            download_status: None,
            download_job: JobSlot::default(),
            nftbuild_job: JobSlot::default(),
            action_job: JobSlot::default(),
            action_target: None,
            tools_cursor: 0,
            active_wizard: None,
            sessions,
            auth_events: poll_auth_events(),
            auto_scan_enabled: false,
            auto_scan_last_run: HashMap::new(),
            auto_scan_running: HashSet::new(),
            auto_scan_done_tx,
            auto_scan_done_rx,
            watchdog_enabled: false,
            watchdog_restart_count: HashMap::new(),
            watchdog_last_restart: HashMap::new(),
            authorized_users,
            user_input_active: false,
            user_input_buf: String::new(),
            baseline_present: Self::detect_baseline(),
            restore_cred_dialog: None,
            router_config_dialog: None,
            router_pending_confirm: None,
            net_revert_deadline: None,
            router_active_step: None,
            router_active_args: None,
            router_started_at: None,
            router_commit_at: None,
        }
    }

    /// Return the slice of active tabs for this app instance based on its box type.
    pub fn tabs(&self) -> &'static [Tab] {
        Tab::for_box_type(self.box_type)
    }

    /// Return true if any backup directory exists under the known roots.
    fn detect_baseline() -> bool {
        let roots = ["/root/baseline", "/etc/linux-defender/baseline"];
        for root in &roots {
            if std::path::Path::new(root).exists() {
                return true;
            }
        }
        // also check for any ccdc-b@ckup-* directory under /etc
        if let Ok(entries) = std::fs::read_dir("/etc") {
            for entry in entries.flatten() {
                let name = entry.file_name();
                if name.to_string_lossy().starts_with("ccdc-b") {
                    return true;
                }
            }
        }
        false
    }

    /// Findings visible in the Scan tab -- excludes diagnostic "log" module entries from ctx.log_msg().
    fn display_findings(&self) -> Vec<&Finding> {
        self.findings.iter().filter(|f| f.module != "log").collect()
    }

    /// Add a finding, or update the existing copy of it.
    ///
    /// Diagnostic "log" lines go to [`App::scan_log`] (capped), not the
    /// findings list. A repeat of a known finding bumps its count and time;
    /// if it had been resolved it is reopened, since it came back.
    fn add_finding(&mut self, f: Finding) {
        merge_finding(
            &mut self.findings,
            &mut self.finding_index,
            &mut self.scan_log,
            f,
        );
    }

    /// Forget every finding (a fresh manual scan).
    fn clear_findings(&mut self) {
        self.findings.clear();
        self.finding_index.clear();
    }

    /// Process all pending channel messages and trigger periodic service/session polling.
    /// Returns true if anything the screen shows may have changed.
    fn tick(&mut self) -> bool {
        let mut changed = false;
        while let Ok(f) = self.finding_rx.try_recv() {
            self.add_finding(f);
            changed = true;
        }
        let display_len = self.findings.iter().filter(|f| f.module != "log").count();
        if display_len > 0 && self.findings_cursor >= display_len {
            self.findings_cursor = display_len - 1;
        } else if display_len == 0 {
            self.findings_cursor = 0;
        }
        for pane in &mut self.log_dashboard.panes {
            changed |= pane.drain();
        }
        changed |= self.drain_jobs();
        if self
            .net_revert_deadline
            .is_some_and(|d| Instant::now() >= d)
        {
            self.net_revert_deadline = None;
            self.restore
                .push("✗ Not kept in time: systemd reverted the network change.");
            changed = true;
        }
        if let Some(ref pending) = self.router_pending_confirm
            && crate::router::is_pending_expired(Instant::now(), pending.deadline)
        {
            self.router_pending_confirm = None;
            changed = true;
            self.router.push(
                "✗ Commit-confirm deadline expired! VyOS has rolled back the changes. Phase 1 must be run again."
                    .to_string(),
            );
        }
        // Drain completed auto-scan threads.
        while let Ok(id) = self.auto_scan_done_rx.try_recv() {
            self.auto_scan_running.remove(id);
            changed = true;
        }
        if self.auto_scan_enabled {
            self.tick_auto_scan();
        }
        // Service checks block for seconds when services are down, which is
        // exactly when the operator needs the UI. They run on a background
        // thread; the UI applies the results when they arrive.
        if let Some(rx) = &self.poll_rx {
            match rx.try_recv() {
                Ok(result) => {
                    self.poll_rx = None;
                    self.services = result.services;
                    self.sessions = result.sessions;
                    self.auth_events = result.auth_events;
                    self.run_watchdog();
                    changed = true;
                }
                Err(mpsc::TryRecvError::Empty) => {}
                Err(mpsc::TryRecvError::Disconnected) => self.poll_rx = None,
            }
        } else if self.last_service_check.elapsed() >= Duration::from_secs(5) {
            self.last_service_check = Instant::now();
            let mut services = self.services.clone();
            let authorized = self.authorized_users.clone();
            let (tx, rx) = mpsc::channel();
            self.poll_rx = Some(rx);
            std::thread::spawn(move || {
                poll_all(&mut services);
                let _ = tx.send(PollResult {
                    services,
                    sessions: poll_sessions(&authorized),
                    auth_events: poll_auth_events(),
                });
            });
        }
        changed
    }

    /// Apply what every background job reported since the last tick.
    /// Returns true if any job reported anything.
    fn drain_jobs(&mut self) -> bool {
        let mut changed = false;
        let events = self.scan_job.poll();
        changed |= !events.is_empty();
        for ev in events {
            match ev {
                JobEvent::Line(id) => self.scan_progress = id,
                JobEvent::Finding(f) => self.add_finding(f),
                JobEvent::Done(result) => {
                    self.scan_progress.clear();
                    if let Err(e) = result {
                        self.action_feedback = Some(format!("Scan stopped: {e}"));
                    }
                }
            }
        }
        let events = self.hardening.job.poll();
        changed |= !events.is_empty();
        for ev in events {
            match ev {
                JobEvent::Line(p) => self.hardening.push(format!("Running: {p}…")),
                JobEvent::Finding(f) => {
                    self.hardening.push(sanitize(&format!(
                        "[{}] {} — {}",
                        f.severity.label().trim(),
                        f.module,
                        f.summary
                    )));
                    // Findings the operator can act on (a service offered for
                    // disabling) also go to the Scan findings list, where `x` works.
                    if f.actions.iter().any(|a| a.changes_system()) {
                        self.add_finding(f);
                    }
                }
                JobEvent::Done(Ok(())) => self.hardening.push("Done.".to_string()),
                JobEvent::Done(Err(e)) => self.hardening.push(format!("ERROR: {e}")),
            }
        }
        let events = self.monitor.job.poll();
        changed |= !events.is_empty();
        for ev in events {
            match ev {
                JobEvent::Line(l) => self.monitor.push(l),
                // `ctx.log_msg` output is this run's output: show it here,
                // not in the Scan tab's hidden log.
                JobEvent::Finding(f) if f.module == "log" => {
                    self.monitor.push(sanitize(&f.summary));
                }
                JobEvent::Finding(f) => {
                    self.monitor.push(sanitize(&format!(
                        "[{}] {}",
                        f.severity.label().trim(),
                        f.summary
                    )));
                    self.add_finding(f);
                }
                JobEvent::Done(Ok(())) => {}
                JobEvent::Done(Err(e)) => self.monitor.push(format!("Error: {e}")),
            }
        }
        let events = self.backups.job.poll();
        changed |= !events.is_empty();
        for ev in events {
            match ev {
                JobEvent::Line(l) => self.backups.push(l),
                JobEvent::Finding(f) => self.add_finding(f),
                JobEvent::Done(result) => {
                    if let Err(e) = result {
                        self.backups.push(format!("✗ Error: {e}"));
                    }
                    // Look again rather than assume: a failed backup, or one
                    // for a stack this box doesn't run, leaves no baseline.
                    self.baseline_present = Self::detect_baseline();
                }
            }
        }
        let events = self.restore.job.poll();
        changed |= !events.is_empty();
        for ev in events {
            match ev {
                JobEvent::Line(l) => {
                    // The network restore arms a systemd auto-revert and
                    // reports its timeout; [k] keeps the change, [r] reverts.
                    if let Some(secs) = l
                        .strip_prefix(crate::service_restore::network::ARMED_SENTINEL)
                        .and_then(|s| s.trim().parse::<u64>().ok())
                    {
                        self.net_revert_deadline = Some(Instant::now() + Duration::from_secs(secs));
                        self.restore.push(format!(
                            "Network change applied. [k] keeps it, [r] reverts now; it reverts on its own in {secs}s."
                        ));
                    } else {
                        self.restore.push(l);
                    }
                }
                JobEvent::Finding(f) => self.add_finding(f),
                JobEvent::Done(Ok(())) => {}
                JobEvent::Done(Err(e)) => self.restore.push(format!("✗ Error: {e}")),
            }
        }
        let events = self.router.job.poll();
        changed |= !events.is_empty();
        for ev in events {
            match ev {
                JobEvent::Line(l) if l == crate::router::ROUTER_PROGRESS_COMMIT_STARTED => {
                    self.router_commit_at = Some(Instant::now());
                }
                JobEvent::Line(l) => self.router.push(l),
                JobEvent::Finding(f) => self.add_finding(f),
                JobEvent::Done(result) => {
                    if let Err(e) = &result {
                        self.router.push(format!("ERROR: {e}"));
                    }
                    self.handle_router_completion(result.is_ok());
                }
            }
        }
        let events = self.download_job.poll();
        changed |= !events.is_empty();
        for ev in events {
            if let JobEvent::Done(Ok(msg) | Err(msg)) = ev {
                self.download_status = Some(msg);
            }
        }
        let events = self.nftbuild_job.poll();
        changed |= !events.is_empty();
        for ev in events {
            match ev {
                JobEvent::Done(Ok((config, summary))) => {
                    // Only a ruleset that stayed loaded is shown as active;
                    // after a rollback the previous one is live again.
                    if let Some(config) = config {
                        self.nft_config = Some(config);
                    }
                    self.action_feedback = Some(sanitize(&summary));
                }
                JobEvent::Done(Err(e)) => {
                    self.action_feedback = Some(sanitize(&format!("nftbuild failed: {e}")));
                }
                JobEvent::Line(_) | JobEvent::Finding(_) => {}
            }
        }
        let events = self.action_job.poll();
        changed |= !events.is_empty();
        for ev in events {
            match ev {
                JobEvent::Done(Ok(msg)) => {
                    self.action_feedback = Some(sanitize(&format!("Done: {msg}")));
                    if let Some(key) = self.action_target.take()
                        && let Some(&i) = self.finding_index.get(&key)
                        && let Some(f) = self.findings.get_mut(i)
                    {
                        f.resolved = true;
                    }
                }
                JobEvent::Done(Err(e)) => {
                    self.action_target = None;
                    self.action_feedback = Some(sanitize(&format!("Failed: {e}")));
                }
                JobEvent::Line(_) | JobEvent::Finding(_) => {}
            }
        }
        changed
    }

    /// Restart scored services that the latest poll found down (at most three
    /// attempts each), when the watchdog is enabled.
    fn run_watchdog(&mut self) {
        if !self.watchdog_enabled {
            return;
        }
        let now = Instant::now();
        let mut actions = Vec::new();
        for h in &self.services {
            let name = h.check.name;
            let decision = watchdog_decision(
                h.is_up(),
                self.watchdog_restart_count.get(name).copied().unwrap_or(0),
                self.watchdog_last_restart.get(name).map(|t| now - *t),
            );
            actions.push((name, decision, h.check.clone()));
        }
        for (name, decision, check) in actions {
            match decision {
                WatchdogDecision::Reset => {
                    self.watchdog_restart_count.remove(name);
                }
                WatchdogDecision::Wait => {}
                WatchdogDecision::GiveUp => {
                    // Bump past the limit so this is reported once.
                    self.watchdog_restart_count
                        .insert(name, WATCHDOG_MAX_ATTEMPTS + 1);
                    self.action_feedback = Some(format!(
                        "Watchdog: {} still down after {} restarts — fix it by hand",
                        name, WATCHDOG_MAX_ATTEMPTS
                    ));
                }
                WatchdogDecision::Restart => {
                    *self.watchdog_restart_count.entry(name).or_insert(0) += 1;
                    self.watchdog_last_restart.insert(name, now);
                    // `name` is a display label; restart the systemd unit(s)
                    // that actually provide the service.
                    self.action_feedback = Some(format!(
                        "Watchdog: {} is down — restarting {}…",
                        name,
                        check.units.join("/")
                    ));
                    std::thread::spawn(move || {
                        let _ = crate::score_check::restart_service_units(&check);
                    });
                }
            }
        }
    }

    /// Spawn background threads for any auto-scan module that is now due.
    fn tick_auto_scan(&mut self) {
        for (id, _, is_ap, interval) in SCAN_MODULES {
            let threshold = match interval {
                ScanInterval::Continuous => Duration::from_secs(30),
                ScanInterval::Frequent => Duration::from_secs(300),
                ScanInterval::OnDemand => continue,
            };
            if REMEDIATING_MODULES.contains(id) {
                continue;
            }
            if self.auto_scan_running.contains(id) {
                continue;
            }
            let due = self
                .auto_scan_last_run
                .get(id)
                .map(|t| t.elapsed() >= threshold)
                .unwrap_or(true);
            if !due {
                continue;
            }
            self.auto_scan_last_run.insert(id, Instant::now());
            self.auto_scan_running.insert(id);

            let finding_tx = self.finding_tx.clone();
            let done_tx = self.auto_scan_done_tx.clone();
            let id_str: &'static str = id;
            let is_ap = *is_ap;

            std::thread::spawn(move || {
                let report = crate::core::log_path("autoscan.log");
                let mut ctx = DefenderContext::new(report, false);
                ctx.finding_tx = Some(finding_tx);
                let (progress_sink_tx, progress_sink_rx) = mpsc::channel::<String>();
                std::thread::spawn(move || while progress_sink_rx.recv().is_ok() {});
                ctx.progress_tx = Some(progress_sink_tx);
                run_scan_module(id_str, is_ap, &ctx);
                let _ = done_tx.send(id_str);
            });
        }
    }

    /// Spawn a background thread that runs every selected scan module in sequence.
    fn start_scan(&mut self) {
        if self.scan_job.is_running() {
            return;
        }

        let selected: Vec<(&'static str, bool)> = SCAN_MODULES
            .iter()
            .enumerate()
            .filter(|(i, _)| self.scan_selected[*i])
            .map(|(_, (id, _, is_ap, _))| (*id, *is_ap))
            .collect();

        if selected.is_empty() {
            return;
        }

        self.clear_findings();
        self.findings_cursor = 0;
        self.show_finding_detail = false;
        self.action_feedback = None;

        self.scan_job.start("scan", move |io| {
            let report = crate::core::log_path("scan.log");
            let mut ctx = DefenderContext::new(report, false);
            ctx.finding_tx = Some(io.findings.clone());
            let (progress_sink_tx, progress_sink_rx) = mpsc::channel::<String>();
            std::thread::spawn(move || while progress_sink_rx.recv().is_ok() {});
            ctx.progress_tx = Some(progress_sink_tx);

            for (id, is_ap) in selected {
                io.line(id);
                run_scan_module(id, is_ap, &ctx);
            }
            Ok(())
        });
    }

    /// Spawn a background thread to run the selected hardening step.
    fn start_hardening(&mut self, step_id: &'static str) {
        if self.hardening.job.is_running() {
            return;
        }
        self.hardening.begin();

        let box_type = self.box_type;

        self.hardening.job.start("hardening", move |io| {
            let report = crate::core::log_path("hardening.log");
            let mut ctx = DefenderContext::new(report, false)
                .with_progress(io.lines.clone())
                .with_box_type(box_type);
            ctx.finding_tx = Some(io.findings.clone());

            let args = crate::system_hardening::CliArgs {
                user_permissions: step_id == "user_permissions",
                services: step_id == "services",
                programs: step_id == "programs",
                configs: step_id == "configs",
                package_integrity: step_id == "package_integrity",
                verify_signed_packages: step_id == "verify_signed_packages",
                purge_remote_tools: step_id == "purge_remote_tools",
                remove_snap: step_id == "remove_snap",
                security_upgrade: step_id == "security_upgrade",
                reset_shell_profiles: step_id == "reset_shell_profiles",
                change_passwords: false,
                purge_schedulers: step_id == "purge_schedulers",
                block_lpe_modules: step_id == "block_lpe_modules",
                stop_memory_only: step_id == "stop_memory_only",
                clean_temp: step_id == "clean_temp",
                mounts: step_id == "mounts",
                kill_sessions: step_id == "kill_sessions",
                install_tools: false,
            };

            io.line(step_id);
            crate::system_hardening::run(&ctx, &args).map_err(|e| e.to_string())
        });
    }

    /// Spawn a background thread to run a single monitoring module.
    fn start_monitor(&mut self, module_id: &'static str) {
        if self.monitor.job.is_running() {
            return;
        }
        self.monitor.begin();

        self.monitor.job.start("monitor", move |io| {
            io.line(format!("Running {module_id}…"));
            let report = crate::core::log_path("monitor.log");
            let mut ctx = DefenderContext::new(report, false).with_progress(io.lines.clone());
            ctx.finding_tx = Some(io.findings.clone());
            crate::monitoring::run_module(module_id, &ctx).map_err(|e| e.to_string())?;
            io.line(format!("Done: {module_id}"));
            Ok(())
        });
    }

    /// Spawn a background thread to run the selected backup operation.
    fn start_backup(&mut self, step_id: &'static str) {
        if self.backups.job.is_running() {
            return;
        }
        self.backups.begin();

        let label = BACKUP_STEPS
            .iter()
            .find(|(id, _)| *id == step_id)
            .map(|(_, l)| *l)
            .unwrap_or(step_id);

        self.backups.job.start("backup", move |io| {
            io.line(format!("Starting: {label}…"));
            let report = crate::core::log_path("backup.log");
            let ctx = DefenderContext::new(report, false).with_progress(io.lines.clone());
            let mut args = crate::backups::CliArgs {
                all: false,
                compare_hashes: false,
                custom: None,
                ecomm: false,
                mail: false,
                restore: false,
                splunk: false,
                users: false,
                save_location: None,
            };
            match step_id {
                "all" => args.all = true,
                "mail" => args.mail = true,
                "splunk" => args.splunk = true,
                "users" => args.users = true,
                "ecomm" => args.ecomm = true,
                _ => {}
            }
            crate::backups::run(&ctx, &args).map_err(|e| e.to_string())?;
            io.line(format!("✓ {label} complete"));
            Ok(())
        });
    }

    /// Spawn a background thread to restore a selected service.
    fn start_restore(
        &mut self,
        service_id: &'static str,
        creds: Option<crate::service_restore::RestoreCredentials>,
    ) {
        if self.restore.job.is_running() {
            return;
        }
        self.restore.begin();

        let label = RESTORE_SERVICES
            .iter()
            .find(|(id, _)| *id == service_id)
            .map(|(_, l)| *l)
            .unwrap_or(service_id);

        self.restore.job.start("restore", move |io| {
            io.line(format!("Restoring: {label}…"));
            let report = crate::core::log_path("restore.log");
            let ctx = DefenderContext::new(report, false).with_progress(io.lines.clone());
            let mut args = crate::service_restore::CliArgs::default();
            match service_id {
                "network" => args.network = true,
                "nopcommerce" => args.nopcommerce = true,
                "ssh" => args.ssh = true,
                "postfix" => args.postfix = true,
                "dovecot" => args.dovecot = true,
                "roundcube" => args.roundcube = true,
                "splunk" => args.splunk = true,
                "opencart" => args.opencart = true,
                "prestashop" => args.prestashop = true,
                _ => {}
            }
            crate::service_restore::run(&ctx, &args, creds.as_ref()).map_err(|e| e.to_string())?;
            io.line(format!("✓ {label} restored"));
            Ok(())
        });
    }

    /// Spawn a background thread to run the selected router operation.
    fn start_router(&mut self, step_id: &'static str, custom_args: Option<crate::router::CliArgs>) {
        if self.router.job.is_running() {
            return;
        }
        if self.router_pending_confirm.is_some()
            && (step_id == "harden" || step_id == "console_lockdown")
        {
            self.router.push(
                "[WARN] Cannot start Phase 1 or Phase 2 while confirmation is pending.".to_string(),
            );
            return;
        }
        let label = match step_id {
            "confirm" => "Confirm Changes (confirm + save)",
            other => crate::router::ROUTER_STEPS
                .iter()
                .find(|s| s.id == other)
                .map(|s| s.label)
                .unwrap_or(other),
        };

        self.router.log = vec![format!("Starting: {}…", label)];
        self.router.scroll = 0;

        let args = custom_args.unwrap_or_else(|| crate::router::CliArgs {
            audit: step_id == "audit",
            diff: if step_id == "diff" { Some(None) } else { None },
            harden: step_id == "harden",
            console_lockdown: step_id == "console_lockdown",
            confirm: step_id == "confirm",
            interactive: false,
            team: None,
            mgmt_subnet: None,
            user: None,
            pass: None,
            ssh_key: None,
            commit_timeout: None,
            no_confirm: false,
            force: false,
            dry_run: false,
        });

        self.router_active_step = Some(step_id);
        self.router_active_args = Some(args.clone());
        self.router_started_at = Some(Instant::now());
        self.router_commit_at = None;

        self.router.job.start("router", move |io| {
            let report = crate::core::log_path("router.log");
            let ctx = DefenderContext::new(report, false).with_progress(io.lines.clone());
            crate::router::run(&ctx, &args).map_err(|e| e.to_string())
        });
    }

    /// Handle completion of a background router operation.
    fn handle_router_completion(&mut self, success: bool) {
        let step_id = self.router_active_step.take();
        let args = self.router_active_args.take();

        if let Some(id) = step_id {
            if crate::router::should_enter_pending_state(
                id,
                args.as_ref().is_some_and(|a| a.no_confirm),
                success,
            ) {
                let timeout_mins = args
                    .as_ref()
                    .and_then(|a| a.commit_timeout)
                    .unwrap_or(crate::router::DEFAULT_COMMIT_TIMEOUT_MINUTES);
                let duration = Duration::from_secs(u64::from(timeout_mins) * 60);
                // VyOS started its timer at commit time, not when the script
                // finished. Count from the commit line, or from the start of
                // the run if it was not seen (shows less time, never more).
                let anchor = self
                    .router_commit_at
                    .or(self.router_started_at)
                    .unwrap_or_else(Instant::now);
                let deadline = anchor + duration;
                self.router_pending_confirm = Some(RouterPendingConfirm {
                    deadline,
                    modal_open: true,
                });
            } else if id == "confirm" && success {
                self.router_pending_confirm = None;
                self.router
                    .log
                    .push("✓ VyOS configuration confirmed and saved permanently.".to_string());
                // When confirm fails, keep the pending state so the operator can retry.
                // The error line is already recorded in router_log.
            }
        }
    }

    /// Export the current findings as a timestamped IR report.
    /// Returns the path written on success, or an error string.
    fn export_ir_report(&self) -> Result<String, String> {
        let now = Local::now();
        let ts = now.format("%Y%m%d_%H%M%S").to_string();

        let path = if nix::unistd::geteuid().is_root() {
            use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
            let dir = std::path::Path::new("/etc/linux-defender/reports");
            std::fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(dir)
                .map_err(|e| format!("mkdir failed: {}", e))?;
            let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700));
            dir.join(format!("ir-report-{}.txt", ts))
        } else {
            std::path::PathBuf::from(format!("ir-report-{}.txt", ts))
        };

        // Every finding goes in, resolved ones included: an incident the team
        // already cleaned up is exactly what the IR report has to describe.
        let active: Vec<&Finding> = self.findings.iter().collect();
        let crit = active
            .iter()
            .filter(|f| f.severity == Severity::Critical)
            .count();
        let high = active
            .iter()
            .filter(|f| f.severity == Severity::High)
            .count();
        let med = active
            .iter()
            .filter(|f| f.severity == Severity::Medium)
            .count();
        let info = active
            .iter()
            .filter(|f| f.severity == Severity::Info)
            .count();

        let div = "═".repeat(70);
        let div2 = "─".repeat(70);

        let mut r = String::new();
        r.push_str(&format!("{div}\n"));
        r.push_str("  INCIDENT RESPONSE REPORT — CCDC 2026\n");
        r.push_str(&format!("{div}\n\n"));
        r.push_str(&format!(
            "  Date/Time : {}\n",
            now.format("%Y-%m-%d %H:%M:%S %Z")
        ));
        r.push_str(&format!("  Box Type  : {}\n", self.box_type.label()));
        r.push_str(&format!("  Box Desc  : {}\n", self.box_type.description()));
        r.push_str(&format!(
            "  Baseline  : {}\n\n",
            if self.baseline_present {
                "present"
            } else {
                "NOT TAKEN"
            }
        ));
        r.push_str(&format!("{div2}\n"));
        r.push_str("  EXECUTIVE SUMMARY\n");
        r.push_str(&format!("{div2}\n\n"));
        r.push_str(&format!(
            "  Total findings : {} ({} resolved)\n  Critical : {}  High : {}  Medium : {}  Info : {}\n\n",
            active.len(),
            active.iter().filter(|f| f.resolved).count(),
            crit,
            high,
            med,
            info
        ));

        for &(label, sev) in &[
            ("CRITICAL", Severity::Critical),
            ("HIGH", Severity::High),
            ("MEDIUM", Severity::Medium),
            ("INFO", Severity::Info),
        ] {
            let section: Vec<&&Finding> = active.iter().filter(|f| f.severity == sev).collect();
            if section.is_empty() {
                continue;
            }
            r.push_str(&format!(
                "{div2}\n  {label} ({} finding{})\n{div2}\n\n",
                section.len(),
                if section.len() == 1 { "" } else { "s" }
            ));
            for (i, f) in section.iter().enumerate() {
                r.push_str(&format!("  [{:02}] Module  : {}\n", i + 1, f.module));
                r.push_str(&format!("       Verdict : {}\n", f.verdict.label()));
                r.push_str(&format!(
                    "       Status  : {}\n       Seen    : {} time(s), last {}\n",
                    if f.resolved { "RESOLVED" } else { "OPEN" },
                    f.seen,
                    f.timestamp.format("%Y-%m-%d %H:%M:%S")
                ));
                if !f.recommendation.is_empty() {
                    r.push_str(&format!("       Advice  : {}\n", f.recommendation));
                }
                r.push_str(&format!("       Summary : {}\n", f.summary));
                if let Some(ref p) = f.path {
                    r.push_str(&format!("       Path    : {}\n", p.display()));
                }
                if !f.detail.is_empty() {
                    r.push_str(&format!("       Detail  : {}\n", f.detail));
                }
                for (key, val) in &f.context {
                    r.push_str(&format!("       {key:<8}: {val}\n"));
                }
                r.push('\n');
            }
        }

        r.push_str(&format!("{div}\n  END OF REPORT\n{div}\n"));

        let path_str = path.to_string_lossy().to_string();
        // Evidence (hostnames, users, paths) for the IR report: owner-only.
        {
            use std::io::Write as _;
            use std::os::unix::fs::OpenOptionsExt;
            let mut file = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&path)
                .map_err(|e| format!("write failed: {}", e))?;
            file.write_all(r.as_bytes())
                .map_err(|e| format!("write failed: {}", e))?;
        }
        Ok(path_str)
    }
}

/// How long the loop waits for a key before ticking again.
const INPUT_POLL: Duration = Duration::from_millis(100);
/// Redraw at least this often even when nothing reported a change.
const REDRAW_HEARTBEAT: Duration = Duration::from_secs(1);

/// What the event loop does after a key.
#[derive(Debug, PartialEq, Eq)]
enum Flow {
    /// Keep running.
    Continue,
    /// Leave the TUI.
    Quit,
}

/// Route one key: an open modal takes it first, then the global keys
/// (quit, tab switch), then the active tab's view.
fn handle_key(app: &mut App, key: KeyCode) -> Flow {
    if views::handle_modal_key(app, key) {
        return Flow::Continue;
    }
    match key {
        KeyCode::Char('q') => {
            // Quitting does not stop worker threads cleanly; a job cut off
            // halfway can leave a scored service broken. Ask for a second q.
            let busy = app.restore.job.is_running()
                || app.hardening.job.is_running()
                || app.router.job.is_running()
                || app.backups.job.is_running()
                || app.scan_job.is_running()
                || app.nftbuild_job.is_running()
                || app.action_job.is_running();
            if !busy
                || app.confirm.confirm(
                    Confirmable::Quit,
                    "A job is still running; quitting cuts it off. Press q to quit anyway",
                )
            {
                return Flow::Quit;
            }
        }
        KeyCode::Char(d @ '1'..='9') => {
            if let Some(tab) = Tab::from_digit(d, app.box_type) {
                app.tab = tab;
            }
        }
        _ => views::view(app.tab).handle_key(app, key),
    }
    Flow::Continue
}

pub fn run() -> anyhow::Result<()> {
    enable_raw_mode().context("enable raw mode")?;
    let mut stdout = std::io::stdout();
    execute!(stdout, EnterAlternateScreen).context("enter alternate screen")?;
    let backend = CrosstermBackend::new(stdout);
    let mut terminal = Terminal::new(backend).context("create terminal")?;

    let original_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        // Only a panic on the UI thread ends the program. Worker-thread panics
        // are contained by `run_scan_module` and reported as findings; tearing
        // the terminal down (or printing) for them would wreck a live UI.
        if std::thread::current().name() != Some("main") {
            return;
        }
        let _ = disable_raw_mode();
        let _ = execute!(std::io::stdout(), LeaveAlternateScreen);
        original_hook(info);
    }));

    let result = run_inner(&mut terminal);

    disable_raw_mode().ok();
    execute!(terminal.backend_mut(), LeaveAlternateScreen).ok();
    terminal.show_cursor().ok();

    result
}

/// Restarts in a row the watchdog makes before leaving a service to a human.
const WATCHDOG_MAX_ATTEMPTS: u32 = 3;
/// Minimum gap between two restarts of the same service, so a slow start
/// (Splunk takes a minute) is not hit again before it finishes.
const WATCHDOG_COOLDOWN: Duration = Duration::from_secs(60);

/// What the watchdog should do about one service on this poll.
#[derive(Debug, PartialEq, Eq)]
enum WatchdogDecision {
    /// Up: forget earlier attempts, so a later outage gets fresh retries.
    Reset,
    /// Down: restart now.
    Restart,
    /// Down, but restarted too recently (or already gave up quietly).
    Wait,
    /// Down and out of attempts.
    GiveUp,
}

/// Decide the watchdog action for one service.
fn watchdog_decision(up: bool, attempts: u32, since_last: Option<Duration>) -> WatchdogDecision {
    if up {
        return WatchdogDecision::Reset;
    }
    if since_last.is_some_and(|d| d < WATCHDOG_COOLDOWN) {
        return WatchdogDecision::Wait;
    }
    if attempts >= WATCHDOG_MAX_ATTEMPTS {
        return if attempts == WATCHDOG_MAX_ATTEMPTS {
            WatchdogDecision::GiveUp
        } else {
            WatchdogDecision::Wait
        };
    }
    WatchdogDecision::Restart
}

/// Identity of a finding, see [`Finding::identity`].
type FindingKey = (&'static str, String, Option<PathBuf>);

/// Merge `f` into `findings`. See [`App::add_finding`] for the rules.
fn merge_finding(
    findings: &mut Vec<Finding>,
    index: &mut HashMap<FindingKey, usize>,
    scan_log: &mut std::collections::VecDeque<String>,
    mut f: Finding,
) {
    const SCAN_LOG_CAP: usize = 2000;
    // Findings carry text from files an attacker can write (crontabs, unit
    // files, log lines); clean it once here, before anything draws it.
    sanitize_finding(&mut f);
    if f.module == "log" {
        if scan_log.len() >= SCAN_LOG_CAP {
            scan_log.pop_front();
        }
        scan_log.push_back(f.summary);
        return;
    }
    let key = f.identity();
    if let Some(&i) = index.get(&key)
        && let Some(existing) = findings.get_mut(i)
    {
        existing.seen = existing.seen.saturating_add(1);
        existing.timestamp = f.timestamp;
        existing.resolved = false;
        return;
    }
    index.insert(key, findings.len());
    findings.push(f);
}

/// Initial Scan tab selection: every read-only module, no remediating ones.
fn default_scan_selection() -> Vec<bool> {
    SCAN_MODULES
        .iter()
        .map(|(id, ..)| !REMEDIATING_MODULES.contains(id))
        .collect()
}

/// Scan modules that modify the system when they find something. They must
/// never be scheduled by the background auto-scan.
const REMEDIATING_MODULES: &[&str] = &[
    "ssh_keys",
    "cron",
    "at_jobs",
    "users",
    "webshells",
    "systemd",
    "ld_preload",
    "immutable",
    "startup_scripts",
    "rc_local",
    "pam",
    "mail_intercept",
    "cron_system",
    "systemd_timers",
    "shell_aliases",
    "xdg_autostart",
    "git_hooks",
];

/// Run one scan module on a worker thread, containing any panic.
///
/// Scan modules parse attacker-shaped input (logs, crontabs, unit files). If
/// one panics, the worker must still reach its "done" signal, otherwise the
/// scan stays marked as running forever and an auto-scan module never runs
/// again. The crash is surfaced as a finding instead.
fn run_scan_module(id: &'static str, is_anti_persistence: bool, ctx: &DefenderContext) {
    let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        if is_anti_persistence {
            crate::anti_persistence::run_module(id, ctx)
        } else {
            crate::monitoring::run_module(id, ctx)
        }
    }));
    match outcome {
        Err(_) => ctx.emit(Finding::new(
            Severity::Medium,
            "scan",
            format!("Module {} crashed while scanning and was skipped", id),
            "The module panicked on its input. Its results for this run are incomplete; \
             treat that as suspicious and inspect the data it reads by hand.",
        )),
        // A module that could not run (not root, a tool missing) produced no
        // findings. Silence would read as "clean".
        Ok(Err(e)) => ctx.emit(Finding::new(
            Severity::Medium,
            "scan",
            format!("Module {} did not run: {}", id, e),
            "No results from this module this run. Fix the cause (run as root, install \
             the missing tool) and rescan; until then treat this area as unchecked.",
        )),
        Ok(Ok(())) => {}
    }
}

/// Inner event loop — runs after the terminal is already in raw/alternate-screen mode.
fn run_inner(terminal: &mut Terminal<CrosstermBackend<Stdout>>) -> anyhow::Result<()> {
    let detected = detect_box_type();
    let box_type = select_box_type(terminal, detected)?;

    let source_paths = LogDash::source_paths(box_type);
    let source_refs: Vec<&str> = source_paths.iter().map(|s| s.as_str()).collect();
    let preserve_cfg = if nix::unistd::geteuid().is_root() {
        Some(preserve::setup(&source_refs))
    } else {
        None
    };

    let log_dashboard = LogDash::build(box_type, preserve_cfg.as_ref());

    let (finding_tx, finding_rx) = mpsc::channel::<Finding>();
    // nft_config starts empty — populated only after explicit operator action in Tools tab
    let mut app = App::new(box_type, log_dashboard, finding_tx, finding_rx, None);

    let mut dirty = true;
    let mut last_draw = Instant::now();
    loop {
        // Redraw only when something changed, plus once a second for clocks
        // and countdowns. Wizards run their own threads: redraw every tick.
        dirty |= app.tick() || app.active_wizard.is_some();
        if dirty || last_draw.elapsed() >= REDRAW_HEARTBEAT {
            terminal.draw(|f| render(f, &mut app))?;
            dirty = false;
            last_draw = Instant::now();
        }

        if !event::poll(INPUT_POLL)? {
            continue;
        }
        match event::read()? {
            Event::Key(key) if key.kind == KeyEventKind::Press => {
                dirty = true;
                if handle_key(&mut app, key.code) == Flow::Quit {
                    break;
                }
            }
            Event::Resize(..) => dirty = true,
            _ => {}
        }
    }

    Ok(())
}

/// Top-level render function: draws the tab bar, active tab content, and status bar.
fn render(f: &mut ratatui::Frame, app: &mut App) {
    let size = f.area();

    // A pending confirmation outranks the last result; either shows on
    // every tab, so no warning or outcome is ever hidden behind a popup.
    let notice = app
        .confirm
        .prompt()
        .map(|p| {
            (
                p.to_string(),
                Style::default()
                    .fg(Color::Yellow)
                    .add_modifier(Modifier::BOLD),
            )
        })
        .or_else(|| {
            app.action_feedback
                .as_ref()
                .map(|m| (m.clone(), notice_style(m)))
        });
    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(1),
            Constraint::Min(0),
            Constraint::Length(u16::from(notice.is_some())),
            Constraint::Length(1),
        ])
        .split(size);

    let sessions_flagged = app.sessions.iter().any(|s| s.flagged);
    render_tabbar(
        f,
        rows[0],
        app.tab,
        &app.findings,
        sessions_flagged,
        app.tabs(),
    );

    views::view(app.tab).render(f, rows[1], app);
    views::render_overlays(f, size, app);

    if let Some((msg, style)) = notice {
        f.render_widget(Paragraph::new(format!(" {msg}")).style(style), rows[2]);
    }
    render_statusbar(f, rows[3], app);
}

/// Render the one-line tab bar at the top of the terminal.
fn render_tabbar(
    f: &mut ratatui::Frame,
    area: Rect,
    active: Tab,
    findings: &[Finding],
    sessions_flagged: bool,
    tabs: &[Tab],
) {
    let crit_count = findings
        .iter()
        .filter(|f| !f.resolved && f.severity == Severity::Critical)
        .count();

    let spans: Vec<Span> = tabs
        .iter()
        .enumerate()
        .flat_map(|(i, &tab)| {
            let base_label = format!(" [{}] {} ", i + 1, tab.label());
            let base_style = if tab == active {
                Style::default()
                    .fg(Color::Yellow)
                    .add_modifier(Modifier::BOLD | Modifier::UNDERLINED)
            } else {
                Style::default().fg(Color::DarkGray)
            };

            let mut parts: Vec<Span> = vec![Span::styled(base_label, base_style)];

            if tab == Tab::Dashboard && sessions_flagged {
                parts.push(Span::styled(
                    "⚠",
                    Style::default().fg(Color::Red).add_modifier(Modifier::BOLD),
                ));
            } else if tab == Tab::Scan && crit_count > 0 {
                parts.push(Span::styled(
                    format!("✖{}", crit_count),
                    Style::default().fg(Color::Red).add_modifier(Modifier::BOLD),
                ));
            }

            parts.push(Span::raw(" "));
            parts
        })
        .collect();

    f.render_widget(
        Paragraph::new(Line::from(spans)).style(Style::default().bg(Color::Black)),
        area,
    );
}

/// Render the one-line status bar at the bottom of the terminal.
fn render_statusbar(f: &mut ratatui::Frame, area: Rect, app: &App) {
    let bg = Color::DarkGray;
    let key_color = Color::Cyan;
    let sep_color = Color::Gray;
    let alert_color = Color::Red;
    let ok_color = Color::Green;
    let warn_color = Color::Yellow;

    /// Build `[key] desc` span pair in the key/description style.
    fn kb(key: &'static str, desc: &'static str, kc: Color) -> Vec<Span<'static>> {
        vec![
            Span::styled(
                format!("[{key}]"),
                Style::default().fg(kc).add_modifier(Modifier::BOLD),
            ),
            Span::raw(format!(" {desc}  ")),
        ]
    }

    // ── LEFT: status indicators ──────────────────────────────────────────────
    let down = app.services.iter().filter(|h| !h.is_up()).count();

    let mut left: Vec<Span> = Vec::new();

    // box type
    left.push(Span::raw(" "));
    left.push(Span::styled(
        app.box_type.label(),
        Style::default().fg(key_color).add_modifier(Modifier::BOLD),
    ));
    left.push(Span::styled("  │  ", Style::default().fg(sep_color)));

    // findings count
    let findings_color = if app.findings.is_empty() {
        ok_color
    } else {
        warn_color
    };
    left.push(Span::styled(
        format!("{} findings", app.findings.len()),
        Style::default().fg(findings_color),
    ));

    // services down
    if down > 0 {
        left.push(Span::styled("  │  ", Style::default().fg(sep_color)));
        left.push(Span::styled(
            format!("⚠ {down} DOWN"),
            Style::default()
                .fg(alert_color)
                .add_modifier(Modifier::BOLD),
        ));
    }

    // scan / auto-scan status
    if app.scan_job.is_running() {
        left.push(Span::styled("  │  ", Style::default().fg(sep_color)));
        left.push(Span::styled(
            format!("scanning: {}", app.scan_progress),
            Style::default().fg(warn_color),
        ));
    } else if app.auto_scan_enabled {
        left.push(Span::styled("  │  ", Style::default().fg(sep_color)));
        let n = app.auto_scan_running.len();
        let label = if n > 0 {
            format!("AUTO ↻{n}")
        } else {
            "AUTO".to_string()
        };
        left.push(Span::styled(label, Style::default().fg(ok_color)));
    }

    // watchdog
    if app.watchdog_enabled {
        left.push(Span::styled("  │  ", Style::default().fg(sep_color)));
        left.push(Span::styled("WATCHDOG", Style::default().fg(ok_color)));
    }

    // baseline missing
    if !app.baseline_present {
        left.push(Span::styled("  │  ", Style::default().fg(sep_color)));
        left.push(Span::styled(
            "⚠ NO BASELINE",
            Style::default().fg(warn_color).add_modifier(Modifier::BOLD),
        ));
    }

    // paused log pane
    let paused = app.tab == Tab::Logs
        && app
            .log_dashboard
            .panes
            .get(app.log_dashboard.active)
            .is_some_and(|p| p.paused);
    if paused {
        left.push(Span::styled("  │  ", Style::default().fg(sep_color)));
        left.push(Span::styled(
            "PAUSED",
            Style::default().fg(warn_color).add_modifier(Modifier::BOLD),
        ));
    }

    // router pending confirmation indicator
    if let Some(ref pending) = app.router_pending_confirm {
        let remaining = pending
            .deadline
            .saturating_duration_since(Instant::now())
            .as_secs();
        let countdown = crate::router::format_countdown(remaining);
        left.push(Span::styled("  │  ", Style::default().fg(sep_color)));
        left.push(Span::styled(
            format!("⚠ PENDING CONFIRM ({})", countdown),
            Style::default().fg(warn_color).add_modifier(Modifier::BOLD),
        ));
    }

    // ── RIGHT: context keybinds ──────────────────────────────────────────────
    let mut right: Vec<Span> = Vec::new();

    // global quit + tab switch always shown
    right.extend(kb("q", "quit", key_color));
    let tab_hint: Option<&'static str> = match app.tabs().len() {
        0 => None,
        1 => Some("1"),
        2 => Some("1-2"),
        3 => Some("1-3"),
        4 => Some("1-4"),
        5 => Some("1-5"),
        6 => Some("1-6"),
        7 => Some("1-7"),
        8 => Some("1-8"),
        9 => Some("1-9"),
        _ => Some("1-9"),
    };
    if let Some(hint) = tab_hint {
        right.extend(kb(hint, "tabs", key_color));
    }

    // tab-specific binds
    match app.tab {
        Tab::Dashboard => {
            if !app.baseline_present {
                right.extend(kb("b", "take baseline", Color::Yellow));
            }
            right.extend(kb("w", "watchdog", key_color));
            right.extend(kb("u", "users", key_color));
        }
        Tab::Logs => {
            right.extend(kb("Tab", "pane", key_color));
            right.extend(kb("p", "pause", key_color));
            right.extend(kb("↑↓", "scroll", key_color));
        }
        Tab::Scan if app.show_finding_detail => {
            right.extend(kb("x", "execute", key_color));
            right.extend(kb("Esc", "back", key_color));
        }
        Tab::Scan => match app.scan_focus {
            ScanFocus::Modules => {
                right.extend(kb("Tab", "→ findings", key_color));
                right.extend(kb("↑↓", "move", key_color));
                right.extend(kb("Space", "toggle", key_color));
                right.extend(kb("s", "scan", key_color));
                right.extend(kb("S", "scan all", key_color));
                right.extend(kb("w", "auto", key_color));
            }
            ScanFocus::Findings => {
                right.extend(kb("Tab", "→ modules", key_color));
                right.extend(kb("↑↓", "move", key_color));
                right.extend(kb("Enter", "detail", key_color));
                right.extend(kb("e", "export", key_color));
            }
        },
        Tab::Hardening => {
            if app.hardening.job.is_running() {
                right.push(Span::styled("running…", Style::default().fg(warn_color)));
            } else {
                right.extend(kb("↑↓", "select", key_color));
                right.extend(kb("Enter", "run step", key_color));
            }
        }
        Tab::Monitor => {
            if app.monitor.job.is_running() {
                right.push(Span::styled("running…", Style::default().fg(warn_color)));
            } else {
                right.extend(kb("↑↓", "select", key_color));
                right.extend(kb("Enter", "run module", key_color));
            }
            right.extend(kb("PgUp/PgDn", "scroll", key_color));
        }
        Tab::Tools => {
            right.extend(kb("↑↓", "navigate", key_color));
            right.extend(kb("d", "download", key_color));
            right.extend(kb("r", "run", key_color));
        }
        Tab::Backups => {
            if app.backups.job.is_running() {
                right.push(Span::styled("running…", Style::default().fg(warn_color)));
            } else {
                right.extend(kb("↑↓", "select", key_color));
                right.extend(kb("Enter", "run backup", key_color));
            }
        }
        Tab::ServiceRestore => {
            if app.restore.job.is_running() {
                right.push(Span::styled("restoring…", Style::default().fg(warn_color)));
            } else {
                right.extend(kb("↑↓", "select", key_color));
                right.extend(kb("Enter", "restore", key_color));
            }
        }
        Tab::Router => {
            if app.router.job.is_running() {
                right.push(Span::styled("running…", Style::default().fg(warn_color)));
            } else {
                right.extend(kb("↑↓", "select", key_color));
                right.extend(kb("Enter", "run operation", key_color));
            }
            if app.router_pending_confirm.is_some() {
                right.extend(kb("c", "confirm dialog", Color::Yellow));
            }
            right.extend(kb("PgUp/PgDn", "scroll", key_color));
        }
    }

    // ── Layout: left flush, right flush ──────────────────────────────────────
    let cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(50), Constraint::Percentage(50)])
        .split(area);

    let base = Style::default().bg(bg).fg(Color::White);
    f.render_widget(Paragraph::new(Line::from(left)).style(base), cols[0]);
    f.render_widget(
        Paragraph::new(Line::from(right))
            .style(base)
            .alignment(ratatui::layout::Alignment::Right),
        cols[1],
    );
}

/// Run an interactive selection loop to pick the competition box type.
fn select_box_type(
    terminal: &mut Terminal<CrosstermBackend<Stdout>>,
    detected: BoxType,
) -> anyhow::Result<BoxType> {
    let options = BoxType::ALL;
    let mut selected = options.iter().position(|&b| b == detected).unwrap_or(3);

    loop {
        terminal.draw(|f| draw_box_select(f, options, selected, detected))?;

        if event::poll(Duration::from_millis(200))?
            && let Event::Key(key) = event::read()?
        {
            if key.kind != KeyEventKind::Press {
                continue;
            }
            match key.code {
                KeyCode::Up => {
                    selected = selected.checked_sub(1).unwrap_or(options.len() - 1);
                }
                KeyCode::Down => {
                    selected = (selected + 1) % options.len();
                }
                KeyCode::Enter => return Ok(options[selected]),
                KeyCode::Char('q') => {
                    return Err(anyhow::anyhow!("Quit before selecting box type"));
                }
                _ => {}
            }
        }
    }
}

/// Draw the box-type selection overlay on `f`.
fn draw_box_select(
    f: &mut ratatui::Frame,
    options: &[BoxType],
    selected: usize,
    detected: BoxType,
) {
    let size = f.area();

    f.render_widget(
        Paragraph::new("").style(Style::default().bg(Color::Black)),
        size,
    );

    let dialog_width = 64u16.min(size.width.saturating_sub(4));
    let dialog_height = (options.len() as u16 + 6).min(size.height.saturating_sub(4));
    let x = (size.width.saturating_sub(dialog_width)) / 2;
    let y = (size.height.saturating_sub(dialog_height)) / 2;
    let dialog_area = Rect::new(x, y, dialog_width, dialog_height);

    f.render_widget(Clear, dialog_area);

    let block = Block::default()
        .title(" Select Box Type ")
        .borders(Borders::ALL)
        .border_style(Style::default().fg(Color::Yellow));
    let inner = block.inner(dialog_area);
    f.render_widget(block, dialog_area);

    let inner_rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(1),
            Constraint::Length(1),
            Constraint::Min(0),
            Constraint::Length(1),
            Constraint::Length(1),
        ])
        .split(inner);

    let detected_line = Line::from(vec![
        Span::styled("Detected: ", Style::default().fg(Color::DarkGray)),
        Span::styled(detected.label(), Style::default().fg(Color::Cyan)),
    ]);
    f.render_widget(Paragraph::new(detected_line), inner_rows[0]);

    let items: Vec<ListItem> = options
        .iter()
        .enumerate()
        .map(|(i, &bt)| {
            let is_sel = i == selected;
            let is_det = bt == detected;
            let prefix = if is_sel { "▶ " } else { "  " };
            let det_tag = if is_det { " (detected)" } else { "" };
            let label = format!(
                "{}{:<8}  {}{}",
                prefix,
                bt.label(),
                bt.description(),
                det_tag
            );
            let style = if is_sel {
                Style::default()
                    .fg(Color::Yellow)
                    .add_modifier(Modifier::BOLD)
            } else {
                Style::default()
            };
            ListItem::new(Line::from(Span::styled(label, style)))
        })
        .collect();

    f.render_widget(List::new(items), inner_rows[2]);

    let help = Paragraph::new("[↑↓] select   [Enter] confirm   [q] quit")
        .style(Style::default().fg(Color::DarkGray));
    f.render_widget(help, inner_rows[4]);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::BoxType;

    /// Every tab, popup and dialog must draw on small terminals without
    /// panicking: ratatui panics on any write outside the frame buffer.
    #[test]
    fn every_view_renders_on_small_terminals() {
        use ratatui::backend::TestBackend;
        for box_type in [BoxType::General, BoxType::Web, BoxType::Router] {
            let (tx, rx) = mpsc::channel();
            let mut app = App::new(box_type, LogDash::build(box_type, None), tx, rx, None);
            app.add_finding(Finding::new(Severity::High, "cron", "summary", "detail"));
            app.action_feedback = Some("Failed: something".into());
            for (w, h) in [(80, 24), (36, 12), (20, 6), (1, 1)] {
                let mut term = Terminal::new(TestBackend::new(w, h)).unwrap();
                let mut draw = |app: &mut App| {
                    term.draw(|f| render(f, app)).unwrap();
                };
                for &tab in app.tabs() {
                    app.tab = tab;
                    app.show_finding_detail = false;
                    draw(&mut app);
                    if tab == Tab::Scan {
                        app.show_finding_detail = true;
                        draw(&mut app);
                        app.show_finding_detail = false;
                    }
                }
                app.user_input_active = true;
                draw(&mut app);
                app.user_input_active = false;
                for svc in [RestoreCredService::OpenCart, RestoreCredService::PrestaShop] {
                    app.restore_cred_dialog = Some(RestoreCredDialog::new(svc));
                    draw(&mut app);
                }
                app.restore_cred_dialog = None;
                for step in [RouterDialogStep::Harden, RouterDialogStep::ConsoleLockdown] {
                    app.router_config_dialog = Some(RouterConfigDialog::new(step));
                    draw(&mut app);
                }
                app.router_config_dialog = None;
                app.router_pending_confirm = Some(RouterPendingConfirm {
                    deadline: Instant::now() + Duration::from_secs(300),
                    modal_open: true,
                });
                draw(&mut app);
                app.router_pending_confirm = None;
            }
        }
    }

    #[test]
    fn non_router_tabs_exclude_router_and_include_service_restore() {
        for bt in [
            BoxType::Web,
            BoxType::Mail,
            BoxType::Splunk,
            BoxType::General,
        ] {
            let tabs = Tab::for_box_type(bt);
            assert_eq!(tabs.len(), 8, "Expected 8 tabs for {:?}", bt);
            assert_eq!(
                tabs,
                &[
                    Tab::Dashboard,
                    Tab::Logs,
                    Tab::Scan,
                    Tab::Hardening,
                    Tab::Backups,
                    Tab::Monitor,
                    Tab::Tools,
                    Tab::ServiceRestore,
                ]
            );
            assert!(!tabs.contains(&Tab::Router));
            assert_eq!(tabs[0], Tab::Dashboard);
            assert_eq!(tabs[1], Tab::Logs);
            assert_eq!(tabs[7], Tab::ServiceRestore);

            assert_eq!(Tab::from_digit('1', bt), Some(Tab::Dashboard));
            assert_eq!(Tab::from_digit('2', bt), Some(Tab::Logs));
            assert_eq!(Tab::from_digit('3', bt), Some(Tab::Scan));
            assert_eq!(Tab::from_digit('4', bt), Some(Tab::Hardening));
            assert_eq!(Tab::from_digit('5', bt), Some(Tab::Backups));
            assert_eq!(Tab::from_digit('6', bt), Some(Tab::Monitor));
            assert_eq!(Tab::from_digit('7', bt), Some(Tab::Tools));
            assert_eq!(Tab::from_digit('8', bt), Some(Tab::ServiceRestore));
            assert_eq!(Tab::from_digit('9', bt), None);
            assert_eq!(Tab::from_digit('0', bt), None);
        }
    }

    #[test]
    fn router_tabs_move_router_to_tab_2_and_hide_service_restore() {
        let tabs = Tab::for_box_type(BoxType::Router);
        assert_eq!(tabs.len(), 8, "Router should have 8 total accessible tabs");
        assert_eq!(
            tabs,
            &[
                Tab::Dashboard,
                Tab::Router,
                Tab::Logs,
                Tab::Scan,
                Tab::Hardening,
                Tab::Backups,
                Tab::Monitor,
                Tab::Tools,
            ]
        );
        assert!(!tabs.contains(&Tab::ServiceRestore));
        assert_eq!(tabs[0], Tab::Dashboard);
        assert_eq!(tabs[1], Tab::Router);
        assert_eq!(tabs[2], Tab::Logs);
        assert_eq!(tabs[7], Tab::Tools);

        assert_eq!(Tab::from_digit('1', BoxType::Router), Some(Tab::Dashboard));
        assert_eq!(Tab::from_digit('2', BoxType::Router), Some(Tab::Router));
        assert_eq!(Tab::from_digit('3', BoxType::Router), Some(Tab::Logs));
        assert_eq!(Tab::from_digit('4', BoxType::Router), Some(Tab::Scan));
        assert_eq!(Tab::from_digit('5', BoxType::Router), Some(Tab::Hardening));
        assert_eq!(Tab::from_digit('6', BoxType::Router), Some(Tab::Backups));
        assert_eq!(Tab::from_digit('7', BoxType::Router), Some(Tab::Monitor));
        assert_eq!(Tab::from_digit('8', BoxType::Router), Some(Tab::Tools));
        assert_eq!(Tab::from_digit('9', BoxType::Router), None);
        assert_eq!(Tab::from_digit('0', BoxType::Router), None);
        assert_eq!(Tab::from_digit('a', BoxType::Router), None);
    }
}

#[cfg(test)]
mod auto_scan_tests {
    use super::*;

    #[test]
    fn repeated_findings_merge_and_log_lines_stay_out() {
        let mut findings = Vec::new();
        let mut index = HashMap::new();
        let mut log = std::collections::VecDeque::new();
        let f = || Finding::new(Severity::High, "cron", "bad job", "");
        merge_finding(&mut findings, &mut index, &mut log, f());
        findings[0].resolved = true;
        // Five minutes later the auto-scan reports it again.
        merge_finding(&mut findings, &mut index, &mut log, f());
        merge_finding(
            &mut findings,
            &mut index,
            &mut log,
            Finding::new(Severity::Info, "log", "[+] Running", ""),
        );
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].seen, 2);
        assert!(
            !findings[0].resolved,
            "a finding that came back is reopened"
        );
        assert_eq!(log.len(), 1);
    }

    #[test]
    fn watchdog_resets_after_recovery_and_respects_cooldown() {
        let long = Some(Duration::from_secs(600));
        assert_eq!(watchdog_decision(false, 0, None), WatchdogDecision::Restart);
        assert_eq!(
            watchdog_decision(false, 1, Some(Duration::from_secs(5))),
            WatchdogDecision::Wait
        );
        assert_eq!(watchdog_decision(false, 2, long), WatchdogDecision::Restart);
        assert_eq!(watchdog_decision(false, 3, long), WatchdogDecision::GiveUp);
        assert_eq!(watchdog_decision(false, 4, long), WatchdogDecision::Wait);
        assert_eq!(watchdog_decision(true, 4, long), WatchdogDecision::Reset);
    }

    #[test]
    fn remediating_modules_start_unticked() {
        let sel = default_scan_selection();
        for (i, (id, ..)) in SCAN_MODULES.iter().enumerate() {
            assert_eq!(sel[i], !REMEDIATING_MODULES.contains(id), "{id}");
        }
    }

    #[test]
    fn remediating_modules_are_never_auto_scanned() {
        for (id, _, _, interval) in SCAN_MODULES {
            if REMEDIATING_MODULES.contains(id) {
                assert!(
                    matches!(interval, ScanInterval::OnDemand),
                    "{id} changes the system and must be on-demand only"
                );
            }
        }
    }
}
