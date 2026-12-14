//! Plumbing shared by every check: per-run state, the error type, and the
//! handful of helpers that would otherwise be copied into each module.

/// Remediation action executor.
pub mod actions;
/// Box-type detection and per-box scored service configuration.
pub mod box_type;
pub mod context;
pub mod error;
/// Structured finding emitted by every check module.
pub mod finding;
/// Subnets and interface addresses read from the live box.
pub mod netconfig;
/// Package-manager ownership and checksum helpers.
pub mod pkg;
/// Shared `/proc/net` socket table parser with connection direction.
pub mod procnet;
pub mod scan;
/// The team pack's network, overridable per box.
pub mod topology;
pub mod utils;

pub use actions::execute as execute_action;
pub use box_type::{BoxType, ServiceConfig, detect_box_type, is_scored_unit};
pub use context::{DefenderContext, LOG_DIR, log_path, open_private_append, redact_shadow_line};
pub use error::{DefenderError, Result};
pub use finding::{Action, Finding, Severity, Verdict};
pub use utils::{
    UserAccount, collect_accounts, collect_users, program_name_matches, prompt_hidden,
    prompt_string, prompt_string_default, prompt_yes, require_root, strip_ansi, truncate_chars,
    try_clear_immutable,
};
