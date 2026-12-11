use std::collections::BTreeMap;
use std::sync::mpsc::Sender;

use crate::core::BoxType;

use super::pane::{LogPane, PaneSource};
use super::preserve::PreserveConfig;
use super::tail::{spawn_journal, spawn_tail};

pub struct LogDashboard {
    pub box_type: BoxType,
    pub panes: Vec<LogPane>,
    pub active: usize,
}

impl LogDashboard {
    pub fn build(box_type: BoxType, preserve: Option<&PreserveConfig>) -> Self {
        let configs = pane_configs(box_type);
        let panes: Vec<LogPane> = configs
            .into_iter()
            .map(|(title, source)| LogPane::new(title, source))
            .collect();

        // One tail per file, fanned out to every pane that shows it, so a file
        // shown twice is read once and preserved once.
        let mut sinks: BTreeMap<String, Vec<Sender<String>>> = BTreeMap::new();
        for pane in &panes {
            if pane.source.journal {
                if pane.active_path.is_some() {
                    spawn_journal(vec![pane.tx.clone()]);
                }
            } else if let Some(path) = &pane.active_path {
                sinks.entry(path.clone()).or_default().push(pane.tx.clone());
            }
        }
        for (path, txs) in sinks {
            let preserve_path = preserve.map(|p| p.live_path_for(&path));
            spawn_tail(path, txs, preserve_path);
        }

        Self {
            box_type,
            panes,
            active: 0,
        }
    }

    pub fn active_pane_mut(&mut self) -> Option<&mut LogPane> {
        self.panes.get_mut(self.active)
    }

    pub fn next_pane(&mut self) {
        if !self.panes.is_empty() {
            self.active = (self.active + 1) % self.panes.len();
        }
    }

    pub fn prev_pane(&mut self) {
        if !self.panes.is_empty() {
            self.active = self.active.checked_sub(1).unwrap_or(self.panes.len() - 1);
        }
    }

    /// All log source paths used by this dashboard (for snapshot/preserve setup).
    pub fn source_paths(box_type: BoxType) -> Vec<String> {
        let mut paths: Vec<String> = pane_configs(box_type)
            .into_iter()
            .flat_map(|(_, s)| s.paths)
            .collect();
        paths.sort();
        paths.dedup();
        paths
    }
}

/// Return the log pane titles and their source paths for the given `box_type`.
fn pane_configs(box_type: BoxType) -> Vec<(&'static str, PaneSource)> {
    match box_type {
        BoxType::Web => vec![
            (
                "errors",
                PaneSource::files(&["/var/log/nginx/error.log", "/var/log/apache2/error.log"]),
            ),
            (
                "access",
                PaneSource::files(&["/var/log/nginx/access.log", "/var/log/apache2/access.log"]),
            ),
            (
                "auth",
                PaneSource::files(&["/var/log/auth.log", "/var/log/secure"]),
            ),
            (
                "syslog",
                PaneSource::files(&["/var/log/syslog", "/var/log/messages"]),
            ),
        ],
        BoxType::Mail => vec![
            (
                "mail",
                PaneSource::files(&["/var/log/mail.log", "/var/log/maillog"]),
            ),
            (
                "auth",
                PaneSource::files(&["/var/log/auth.log", "/var/log/secure"])
                    .filtered(&["sasl", "imap", "smtp", "dovecot"]),
            ),
            (
                "roundcube",
                PaneSource::files(&["/var/log/roundcube/errors.log", "/var/log/roundcube/errors"]),
            ),
            (
                "syslog",
                PaneSource::files(&["/var/log/syslog", "/var/log/messages"]),
            ),
        ],
        BoxType::Splunk => vec![
            (
                "splunkd",
                PaneSource::files(&[
                    "/opt/splunk/var/log/splunk/splunkd.log",
                    "/opt/splunkforwarder/var/log/splunk/splunkd.log",
                ]),
            ),
            (
                "splunk-web",
                PaneSource::files(&["/opt/splunk/var/log/splunk/web_access.log"]),
            ),
            (
                "auth",
                PaneSource::files(&["/var/log/auth.log", "/var/log/secure"]),
            ),
            (
                "metrics",
                PaneSource::files(&["/opt/splunk/var/log/splunk/metrics.log"]),
            ),
        ],
        BoxType::General | BoxType::Router => vec![
            (
                "auth",
                PaneSource::files(&["/var/log/auth.log", "/var/log/secure"]),
            ),
            (
                "syslog",
                PaneSource::files(&["/var/log/syslog", "/var/log/messages"]),
            ),
            ("kern", PaneSource::files(&["/var/log/kern.log"])),
            ("journal", PaneSource::journal()),
        ],
    }
}
