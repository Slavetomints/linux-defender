//! One module per tab, each a [`View`]. `app.rs` routes keys here after
//! modals and global keys, and draws the chrome (tab bar, notice bar, status
//! bar) around whichever view is active. A new tab is a new module, an impl
//! of [`View`], and one arm in [`view`].

mod dashboard;
mod job_tab;
mod logs;
mod modals;
mod router;
mod scan;
mod tools;

use crossterm::event::KeyCode;
use ratatui::Frame;
use ratatui::layout::Rect;

pub(crate) use job_tab::JobTab;
pub(super) use modals::{handle_modal_key, render_overlays};

use super::{App, Tab};

/// A tab: how it reacts to keys and how it draws.
pub(super) trait View: Sync {
    /// Handle a key that no modal and no global binding took.
    fn handle_key(&self, app: &mut App, key: KeyCode);
    /// Draw the tab's content into `area`.
    fn render(&self, f: &mut Frame, area: Rect, app: &mut App);
}

/// The view that draws `tab`.
pub(super) fn view(tab: Tab) -> &'static dyn View {
    match tab {
        Tab::Dashboard => &dashboard::Dashboard,
        Tab::Logs => &logs::Logs,
        Tab::Scan => &scan::Scan,
        Tab::Hardening => &job_tab::HARDENING,
        Tab::Monitor => &job_tab::MONITOR,
        Tab::Tools => &tools::Tools,
        Tab::Backups => &job_tab::BACKUPS,
        Tab::ServiceRestore => &job_tab::RESTORE,
        Tab::Router => &router::Router,
    }
}
