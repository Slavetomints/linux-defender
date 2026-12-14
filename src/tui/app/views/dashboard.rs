//! Dashboard tab: services, sessions, findings summary, auth events.

use super::View;
use crate::tui::app::*;

/// The Dashboard tab.
pub(super) struct Dashboard;

impl View for Dashboard {
    fn handle_key(&self, app: &mut App, key: KeyCode) {
        match key {
            KeyCode::Char('w') => {
                app.watchdog_enabled = !app.watchdog_enabled;
                if app.watchdog_enabled {
                    // Reset restart counts when watchdog is freshly enabled.
                    app.watchdog_restart_count.clear();
                }
            }
            KeyCode::Char('u') => {
                app.user_input_active = true;
                app.user_input_buf.clear();
            }
            KeyCode::Char('b') => {
                // Jump straight to Backups and run --all.
                app.tab = Tab::Backups;
                app.start_backup("all");
            }
            _ => {}
        }
    }

    fn render(&self, f: &mut ratatui::Frame, area: Rect, app: &mut App) {
        render_dashboard(
            f,
            area,
            app.box_type,
            &app.services,
            &app.findings,
            app.nft_config.as_deref(),
            &app.sessions,
            &app.auth_events,
            &app.authorized_users,
        );
    }
}
