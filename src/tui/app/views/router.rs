//! Router tab: VyOS audit, hardening phases and commit-confirm.

use super::View;
use crate::tui::app::*;

/// The Router tab.
pub(super) struct Router;

impl View for Router {
    fn handle_key(&self, app: &mut App, key: KeyCode) {
        let steps = crate::router::ROUTER_STEPS;
        if app.router.move_cursor(key, steps.len()) || app.router.scroll_output(key) {
            return;
        }
        match key {
            KeyCode::Enter if !app.router.job.is_running() => {
                let step_id = steps[app.router.cursor].id;
                if app.router_pending_confirm.is_some()
                    && (step_id == "harden" || step_id == "console_lockdown")
                {
                    app.router.push(
                        "[WARN] Cannot start Phase 1 or Phase 2 while confirmation is pending. Press 'c' to confirm or wait for rollback.",
                    );
                    return;
                }
                match step_id {
                    "harden" => {
                        app.router_config_dialog =
                            Some(RouterConfigDialog::new(RouterDialogStep::Harden));
                    }
                    "console_lockdown" => {
                        app.router_config_dialog =
                            Some(RouterConfigDialog::new(RouterDialogStep::ConsoleLockdown));
                    }
                    _ => app.start_router(step_id, None),
                }
            }
            KeyCode::Char('c') => {
                if let Some(ref mut pending) = app.router_pending_confirm {
                    pending.modal_open = true;
                }
            }
            _ => {}
        }
    }

    fn render(&self, f: &mut ratatui::Frame, area: Rect, app: &mut App) {
        render_router(f, area, app);
    }
}

/// Render the Router tab: operations list on the left, output log on the right.
fn render_router(f: &mut ratatui::Frame, area: Rect, app: &App) {
    let cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(38), Constraint::Percentage(62)])
        .split(area);

    let (list_title, list_border) = if app.router.job.is_running() {
        (
            " VyOS Operations — running… ".to_string(),
            Style::default().fg(Color::Yellow),
        )
    } else if let Some(ref pending) = app.router_pending_confirm {
        let remaining = pending
            .deadline
            .saturating_duration_since(Instant::now())
            .as_secs();
        let countdown = crate::router::format_countdown(remaining);
        (
            format!(" VyOS Operations [⚠ PENDING: {} — press 'c'] ", countdown),
            Style::default().fg(Color::Yellow),
        )
    } else {
        (
            " VyOS Operations ".to_string(),
            Style::default().fg(Color::Cyan),
        )
    };

    let items: Vec<ListItem> = crate::router::ROUTER_STEPS
        .iter()
        .enumerate()
        .map(|(i, step)| {
            let is_cursor = i == app.router.cursor;
            let running_tag = if app.router.job.is_running() && is_cursor {
                " ↻"
            } else {
                ""
            };
            let blocked_tag = if app.router_pending_confirm.is_some()
                && (step.id == "harden" || step.id == "console_lockdown")
            {
                " [BLOCKED - pending confirmation]"
            } else {
                ""
            };
            let style = if is_cursor {
                Style::default()
                    .fg(Color::Yellow)
                    .add_modifier(Modifier::BOLD)
            } else {
                Style::default()
            };
            let prefix = if is_cursor { "▶ " } else { "  " };
            ListItem::new(vec![
                Line::from(Span::styled(
                    format!("{}{}{}", prefix, step.label, running_tag),
                    style,
                )),
                Line::from(Span::styled(
                    format!("    {}{}", step.description, blocked_tag),
                    if blocked_tag.is_empty() {
                        Style::default().fg(Color::DarkGray)
                    } else {
                        Style::default().fg(Color::Yellow)
                    },
                )),
            ])
        })
        .collect();

    cursor_list(
        f,
        cols[0],
        items,
        Block::default()
            .title(list_title.as_str())
            .borders(Borders::ALL)
            .border_style(list_border),
        app.router.cursor,
    );

    super::job_tab::render_output(
        f,
        cols[1],
        &app.router,
        Color::Cyan,
        "Select a VyOS operation and press [Enter] to run",
        "Running…",
    );
}
