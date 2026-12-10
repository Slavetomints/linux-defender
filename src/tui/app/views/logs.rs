//! Logs tab: live tails of the box's log files and the journal.

use super::View;
use crate::tui::app::*;

/// The Logs tab.
pub(super) struct Logs;

impl View for Logs {
    fn handle_key(&self, app: &mut App, key: KeyCode) {
        match key {
            KeyCode::Tab => app.log_dashboard.next_pane(),
            KeyCode::BackTab => app.log_dashboard.prev_pane(),
            _ => {
                if let Some(p) = app.log_dashboard.active_pane_mut() {
                    match key {
                        KeyCode::Up => p.scroll_up(),
                        KeyCode::Down => p.scroll_down(),
                        KeyCode::End => p.scroll_to_bottom(),
                        KeyCode::Char('p') => p.paused = !p.paused,
                        _ => {}
                    }
                }
            }
        }
    }

    fn render(&self, f: &mut ratatui::Frame, area: Rect, app: &mut App) {
        render_logs(f, area, app);
    }
}

/// Render the Logs tab: tiled panes each showing a live-tailed log file.
fn render_logs(f: &mut ratatui::Frame, area: Rect, app: &mut App) {
    let pane_count = app.log_dashboard.panes.len();
    if pane_count == 0 {
        let p = Paragraph::new("No log sources found for this box type.")
            .block(Block::default().borders(Borders::ALL).title(" Logs "));
        f.render_widget(p, area);
        return;
    }

    let cols_per_row = if area.width > 180 {
        3
    } else if area.width > 120 {
        2
    } else {
        1
    };

    let rows_needed = pane_count.div_ceil(cols_per_row);
    let row_height = (area.height / rows_needed as u16).max(1);

    let row_constraints: Vec<Constraint> = (0..rows_needed)
        .map(|_| Constraint::Length(row_height))
        .collect();

    let row_areas = Layout::default()
        .direction(Direction::Vertical)
        .constraints(row_constraints)
        .split(area);

    let col_constraints: Vec<Constraint> = (0..cols_per_row)
        .map(|_| Constraint::Ratio(1, cols_per_row as u32))
        .collect();

    let active_idx = app.log_dashboard.active;

    for (row_idx, row_area) in row_areas.iter().enumerate() {
        let col_areas = Layout::default()
            .direction(Direction::Horizontal)
            .constraints(col_constraints.clone())
            .split(*row_area);

        for col_idx in 0..cols_per_row {
            let pane_idx = row_idx * cols_per_row + col_idx;
            if pane_idx >= pane_count {
                break;
            }
            let pane = &app.log_dashboard.panes[pane_idx];
            let cell = col_areas[col_idx];

            let is_active = pane_idx == active_idx;
            let border_style = if is_active {
                Style::default().fg(Color::Yellow)
            } else {
                Style::default().fg(Color::Blue)
            };

            let status = pane.active_path.as_deref().unwrap_or("(not found)");
            let paused_tag = if pane.paused { " [PAUSED]" } else { "" };
            let title = format!(" {} — {}{} ", pane.title, status, paused_tag);

            let block = Block::default()
                .title(title)
                .borders(Borders::ALL)
                .border_style(border_style);

            let inner = block.inner(cell);
            f.render_widget(block, cell);

            let visible_height = inner.height as usize;
            let total = pane.lines.len();
            let start = output_window(total, visible_height, pane.scroll).start;

            let lines: Vec<Line> = pane
                .lines
                .iter()
                .skip(start)
                .take(visible_height)
                .map(|ll| Line::from(Span::styled(ll.text.clone(), ll.style)))
                .collect();

            f.render_widget(Paragraph::new(lines), inner);
        }
    }
}
