//! The tabs that are "pick a step, run it, watch its output": Hardening,
//! Monitor, Backups and Service Restore are all one [`JobTabView`] with
//! different text. Router shares [`JobTab`] state and the output pane.

use crossterm::event::KeyCode;
use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, ListItem, Paragraph};

use super::View;
use crate::tui::app::{
    App, BACKUP_STEPS, HARDENING_STEPS, MONITOR_MODULES, RESTORE_SERVICES, RestoreCredDialog,
    RestoreCredService,
};
use crate::tui::jobs::JobSlot;
use crate::tui::widgets::{cursor_list, output_window};

/// Lines kept per output pane; older ones are dropped.
const OUTPUT_CAP: usize = 5000;
/// Lines PgUp / PgDn move the output.
const PAGE: usize = 5;

/// State of a tab that runs one step at a time and shows its output.
#[derive(Default)]
pub(crate) struct JobTab {
    /// Selected step.
    pub cursor: usize,
    /// Output of the current or last run.
    pub log: Vec<String>,
    /// Lines the output is scrolled back from the newest (0 = follow).
    pub scroll: usize,
    /// The running or last job.
    pub job: JobSlot<()>,
}

impl JobTab {
    /// Clear the output for a new run.
    pub fn begin(&mut self) {
        self.log.clear();
        self.scroll = 0;
    }

    /// Append an output line, dropping the oldest past [`OUTPUT_CAP`].
    pub fn push(&mut self, line: impl Into<String>) {
        self.log.push(line.into());
        if self.log.len() > OUTPUT_CAP {
            let extra = self.log.len() - OUTPUT_CAP;
            self.log.drain(..extra);
        }
        // Reading history: keep the same lines on screen.
        if self.scroll > 0 {
            self.scroll = (self.scroll + 1).min(self.log.len());
        }
    }

    /// Move the cursor over `len` steps (wrapping). Returns false for other keys.
    pub fn move_cursor(&mut self, key: KeyCode, len: usize) -> bool {
        if len == 0 {
            return false;
        }
        match key {
            KeyCode::Up => self.cursor = self.cursor.checked_sub(1).unwrap_or(len - 1),
            KeyCode::Down => self.cursor = (self.cursor + 1) % len,
            _ => return false,
        }
        true
    }

    /// Scroll the output: PgUp/`[` back, PgDn/`]` forward, Home oldest,
    /// End newest. Returns false for other keys.
    pub fn scroll_output(&mut self, key: KeyCode) -> bool {
        let max = self.log.len();
        match key {
            KeyCode::PageUp | KeyCode::Char('[') => self.scroll = (self.scroll + PAGE).min(max),
            KeyCode::PageDown | KeyCode::Char(']') => {
                self.scroll = self.scroll.saturating_sub(PAGE)
            }
            KeyCode::Home => self.scroll = max,
            KeyCode::End => self.scroll = 0,
            _ => return false,
        }
        true
    }
}

/// Color of an output line, from the markers modules and scripts print.
/// One rule for every output pane, so the same line looks the same anywhere.
pub(crate) fn output_style(s: &str) -> Style {
    let lower = s.to_lowercase();
    if s.starts_with("[CRIT") || s.starts_with("[HIGH") {
        Style::default().fg(Color::Red)
    } else if s.starts_with('✗')
        || s.starts_with("ERROR")
        || s.contains("[ERR ]")
        || lower.contains("error")
        || lower.contains("fail")
    {
        Style::default().fg(Color::Red).add_modifier(Modifier::BOLD)
    } else if s.starts_with("[MED")
        || s.contains("[WARN]")
        || s.starts_with("[!]")
        || lower.contains("warn")
    {
        Style::default().fg(Color::Yellow)
    } else if s.starts_with('✓')
        || s.starts_with("[✓]")
        || s.starts_with("Done")
        || s.contains("[ OK ]")
        || lower.contains("complete")
        || lower.contains("success")
    {
        Style::default().fg(Color::Green)
    } else if s.starts_with('→') || s.starts_with("[+]") || s.contains("[INFO]") {
        Style::default().fg(Color::Cyan)
    } else {
        Style::default()
    }
}

/// Draw a job's output pane: a hint while empty, else the window of lines
/// `tab.scroll` back from the newest.
pub(crate) fn render_output(
    f: &mut Frame,
    area: Rect,
    tab: &JobTab,
    border: Color,
    idle_hint: &str,
    running_hint: &str,
) {
    let title = if tab.scroll > 0 {
        format!(" Output [back {} lines; End: newest] ", tab.scroll)
    } else {
        " Output [PgUp/PgDn: scroll] ".to_string()
    };
    let block = Block::default()
        .title(title)
        .borders(Borders::ALL)
        .border_style(Style::default().fg(border));

    if tab.log.is_empty() {
        let msg = if tab.job.is_running() {
            running_hint
        } else {
            idle_hint
        };
        f.render_widget(
            Paragraph::new(msg)
                .block(block)
                .style(Style::default().fg(Color::DarkGray)),
            area,
        );
        return;
    }
    let inner = block.inner(area);
    f.render_widget(block, area);
    let lines: Vec<Line> = tab.log[output_window(tab.log.len(), inner.height as usize, tab.scroll)]
        .iter()
        .map(|s| Line::from(Span::styled(s.as_str(), output_style(s))))
        .collect();
    f.render_widget(Paragraph::new(lines), inner);
}

/// A step-list tab whose Enter runs the selected step.
pub(crate) struct JobTabView {
    /// List title when idle.
    title: &'static str,
    /// List title while a step runs.
    running_title: &'static str,
    /// Output hint before anything has run.
    idle_hint: &'static str,
    /// Output hint while a step runs but has printed nothing.
    running_hint: &'static str,
    /// (id, label) of each step.
    steps: &'static [(&'static str, &'static str)],
    /// The first this many steps need root and are tagged so.
    root_steps: usize,
    /// A line shown above the list.
    notice: Option<&'static str>,
    /// While a step runs, Up/Down scroll its output instead of the list.
    arrows_scroll_when_running: bool,
    /// This tab's state in [`App`].
    state: fn(&App) -> &JobTab,
    /// This tab's state in [`App`], mutably.
    state_mut: fn(&mut App) -> &mut JobTab,
    /// Start the step with this id.
    start: fn(&mut App, &'static str),
}

/// The Hardening tab.
pub(crate) static HARDENING: JobTabView = JobTabView {
    title: " Hardening Steps ",
    running_title: " Hardening Steps — running… ",
    idle_hint: "Select a step and press [Enter] to run.",
    running_hint: "Running…",
    steps: HARDENING_STEPS,
    root_steps: 2,
    notice: Some("[!] Steps 1-2 require root"),
    arrows_scroll_when_running: false,
    state: |a| &a.hardening,
    state_mut: |a| &mut a.hardening,
    start: App::start_hardening,
};

/// The Monitor tab.
pub(crate) static MONITOR: JobTabView = JobTabView {
    title: " Monitor Modules ",
    running_title: " Monitor — running… ",
    idle_hint: "Select a module and press [Enter] to run it",
    running_hint: "Running…",
    steps: MONITOR_MODULES,
    root_steps: 0,
    notice: None,
    arrows_scroll_when_running: true,
    state: |a| &a.monitor,
    state_mut: |a| &mut a.monitor,
    start: App::start_monitor,
};

/// The Backups tab.
pub(crate) static BACKUPS: JobTabView = JobTabView {
    title: " Backup Operations ",
    running_title: " Backups — running… ",
    idle_hint: "Select a backup operation and press [Enter] to run",
    running_hint: "Running…",
    steps: BACKUP_STEPS,
    root_steps: 0,
    notice: None,
    arrows_scroll_when_running: false,
    state: |a| &a.backups,
    state_mut: |a| &mut a.backups,
    start: App::start_backup,
};

/// The Service Restore tab.
pub(crate) static RESTORE: JobTabView = JobTabView {
    title: " Service Restore ",
    running_title: " Service Restore — running… ",
    idle_hint: "Select a service and press [Enter] to restore it",
    running_hint: "Restoring…",
    steps: RESTORE_SERVICES,
    root_steps: 0,
    notice: None,
    arrows_scroll_when_running: false,
    state: |a| &a.restore,
    state_mut: |a| &mut a.restore,
    start: start_restore_or_ask,
};

/// Restores that need credentials open the credential dialog first.
fn start_restore_or_ask(app: &mut App, service_id: &'static str) {
    let ask = match service_id {
        "splunk" => Some(RestoreCredService::Splunk),
        "opencart" => Some(RestoreCredService::OpenCart),
        "prestashop" => Some(RestoreCredService::PrestaShop),
        _ => None,
    };
    match ask {
        Some(svc) => app.restore_cred_dialog = Some(RestoreCredDialog::new(svc)),
        None => app.start_restore(service_id, None),
    }
}

impl View for JobTabView {
    fn handle_key(&self, app: &mut App, key: KeyCode) {
        let tab = (self.state_mut)(app);
        if self.arrows_scroll_when_running && tab.job.is_running() {
            match key {
                KeyCode::Up => tab.scroll = (tab.scroll + 1).min(tab.log.len()),
                KeyCode::Down => tab.scroll = tab.scroll.saturating_sub(1),
                _ => {}
            }
        }
        let arrows_taken = self.arrows_scroll_when_running
            && tab.job.is_running()
            && matches!(key, KeyCode::Up | KeyCode::Down);
        if arrows_taken || tab.move_cursor(key, self.steps.len()) || tab.scroll_output(key) {
            return;
        }
        if key == KeyCode::Enter && !tab.job.is_running() {
            let id = self.steps[tab.cursor].0;
            (self.start)(app, id);
        }
    }

    fn render(&self, f: &mut Frame, area: Rect, app: &mut App) {
        let tab = (self.state)(app);
        let running = tab.job.is_running();
        let cols = Layout::default()
            .direction(Direction::Horizontal)
            .constraints([Constraint::Percentage(35), Constraint::Percentage(65)])
            .split(area);

        let mut list_area = cols[0];
        if let Some(notice) = self.notice {
            let rows = Layout::default()
                .direction(Direction::Vertical)
                .constraints([Constraint::Length(2), Constraint::Min(0)])
                .split(cols[0]);
            f.render_widget(
                Paragraph::new(Span::styled(
                    notice,
                    Style::default()
                        .fg(Color::Yellow)
                        .add_modifier(Modifier::BOLD),
                )),
                rows[0],
            );
            list_area = rows[1];
        }

        let items: Vec<ListItem> = self
            .steps
            .iter()
            .enumerate()
            .map(|(i, (_, label))| {
                let is_cursor = i == tab.cursor;
                let prefix = if is_cursor { "▶ " } else { "  " };
                let root_tag = if i < self.root_steps { " [root]" } else { "" };
                let running_tag = if running && is_cursor { " ↻" } else { "" };
                let style = if is_cursor {
                    Style::default()
                        .fg(Color::Yellow)
                        .add_modifier(Modifier::BOLD)
                } else {
                    Style::default()
                };
                ListItem::new(Line::from(Span::styled(
                    format!("{prefix}{label}{root_tag}{running_tag}"),
                    style,
                )))
            })
            .collect();
        let (title, border) = if running {
            (self.running_title, Color::LightYellow)
        } else {
            (self.title, Color::Blue)
        };
        cursor_list(
            f,
            list_area,
            items,
            Block::default()
                .title(title)
                .borders(Borders::ALL)
                .border_style(Style::default().fg(border)),
            tab.cursor,
        );

        render_output(
            f,
            cols[1],
            tab,
            Color::Blue,
            self.idle_hint,
            self.running_hint,
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn output_is_capped_and_a_scrolled_view_stays_put() {
        let mut t = JobTab::default();
        for i in 0..OUTPUT_CAP + 10 {
            t.push(i.to_string());
        }
        assert_eq!(t.log.len(), OUTPUT_CAP);
        assert_eq!(t.log[0], "10");
        t.scroll_output(KeyCode::PageUp);
        t.push("new");
        assert_eq!(t.scroll, PAGE + 1);
        t.scroll_output(KeyCode::End);
        assert_eq!(t.scroll, 0);
    }

    #[test]
    fn the_same_line_gets_the_same_color_on_every_tab() {
        assert_eq!(output_style("✗ Error: boom").fg, Some(Color::Red));
        assert_eq!(output_style("✓ ssh restored").fg, Some(Color::Green));
        assert_eq!(output_style("[WARN] x").fg, Some(Color::Yellow));
        assert_eq!(output_style("[INFO] x").fg, Some(Color::Cyan));
    }
}
