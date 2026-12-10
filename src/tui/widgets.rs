//! Widgets and layout helpers every tab shares, so scrolling, popups and
//! forms behave the same everywhere and a fix to one fixes all.

use std::ops::Range;

use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Style};
use ratatui::widgets::{Block, Borders, Clear, List, ListItem, ListState, Paragraph};

/// Draw a list whose row `cursor` is always on screen, however long the list.
pub fn cursor_list(f: &mut Frame, area: Rect, items: Vec<ListItem>, block: Block, cursor: usize) {
    let mut state = ListState::default().with_selected(Some(cursor));
    f.render_stateful_widget(List::new(items).block(block), area, &mut state);
}

/// First row to draw so `cursor` stays visible in `height` rows.
pub fn cursor_window_start(cursor: usize, height: usize) -> usize {
    if height == 0 {
        cursor
    } else {
        (cursor + 1).saturating_sub(height)
    }
}

/// The rows of a `total`-line output buffer to draw in `height` rows, when the
/// view is `scroll` lines back from the newest (0 = follow the end).
///
/// Every output pane (job tabs, log panes) scrolls this way: Up moves back in
/// time, Down moves forward, and scrolling past either end stops there.
pub fn output_window(total: usize, height: usize, scroll: usize) -> Range<usize> {
    let max_scroll = total.saturating_sub(height);
    let start = max_scroll - scroll.min(max_scroll);
    start..(start + height).min(total)
}

/// A `w` x `h` rectangle centered in `area`, never larger than `area`.
/// Drawing outside the frame buffer panics in ratatui, so every popup goes
/// through this.
pub fn centered(area: Rect, w: u16, h: u16) -> Rect {
    let w = w.min(area.width);
    let h = h.min(area.height);
    Rect::new(
        area.x + (area.width - w) / 2,
        area.y + (area.height - h) / 2,
        w,
        h,
    )
}

/// Clear a centered popup of `w` x `h` (clamped to `area`), draw `block`
/// around it, and return the inner area.
pub fn popup(f: &mut Frame, area: Rect, w: u16, h: u16, block: Block) -> Rect {
    let rect = centered(area, w, h);
    f.render_widget(Clear, rect);
    let inner = block.inner(rect);
    f.render_widget(block, rect);
    inner
}

/// Color for an operator notice, by what it reports.
pub fn notice_style(msg: &str) -> Style {
    let lower = msg.to_lowercase();
    if lower.contains("fail") || lower.contains("rolled back") || lower.contains("error") {
        Style::default().fg(Color::Red)
    } else if lower.starts_with("done")
        || lower.starts_with("exported")
        || lower.contains("applied;")
    {
        Style::default().fg(Color::Green)
    } else {
        Style::default().fg(Color::Yellow)
    }
}

/// One text field of a [`form`].
pub struct FormField<'a> {
    /// Shown in the field's border.
    pub label: &'a str,
    /// Current contents.
    pub value: &'a str,
    /// Draw `*` per character instead of the value.
    pub secret: bool,
}

/// Rows a form field takes: border, text, border.
const FIELD_ROWS: u16 = 3;

/// The fields that fit in `rows` slots, keeping `focused` in view.
fn field_window(count: usize, focused: usize, slots: usize) -> Range<usize> {
    let slots = slots.max(1).min(count);
    let start = cursor_window_start(focused, slots).min(count - slots);
    start..start + slots
}

/// Draw a vertical form of text fields with a key hint, in a popup sized to
/// fit them. When the terminal is too short for every field, the fields
/// around the focused one are shown and the hint says more are hidden, so
/// the operator always sees what they are typing.
pub fn form(
    f: &mut Frame,
    area: Rect,
    title: &str,
    fields: &[FormField],
    focused: usize,
    hint: &str,
) {
    if fields.is_empty() {
        return;
    }
    let width = (area.width * 2 / 3).max(50);
    let height = fields.len() as u16 * FIELD_ROWS + 4; // borders + hint
    let block = Block::default()
        .title(title.to_string())
        .borders(Borders::ALL)
        .border_style(Style::default().fg(Color::Yellow));
    let inner = popup(f, area, width, height, block);

    let slots = (inner.height.saturating_sub(2) / FIELD_ROWS) as usize;
    let shown = field_window(fields.len(), focused, slots);
    let hidden = fields.len() - shown.len();

    let mut constraints: Vec<Constraint> = shown
        .clone()
        .map(|_| Constraint::Length(FIELD_ROWS))
        .collect();
    constraints.push(Constraint::Min(0));
    constraints.push(Constraint::Length(1));
    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints(constraints)
        .split(inner);

    for (row, i) in shown.clone().enumerate() {
        let field = &fields[i];
        let is_focused = i == focused;
        let mut text = if field.secret {
            "*".repeat(field.value.chars().count())
        } else {
            field.value.to_string()
        };
        if is_focused {
            text.push('_');
        }
        let border = if is_focused {
            Style::default().fg(Color::Yellow)
        } else {
            Style::default().fg(Color::DarkGray)
        };
        f.render_widget(
            Paragraph::new(text).block(
                Block::default()
                    .title(format!(" {} ", field.label))
                    .borders(Borders::ALL)
                    .border_style(border),
            ),
            rows[row],
        );
    }

    let hint = if hidden > 0 {
        format!(
            "{hint}   (field {} of {}, ↑/↓ for the rest)",
            focused + 1,
            fields.len()
        )
    } else {
        hint.to_string()
    };
    f.render_widget(
        Paragraph::new(hint).style(Style::default().fg(Color::DarkGray)),
        rows[rows.len() - 1],
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use ratatui::Terminal;
    use ratatui::backend::TestBackend;

    #[test]
    fn output_window_follows_and_clamps() {
        assert_eq!(output_window(100, 10, 0), 90..100);
        assert_eq!(output_window(100, 10, 5), 85..95);
        assert_eq!(output_window(100, 10, 1000), 0..10);
        assert_eq!(output_window(3, 10, 2), 0..3);
    }

    #[test]
    fn field_window_keeps_focus_visible() {
        assert_eq!(field_window(9, 0, 4), 0..4);
        assert_eq!(field_window(9, 6, 4), 3..7);
        assert_eq!(field_window(9, 8, 4), 5..9);
        assert_eq!(field_window(3, 2, 10), 0..3);
        assert_eq!(field_window(9, 8, 0), 8..9);
    }

    #[test]
    fn popups_never_leave_the_frame() {
        let area = Rect::new(0, 0, 30, 8);
        let r = centered(area, 40, 10);
        assert!(r.width <= 30 && r.height <= 8);
    }

    #[test]
    fn a_nine_field_form_shows_the_focused_field_on_a_short_terminal() {
        let mut term = Terminal::new(TestBackend::new(80, 24)).unwrap();
        let values: Vec<String> = (0..9).map(|i| format!("value{i}")).collect();
        let fields: Vec<FormField> = values
            .iter()
            .map(|v| FormField {
                label: "L",
                value: v,
                secret: false,
            })
            .collect();
        term.draw(|f| form(f, f.area(), " T ", &fields, 8, "[Enter] go"))
            .unwrap();
        let screen: String = term
            .backend()
            .buffer()
            .content()
            .iter()
            .map(|c| c.symbol())
            .collect();
        assert!(screen.contains("value8_"), "focused field hidden");
        assert!(screen.contains("field 9 of 9"));
    }
}
