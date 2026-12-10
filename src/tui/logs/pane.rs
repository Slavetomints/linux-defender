use std::collections::VecDeque;
use std::sync::mpsc::{self, Receiver, Sender};

use ratatui::style::{Color, Style};

pub const MAX_LINES: usize = 500;

#[derive(Debug, Clone)]
pub struct LogLine {
    pub text: String,
    pub style: Style,
}

/// Where a pane's lines come from.
#[derive(Debug, Clone)]
pub struct PaneSource {
    /// Log file candidates; the first that exists is tailed. Empty for the journal.
    pub paths: Vec<String>,
    /// Follow the systemd journal (`journalctl -f`) instead of a file.
    pub journal: bool,
    /// OR-filter: a line is included if it matches ANY of these substrings (case-insensitive).
    /// Empty vec means no filtering (include everything).
    pub filters: Vec<String>,
}

/// Where `journalctl` is looked for; the TUI runs with a minimal PATH under sudo.
pub const JOURNALCTL: [&str; 2] = ["/usr/bin/journalctl", "/bin/journalctl"];

impl PaneSource {
    /// Tail the first of `paths` that exists.
    pub fn files(paths: &[&str]) -> Self {
        Self {
            paths: paths.iter().map(|p| (*p).to_string()).collect(),
            journal: false,
            filters: Vec::new(),
        }
    }

    /// Follow the systemd journal.
    pub fn journal() -> Self {
        Self {
            paths: Vec::new(),
            journal: true,
            filters: Vec::new(),
        }
    }

    /// Keep only lines containing one of `filters` (case-insensitive).
    pub fn filtered(mut self, filters: &[&str]) -> Self {
        self.filters = filters.iter().map(|f| f.to_lowercase()).collect();
        self
    }
}

pub struct LogPane {
    pub title: &'static str,
    pub source: PaneSource,
    pub lines: VecDeque<LogLine>,
    /// Lines back from the newest; 0 follows new output.
    pub scroll: usize,
    pub paused: bool,
    pub active_path: Option<String>,
    pub rx: Receiver<String>,
    pub tx: Sender<String>,
}

impl LogPane {
    pub fn new(title: &'static str, source: PaneSource) -> Self {
        let (tx, rx) = mpsc::channel();
        let active_path = if source.journal {
            JOURNALCTL
                .iter()
                .find(|p| std::path::Path::new(p).exists())
                .map(|_| "journalctl -f".to_string())
        } else {
            source
                .paths
                .iter()
                .find(|p| std::path::Path::new(p.as_str()).exists())
                .cloned()
        };
        Self {
            title,
            source,
            lines: VecDeque::new(),
            scroll: 0,
            paused: false,
            active_path,
            rx,
            tx,
        }
    }

    /// Move new lines from the tail into the pane. Returns true if any arrived.
    pub fn drain(&mut self) -> bool {
        if self.paused {
            return false;
        }
        let mut changed = false;
        while let Ok(raw) = self.rx.try_recv() {
            changed = true;
            if !self.source.filters.is_empty() {
                let lower = raw.to_lowercase();
                if !self
                    .source
                    .filters
                    .iter()
                    .any(|f| lower.contains(f.as_str()))
                {
                    continue;
                }
            }
            let style = classify_line(&raw);
            self.lines.push_back(LogLine { text: raw, style });
            // Reading history: keep the same lines on screen as new ones arrive.
            if self.scroll > 0 {
                self.scroll += 1;
            }
            if self.lines.len() > MAX_LINES {
                self.lines.pop_front();
            }
            self.scroll = self.scroll.min(self.lines.len());
        }
        changed
    }

    /// One line back in time.
    pub fn scroll_up(&mut self) {
        self.scroll = (self.scroll + 1).min(self.lines.len());
    }

    /// One line forward; reaching the end follows new output again.
    pub fn scroll_down(&mut self) {
        self.scroll = self.scroll.saturating_sub(1);
    }

    /// Jump to the newest line and follow.
    pub fn scroll_to_bottom(&mut self) {
        self.scroll = 0;
    }
}

/// Return a display style for `line` based on severity keywords.
fn classify_line(line: &str) -> Style {
    let l = line.to_lowercase();
    if l.contains("error") || l.contains("crit") || l.contains("emerg") || l.contains("fail") {
        Style::default().fg(Color::Red)
    } else if l.contains("warn") {
        Style::default().fg(Color::Yellow)
    } else if l.contains("accept") || l.contains("started") || l.contains("success") {
        Style::default().fg(Color::Green)
    } else {
        Style::default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pane_with(n: usize) -> LogPane {
        let mut p = LogPane::new("t", PaneSource::files(&[]));
        for i in 0..n {
            p.tx.send(format!("line {i}")).unwrap();
        }
        p.drain();
        p
    }

    #[test]
    fn up_goes_back_and_down_returns_to_follow() {
        let mut p = pane_with(50);
        assert_eq!(p.scroll, 0);
        p.scroll_up();
        p.scroll_up();
        assert_eq!(p.scroll, 2);
        p.scroll_down();
        p.scroll_down();
        p.scroll_down();
        assert_eq!(p.scroll, 0);
    }

    #[test]
    fn new_lines_do_not_move_a_view_that_is_reading_history() {
        let mut p = pane_with(50);
        p.scroll_up();
        p.tx.send("new".into()).unwrap();
        p.drain();
        assert_eq!(p.scroll, 2, "view should stay on the same line");
        p.scroll_to_bottom();
        p.tx.send("newer".into()).unwrap();
        p.drain();
        assert_eq!(p.scroll, 0, "follow mode keeps following");
    }
}
