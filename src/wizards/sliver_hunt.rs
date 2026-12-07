/// Sliver C2 implant hunter wizard.
///
/// Steps: check install → mode + options → summary → execute.
use std::sync::{Arc, Mutex};

use crossterm::event::KeyCode;
use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, List, ListItem, Paragraph};

use super::WizardAction;

/// Path of the sliver-hunt script installed by the Tools tab.
const SLIVER_BIN: &str = "/usr/local/bin/sliver-hunt";

/// Run mode: scan only vs scan and kill.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mode {
    /// YARA + heuristic detection only; no changes to the system.
    ScanOnly,
    /// Detect and remediate: kill processes, strip persistence, delete binaries.
    Kill,
}

/// Wizard progress step.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Step {
    /// Step 1: display install status.
    CheckInstall,
    /// Step 2: choose run mode and toggle options.
    ModeSelect,
    /// Step 3: review the command before executing.
    Summary,
    /// Step 4: running sliver-hunt and streaming output.
    Executing,
}

/// Sliver hunt wizard state.
pub struct SliverHuntWizard {
    /// Current wizard step.
    step: Step,
    /// True if the sliver-hunt binary is present at `SLIVER_BIN`.
    installed: bool,
    /// Selected run mode.
    mode: Mode,
    /// Cursor in the mode + options list (0=ScanOnly, 1=Kill, 2=include_suspect, 3=no_block).
    cursor: usize,
    /// `--include-suspect`: also remediate heuristic-only hits (requires Kill mode).
    include_suspect: bool,
    /// `--no-block`: skip iptables rules blocking C2 peer IPs.
    no_block: bool,
    /// Shared log lines streamed from the background execution thread.
    exec_log: Option<Arc<Mutex<Vec<String>>>>,
    /// Set to `true` by the background thread when execution finishes.
    exec_done: Arc<Mutex<bool>>,
    /// Scroll offset for the execution log.
    log_scroll: usize,
}

impl SliverHuntWizard {
    /// Create a new wizard. Detects whether sliver-hunt is installed.
    pub fn new() -> Self {
        Self {
            step: Step::CheckInstall,
            installed: std::path::Path::new(SLIVER_BIN).exists(),
            mode: Mode::ScanOnly,
            cursor: 0,
            include_suspect: false,
            no_block: false,
            exec_log: None,
            exec_done: Arc::new(Mutex::new(false)),
            log_scroll: 0,
        }
    }

    /// Render the wizard modal over `area`.
    pub fn render(&self, f: &mut Frame, area: Rect) {
        let inner = super::modal_popup(f, area, 75, 85, " Sliver C2 Hunt ");
        match self.step {
            Step::CheckInstall => self.render_check(f, inner),
            Step::ModeSelect => self.render_mode(f, inner),
            Step::Summary => self.render_summary(f, inner),
            Step::Executing => self.render_executing(f, inner),
        }
    }

    /// Render step 1: installation status.
    fn render_check(&self, f: &mut Frame, area: Rect) {
        let rows = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Min(0), Constraint::Length(2)])
            .split(area);

        let (sym, style) = if self.installed {
            ("✓", Style::default().fg(Color::Green))
        } else {
            ("✗", Style::default().fg(Color::Red))
        };

        let lines = vec![
            Line::from(""),
            Line::from(vec![
                Span::styled(
                    format!("  {} sliver-hunt", sym),
                    style.add_modifier(Modifier::BOLD),
                ),
                Span::styled(
                    if self.installed {
                        format!("  ({})", SLIVER_BIN)
                    } else {
                        "  (not found at /usr/local/bin/sliver-hunt)".into()
                    },
                    Style::default().fg(Color::DarkGray),
                ),
            ]),
            Line::from(""),
            Line::from(Span::styled(
                if self.installed {
                    "  → YARA + heuristic scan for Sliver C2 implants"
                } else {
                    "  → Download and install it from the Tools tab first"
                },
                Style::default().fg(Color::DarkGray),
            )),
            Line::from(""),
            Line::from(Span::styled(
                "  Needs root. If /srv/sliver.yar is missing, the tool will",
                Style::default().fg(Color::DarkGray),
            )),
            Line::from(Span::styled(
                "  download YARA rules from GitHub on first run.",
                Style::default().fg(Color::DarkGray),
            )),
        ];

        f.render_widget(
            Paragraph::new(lines).block(
                Block::default()
                    .title(" Step 1/4 — Installation Status ")
                    .borders(Borders::ALL)
                    .border_style(Style::default().fg(Color::Blue)),
            ),
            rows[0],
        );
        f.render_widget(
            Paragraph::new(if self.installed {
                " [Enter] continue  [Esc] cancel"
            } else {
                " [Esc] cancel"
            })
            .style(Style::default().fg(Color::DarkGray)),
            rows[1],
        );
    }

    /// Render step 2: mode radio and option checkboxes.
    fn render_mode(&self, f: &mut Frame, area: Rect) {
        let rows = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Min(0), Constraint::Length(2)])
            .split(area);

        let mode_rows: &[(&str, &str)] = &[
            (
                "Scan only",
                "YARA + heuristic detection, no changes (safe first pass)",
            ),
            (
                "Scan + kill",
                "Detect and remediate: kills processes, strips persistence, deletes binaries",
            ),
        ];

        let opt_rows: &[(&str, &str, bool)] = &[
            (
                "--include-suspect",
                "Also remediate heuristic-only hits (higher risk of false positives)",
                self.include_suspect,
            ),
            (
                "--no-block",
                "Skip iptables rules blocking C2 peer IPs",
                self.no_block,
            ),
        ];

        let mut items: Vec<ListItem> = Vec::new();

        items.push(ListItem::new(Line::from(Span::styled(
            " Mode:",
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        ))));

        for (i, (label, desc)) in mode_rows.iter().enumerate() {
            let is_cur = self.cursor == i;
            let selected = matches!((i, self.mode), (0, Mode::ScanOnly) | (1, Mode::Kill));
            let style = if is_cur {
                Style::default()
                    .fg(Color::Yellow)
                    .add_modifier(Modifier::BOLD)
            } else {
                Style::default()
            };
            items.push(ListItem::new(Line::from(Span::styled(
                format!(
                    " {} ({}) {} — {}",
                    if is_cur { "▶" } else { " " },
                    if selected { "●" } else { "○" },
                    label,
                    desc,
                ),
                style,
            ))));
        }

        items.push(ListItem::new(Line::from("")));
        items.push(ListItem::new(Line::from(Span::styled(
            " Options:",
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        ))));

        for (i, (flag, desc, checked)) in opt_rows.iter().enumerate() {
            let row = i + 2;
            let is_cur = self.cursor == row;
            let style = if is_cur {
                Style::default()
                    .fg(Color::Yellow)
                    .add_modifier(Modifier::BOLD)
            } else {
                Style::default()
            };
            items.push(ListItem::new(Line::from(Span::styled(
                format!(
                    " {} [{}] {} — {}",
                    if is_cur { "▶" } else { " " },
                    if *checked { "x" } else { " " },
                    flag,
                    desc,
                ),
                style,
            ))));
        }

        f.render_widget(
            List::new(items).block(
                Block::default()
                    .title(" Step 2/4 — Mode & Options ")
                    .borders(Borders::ALL)
                    .border_style(Style::default().fg(Color::Blue)),
            ),
            rows[0],
        );
        f.render_widget(
            Paragraph::new(" [↑↓] navigate  [Enter/Space] select/toggle  [Esc] cancel")
                .style(Style::default().fg(Color::DarkGray)),
            rows[1],
        );
    }

    /// Render step 3: review command and warnings before execution.
    fn render_summary(&self, f: &mut Frame, area: Rect) {
        let rows = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Min(0), Constraint::Length(2)])
            .split(area);

        let cmd = self.build_command();
        let kill = self.mode == Mode::Kill;

        let mut lines = vec![
            Line::from(""),
            Line::from(vec![
                Span::styled("  Command:  ", Style::default().fg(Color::DarkGray)),
                Span::raw(cmd.join(" ")),
            ]),
            Line::from(""),
        ];

        if kill {
            lines.push(Line::from(Span::styled(
                "  WARNING: Kill mode is destructive. It will kill processes,",
                Style::default().fg(Color::Yellow),
            )));
            lines.push(Line::from(Span::styled(
                "  edit system files, reinstall packages, and delete binaries.",
                Style::default().fg(Color::Yellow),
            )));
            lines.push(Line::from(Span::styled(
                "  Evidence is saved to /root/sliver_quarantine_<host>_<ts>/.",
                Style::default().fg(Color::DarkGray),
            )));
        } else {
            lines.push(Line::from(Span::styled(
                "  Scan only — no changes will be made to the system.",
                Style::default().fg(Color::Green),
            )));
        }

        f.render_widget(
            Paragraph::new(lines).block(
                Block::default()
                    .title(" Step 3/4 — Review ")
                    .borders(Borders::ALL)
                    .border_style(Style::default().fg(Color::Blue)),
            ),
            rows[0],
        );
        f.render_widget(
            Paragraph::new(" [Enter] execute  [Esc] cancel")
                .style(Style::default().fg(Color::Yellow)),
            rows[1],
        );
    }

    /// Render step 4: live execution log.
    fn render_executing(&self, f: &mut Frame, area: Rect) {
        if let Some(ref log) = self.exec_log {
            let done = *self.exec_done.lock().unwrap();
            super::render_exec_log(f, area, log, done, self.log_scroll);
        }
    }

    /// Handle a keypress and return whether the wizard should close.
    pub fn handle_key(&mut self, key: KeyCode) -> WizardAction {
        match self.step {
            Step::CheckInstall => {
                if key == KeyCode::Enter && self.installed {
                    self.step = Step::ModeSelect;
                }
            }
            Step::ModeSelect => match key {
                KeyCode::Up => {
                    self.cursor = self.cursor.checked_sub(1).unwrap_or(3);
                }
                KeyCode::Down => {
                    self.cursor = (self.cursor + 1) % 4;
                }
                KeyCode::Enter | KeyCode::Char(' ') => match self.cursor {
                    0 => {
                        self.mode = Mode::ScanOnly;
                        self.step = Step::Summary;
                    }
                    1 => {
                        self.mode = Mode::Kill;
                        self.step = Step::Summary;
                    }
                    2 => self.include_suspect ^= true,
                    3 => self.no_block ^= true,
                    _ => {}
                },
                _ => {}
            },
            Step::Summary => {
                if key == KeyCode::Enter {
                    self.start_execution();
                    self.step = Step::Executing;
                }
            }
            Step::Executing => {
                let done = *self.exec_done.lock().unwrap();
                match key {
                    KeyCode::Up => {
                        self.log_scroll = self.log_scroll.saturating_sub(1);
                    }
                    KeyCode::Down => {
                        self.log_scroll += 1;
                    }
                    _ if done => return WizardAction::Close,
                    _ => {}
                }
            }
        }
        WizardAction::Continue
    }

    /// Build the sliver-hunt command line from the current option state.
    fn build_command(&self) -> Vec<String> {
        let mut args = vec![SLIVER_BIN.to_string()];
        if self.mode == Mode::Kill {
            args.push("--kill".into());
            args.push("--yes".into());
        }
        if self.include_suspect {
            args.push("--include-suspect".into());
        }
        if self.no_block {
            args.push("--no-block".into());
        }
        args
    }

    /// Spawn a background thread that runs sliver-hunt and streams its output to `exec_log`.
    fn start_execution(&mut self) {
        let log: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let done = Arc::clone(&self.exec_done);
        let lc = Arc::clone(&log);
        let cmd = self.build_command();

        std::thread::spawn(move || {
            macro_rules! push {
                ($s:expr) => {
                    lc.lock().unwrap().push($s.to_string())
                };
            }

            push!(format!("→ Running: {}", cmd.join(" ")));

            let result = std::process::Command::new(&cmd[0])
                .args(&cmd[1..])
                .stdin(std::process::Stdio::null())
                .output();

            match result {
                Ok(out) => {
                    for line in String::from_utf8_lossy(&out.stdout).lines() {
                        if !line.trim().is_empty() {
                            lc.lock().unwrap().push(format!("  {}", line));
                        }
                    }
                    for line in String::from_utf8_lossy(&out.stderr).lines() {
                        if !line.trim().is_empty() {
                            lc.lock().unwrap().push(format!("  [err] {}", line));
                        }
                    }
                    let sym = if out.status.success() { "✓" } else { "✗" };
                    push!(format!(
                        "  {} exit {}",
                        sym,
                        out.status.code().unwrap_or(-1)
                    ));
                }
                Err(e) => push!(format!("  ERROR: {}", e)),
            }

            push!("");
            push!("══ Done — press any key to close ══");
            *done.lock().unwrap() = true;
        });

        self.exec_log = Some(log);
    }
}

impl Default for SliverHuntWizard {
    fn default() -> Self {
        Self::new()
    }
}
