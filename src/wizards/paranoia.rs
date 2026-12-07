/// Paranoia hardening tool wizard.
///
/// Steps: check install → options → summary → execute.
use std::sync::{Arc, Mutex};

use crossterm::event::KeyCode;
use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, List, ListItem, Paragraph};

use super::WizardAction;

/// Path of the paranoia binary installed by its .deb package.
const PARANOIA_BIN: &str = "/usr/sbin/paranoia";

/// Phase names matching paranoia's `--from` argument.
const PHASE_NAMES: &[&str] = &[
    "1 — network",
    "2 — shell",
    "3 — preflight",
    "4 — accounts",
    "5 — lockdown",
    "6 — packages",
    "7 — firewall",
    "8 — audit",
    "9 — finish",
];

/// One toggleable flag in the options step.
struct Opt {
    /// Short flag name shown in the list.
    label: &'static str,
    /// One-line description shown next to the label.
    desc: &'static str,
    /// Exact CLI flag passed to paranoia.
    flag: &'static str,
}

/// All flags the user can toggle in the options step.
const OPTS: &[Opt] = &[
    Opt {
        label: "--no-apt",
        desc: "Report only — no package changes",
        flag: "--no-apt",
    },
    Opt {
        label: "--no-passwords",
        desc: "Skip password prompts (required for TUI execution)",
        flag: "--no-passwords",
    },
    Opt {
        label: "--verbose",
        desc: "Print per-step warnings and failed-command output",
        flag: "--verbose",
    },
    Opt {
        label: "--strict",
        desc: "Verify critical packages against freshly-downloaded signed .debs",
        flag: "--strict",
    },
    Opt {
        label: "--watch",
        desc: "Re-check every 60 s after the run (continuous; Esc to stop)",
        flag: "--watch",
    },
];

/// Wizard progress step.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Step {
    /// Step 1: display install status.
    CheckInstall,
    /// Step 2: toggle flags and choose start phase.
    Options,
    /// Step 3: review the command before executing.
    Summary,
    /// Step 4: running paranoia and streaming output.
    Executing,
}

/// Paranoia hardening wizard state.
pub struct ParanoiaWizard {
    /// Current wizard step.
    step: Step,
    /// True if the paranoia binary is present at `PARANOIA_BIN`.
    installed: bool,
    /// Enabled state for each entry in `OPTS`.
    enabled: [bool; 5],
    /// Cursor row in the options list (0..OPTS.len() = toggle rows, OPTS.len() = phase row).
    cursor: usize,
    /// 0-indexed into `PHASE_NAMES`; 0 means start at phase 1 (run everything).
    from_phase: usize,
    /// Shared log lines streamed from the background execution thread.
    exec_log: Option<Arc<Mutex<Vec<String>>>>,
    /// Set to `true` by the background thread when execution finishes.
    exec_done: Arc<Mutex<bool>>,
    /// Scroll offset for the execution log.
    log_scroll: usize,
}

impl ParanoiaWizard {
    /// Create a new wizard. Detects whether paranoia is installed.
    pub fn new() -> Self {
        // --no-passwords (index 1) is on by default: stdin is closed in the
        // TUI execution thread, so without it paranoia exits immediately when
        // it hits the password prompt.
        let mut enabled = [false; 5];
        enabled[1] = true;
        Self {
            step: Step::CheckInstall,
            installed: std::path::Path::new(PARANOIA_BIN).exists(),
            enabled,
            cursor: 0,
            from_phase: 0,
            exec_log: None,
            exec_done: Arc::new(Mutex::new(false)),
            log_scroll: 0,
        }
    }

    /// Render the wizard modal over `area`.
    pub fn render(&self, f: &mut Frame, area: Rect) {
        let inner = super::modal_popup(f, area, 75, 85, " Paranoia Hardening Tool ");
        match self.step {
            Step::CheckInstall => self.render_check(f, inner),
            Step::Options => self.render_options(f, inner),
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
        let note = if self.installed {
            format!("  → {}", PARANOIA_BIN)
        } else {
            "  → Download and install it from the Tools tab first".into()
        };

        let lines = vec![
            Line::from(""),
            Line::from(vec![
                Span::styled(
                    format!("  {} paranoia", sym),
                    style.add_modifier(Modifier::BOLD),
                ),
                Span::styled(
                    if self.installed {
                        "  (installed)".to_string()
                    } else {
                        "  (not found at /usr/sbin/paranoia)".to_string()
                    },
                    Style::default().fg(Color::DarkGray),
                ),
            ]),
            Line::from(""),
            Line::from(Span::styled(note, Style::default().fg(Color::DarkGray))),
            Line::from(""),
            Line::from(Span::styled(
                "  Paranoia changes networking, passwords, firewall, cron,",
                Style::default().fg(Color::DarkGray),
            )),
            Line::from(Span::styled(
                "  mounts and packages. Verify config.rs matches this environment",
                Style::default().fg(Color::DarkGray),
            )),
            Line::from(Span::styled(
                "  before running — a wrong IP or port will break scored services.",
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

    /// Render step 2: flag toggles and start-phase selector.
    fn render_options(&self, f: &mut Frame, area: Rect) {
        let rows = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Min(0), Constraint::Length(2)])
            .split(area);

        let mut items: Vec<ListItem> = OPTS
            .iter()
            .enumerate()
            .map(|(i, opt)| {
                let is_cur = self.cursor == i;
                let checked = self.enabled[i];
                let style = if is_cur {
                    Style::default()
                        .fg(Color::Yellow)
                        .add_modifier(Modifier::BOLD)
                } else {
                    Style::default()
                };
                ListItem::new(Line::from(Span::styled(
                    format!(
                        " {} [{}] {} — {}",
                        if is_cur { "▶" } else { " " },
                        if checked { "x" } else { " " },
                        opt.label,
                        opt.desc,
                    ),
                    style,
                )))
            })
            .collect();

        let phase_cur = self.cursor == OPTS.len();
        items.push(ListItem::new(Line::from(Span::styled(
            format!(
                " {}     Start from: [{}] (←→ to change)",
                if phase_cur { "▶" } else { " " },
                PHASE_NAMES[self.from_phase],
            ),
            if phase_cur {
                Style::default()
                    .fg(Color::Yellow)
                    .add_modifier(Modifier::BOLD)
            } else {
                Style::default()
            },
        ))));

        f.render_widget(
            List::new(items).block(
                Block::default()
                    .title(" Step 2/4 — Options ")
                    .borders(Borders::ALL)
                    .border_style(Style::default().fg(Color::Blue)),
            ),
            rows[0],
        );
        f.render_widget(
            Paragraph::new(
                " [↑↓] navigate  [Space] toggle  [←→] change phase  [Enter] next  [Esc] cancel",
            )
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
        let no_pass = self.enabled[1];

        let mut lines = vec![
            Line::from(""),
            Line::from(vec![
                Span::styled("  Command:  ", Style::default().fg(Color::DarkGray)),
                Span::raw(cmd.join(" ")),
            ]),
            Line::from(""),
        ];

        if !no_pass {
            lines.push(Line::from(Span::styled(
                "  WARNING: --no-passwords not set. The TUI closes stdin, so",
                Style::default().fg(Color::Yellow),
            )));
            lines.push(Line::from(Span::styled(
                "  paranoia will exit immediately at the first password prompt.",
                Style::default().fg(Color::Yellow),
            )));
            lines.push(Line::from(Span::styled(
                "  Run from a terminal instead, or go back and check --no-passwords.",
                Style::default().fg(Color::Yellow),
            )));
        } else {
            lines.push(Line::from(Span::styled(
                "  Password prompts skipped (some steps may be less effective).",
                Style::default().fg(Color::DarkGray),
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
                    self.step = Step::Options;
                }
            }
            Step::Options => {
                let total = OPTS.len() + 1;
                match key {
                    KeyCode::Up => {
                        self.cursor = self.cursor.checked_sub(1).unwrap_or(total - 1);
                    }
                    KeyCode::Down => {
                        self.cursor = (self.cursor + 1) % total;
                    }
                    KeyCode::Char(' ') if self.cursor < OPTS.len() => {
                        self.enabled[self.cursor] ^= true;
                    }
                    KeyCode::Left if self.cursor == OPTS.len() => {
                        self.from_phase = self
                            .from_phase
                            .checked_sub(1)
                            .unwrap_or(PHASE_NAMES.len() - 1);
                    }
                    KeyCode::Right if self.cursor == OPTS.len() => {
                        self.from_phase = (self.from_phase + 1) % PHASE_NAMES.len();
                    }
                    KeyCode::Enter => self.step = Step::Summary,
                    _ => {}
                }
            }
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

    /// Build the paranoia command line from the current option state.
    fn build_command(&self) -> Vec<String> {
        let mut args = vec![PARANOIA_BIN.to_string()];
        for (i, opt) in OPTS.iter().enumerate() {
            if self.enabled[i] {
                args.push(opt.flag.to_string());
            }
        }
        if self.from_phase > 0 {
            args.push(format!("--from={}", self.from_phase + 1));
        }
        args
    }

    /// Spawn a background thread that runs paranoia and streams its output to `exec_log`.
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
                // stdin=null so a password prompt fails fast rather than hanging.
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

impl Default for ParanoiaWizard {
    fn default() -> Self {
        Self::new()
    }
}
