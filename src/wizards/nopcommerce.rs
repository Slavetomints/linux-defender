/// nopCommerce (Ecom) wizard.
///
/// Steps: intro → check (`service-restore --nopcommerce --nopcommerce-check`)
/// → choose repair or reinstall → review → run. Both runs are this binary as
/// a child on the streaming runner, so the output is live and closing the
/// wizard stops it. The database password stays in appsettings.json on the
/// box; the wizard never asks for it.
use std::sync::{Arc, Mutex};

use crossterm::event::KeyCode;
use ratatui::Frame;
use ratatui::layout::Rect;
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::Paragraph;

use super::WizardAction;

/// Wizard progress step.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Step {
    /// What the wizard does; Enter runs the check.
    Intro,
    /// The check run.
    Checking,
    /// What the chosen run will do.
    Review,
    /// The repair or reinstall run.
    Running,
}

/// What to run after the check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Action {
    /// Put back what drifted.
    Repair,
    /// Reinstall the pinned release, then repair.
    Reinstall,
}

/// nopCommerce wizard state.
pub struct NopCommerceWizard {
    /// Current step.
    step: Step,
    /// Chosen after the check.
    action: Action,
    /// Output of the running or finished child.
    exec_log: Option<Arc<Mutex<Vec<String>>>>,
    /// Set when the child exits.
    exec_done: Arc<Mutex<bool>>,
    /// The running child; dropping the wizard stops it.
    child: Option<super::ChildGuard>,
    /// Scroll offset for the log.
    log_scroll: usize,
}

impl Default for NopCommerceWizard {
    fn default() -> Self {
        Self::new()
    }
}

/// `service-restore --nopcommerce` arguments for this binary.
fn command(exe: &str, action: Option<Action>) -> Vec<String> {
    let mut args = vec![
        exe.to_string(),
        "service-restore".to_string(),
        "--nopcommerce".to_string(),
    ];
    match action {
        None => args.push("--nopcommerce-check".into()),
        Some(Action::Repair) => {}
        Some(Action::Reinstall) => args.push("--nopcommerce-reinstall".into()),
    }
    args
}

impl NopCommerceWizard {
    /// A wizard at the intro step.
    pub fn new() -> Self {
        Self {
            step: Step::Intro,
            action: Action::Repair,
            exec_log: None,
            exec_done: Arc::new(Mutex::new(false)),
            child: None,
            log_scroll: 0,
        }
    }

    /// Render the wizard over `area`.
    pub fn render(&self, f: &mut Frame, area: Rect) {
        let inner = super::modal_popup(f, area, 75, 80, " nopCommerce (Ecom) ");
        let dim = Style::default().fg(Color::DarkGray);
        match self.step {
            Step::Intro => {
                let lines = vec![
                    Line::from(
                        "Checks the store against how Ecom ran it: the unit, nginx and TLS,",
                    ),
                    Line::from(
                        "SELinux httpd_can_network_connect, firewalld http/https, owner and",
                    ),
                    Line::from("modes, and the MSSQL link (TCP, then a real sqlcmd login)."),
                    Line::from(""),
                    Line::from(
                        "The check changes nothing. Afterwards you can repair what drifted,",
                    ),
                    Line::from("or reinstall the pinned release under the existing App_Data."),
                    Line::from(""),
                    Line::from(Span::styled(" [Enter] run the check   [Esc] close", dim)),
                ];
                f.render_widget(Paragraph::new(lines), inner);
            }
            Step::Review => {
                let what = match self.action {
                    Action::Repair => {
                        "Puts back only what drifted (old files quarantined) and restarts what it touched."
                    }
                    Action::Reinstall => {
                        "Downloads the pinned release (~150 MB), moves the old tree aside, keeps App_Data and wwwroot/images."
                    }
                };
                let cmd = command("linux-defender", Some(self.action));
                let lines = vec![
                    Line::from(Span::styled(what, Style::default().fg(Color::Yellow))),
                    Line::from(""),
                    Line::from(format!("  {}", cmd.join(" "))),
                    Line::from(""),
                    Line::from(Span::styled(
                        " [Enter] run now   [Esc] close",
                        Style::default().fg(Color::Red).add_modifier(Modifier::BOLD),
                    )),
                ];
                f.render_widget(Paragraph::new(lines), inner);
            }
            Step::Checking | Step::Running => {
                if let Some(ref log) = self.exec_log {
                    let done = *self.exec_done.lock().unwrap();
                    let help = if self.step == Step::Checking {
                        " [r] repair   [i] reinstall   any other key closes"
                    } else {
                        " ══ Finished — press any key to close ══"
                    };
                    super::render_exec_log_with_help(f, inner, log, done, self.log_scroll, help);
                }
            }
        }
    }

    /// Handle a key.
    pub fn handle_key(&mut self, key: KeyCode) -> WizardAction {
        match self.step {
            Step::Intro => {
                if key == KeyCode::Enter {
                    self.start(None);
                    self.step = Step::Checking;
                }
            }
            Step::Review => {
                if key == KeyCode::Enter {
                    self.start(Some(self.action));
                    self.step = Step::Running;
                }
            }
            Step::Checking | Step::Running => {
                let done = *self.exec_done.lock().unwrap();
                let checked = done && self.step == Step::Checking;
                match key {
                    KeyCode::Up => self.log_scroll = self.log_scroll.saturating_sub(1),
                    KeyCode::Down => self.log_scroll += 1,
                    KeyCode::Char('r') | KeyCode::Char('R') if checked => {
                        self.action = Action::Repair;
                        self.step = Step::Review;
                    }
                    KeyCode::Char('i') | KeyCode::Char('I') if checked => {
                        self.action = Action::Reinstall;
                        self.step = Step::Review;
                    }
                    _ if done => return WizardAction::Close,
                    _ => {}
                }
            }
        }
        WizardAction::Continue
    }

    /// Run the check (`None`) or `action` as a streamed child.
    fn start(&mut self, action: Option<Action>) {
        let log: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        self.exec_done = Arc::new(Mutex::new(false));
        self.log_scroll = 0;
        let exe = std::env::current_exe()
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_else(|_| "linux-defender".into());
        let args = command(&exe, action);
        log.lock()
            .unwrap()
            .push(format!("→ Running: {}", args[1..].join(" ")));
        match super::spawn_to_log(&args, &log, &self.exec_done) {
            Ok(guard) => self.child = Some(guard),
            Err(e) => {
                let mut l = log.lock().unwrap();
                l.push(format!("  ERROR: {e}"));
                l.push("══ Done — press any key to close ══".into());
                drop(l);
                *self.exec_done.lock().unwrap() = true;
            }
        }
        self.exec_log = Some(log);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_step_runs_the_matching_flags() {
        assert_eq!(
            command("ld", None),
            [
                "ld",
                "service-restore",
                "--nopcommerce",
                "--nopcommerce-check"
            ]
        );
        assert_eq!(
            command("ld", Some(Action::Repair)),
            ["ld", "service-restore", "--nopcommerce"]
        );
        assert_eq!(
            command("ld", Some(Action::Reinstall)),
            [
                "ld",
                "service-restore",
                "--nopcommerce",
                "--nopcommerce-reinstall"
            ]
        );
    }

    #[test]
    fn after_the_check_r_and_i_choose_and_other_keys_close() {
        let checked = || {
            let mut w = NopCommerceWizard::new();
            w.step = Step::Checking;
            w.exec_log = Some(Arc::new(Mutex::new(Vec::new())));
            *w.exec_done.lock().unwrap() = true;
            w
        };
        let mut w = checked();
        w.handle_key(KeyCode::Char('i'));
        assert_eq!((w.step, w.action), (Step::Review, Action::Reinstall));
        let mut w = checked();
        w.handle_key(KeyCode::Char('r'));
        assert_eq!((w.step, w.action), (Step::Review, Action::Repair));
        assert!(matches!(
            checked().handle_key(KeyCode::Enter),
            WizardAction::Close
        ));
    }
}
