/// Mail AD integration (SSSD) wizard.
///
/// Steps: intro → check (runs `service-restore --sssd-mail
/// --sssd-mail-check`) → credentials → review → repair (runs
/// `service-restore --sssd-mail`). Both runs are this binary as a child on
/// the streaming runner, so the output is live and closing the wizard stops
/// it. Passwords reach the child through its environment, never its
/// command line.
use std::sync::{Arc, Mutex};

use crossterm::event::KeyCode;
use ratatui::Frame;
use ratatui::layout::Rect;
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::Paragraph;

use super::WizardAction;
use crate::service_restore::sssd_mail::{ADMIN_PASSWORD_ENV, TEST_PASSWORD_ENV};

/// Wizard progress step.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Step {
    /// What the wizard does; Enter runs the check.
    Intro,
    /// The check run.
    Checking,
    /// Optional credentials for a rejoin and the login test.
    Credentials,
    /// What the repair will run.
    Review,
    /// The repair run.
    Repairing,
}

/// Labels of the credential fields, in order.
const FIELDS: [&str; 4] = [
    "AD admin user (only for a rejoin)",
    "AD admin password",
    "Test user (AD account with a mailbox)",
    "Test user password",
];

/// Mail SSSD wizard state.
pub struct SssdMailWizard {
    /// Current step.
    step: Step,
    /// Credential field values (see [`FIELDS`]).
    fields: [String; 4],
    /// Focused credential field.
    focused: usize,
    /// Output of the running or finished child.
    exec_log: Option<Arc<Mutex<Vec<String>>>>,
    /// Set when the child exits.
    exec_done: Arc<Mutex<bool>>,
    /// The running child; dropping the wizard stops it.
    child: Option<super::ChildGuard>,
    /// Scroll offset for the log.
    log_scroll: usize,
}

impl Default for SssdMailWizard {
    fn default() -> Self {
        Self::new()
    }
}

/// `service-restore --sssd-mail` arguments for this binary. Passwords are
/// never among them.
fn command(exe: &str, check_only: bool, admin: &str, test_user: &str) -> Vec<String> {
    let mut args = vec![
        exe.to_string(),
        "service-restore".to_string(),
        "--sssd-mail".to_string(),
    ];
    if check_only {
        args.push("--sssd-mail-check".into());
    }
    if !admin.trim().is_empty() {
        args.extend(["--sssd-admin".into(), admin.trim().to_string()]);
    }
    if !test_user.trim().is_empty() {
        args.extend(["--sssd-test-user".into(), test_user.trim().to_string()]);
    }
    args
}

impl SssdMailWizard {
    /// A wizard at the intro step.
    pub fn new() -> Self {
        Self {
            step: Step::Intro,
            fields: Default::default(),
            focused: 0,
            exec_log: None,
            exec_done: Arc::new(Mutex::new(false)),
            child: None,
            log_scroll: 0,
        }
    }

    /// Render the wizard over `area`.
    pub fn render(&self, f: &mut Frame, area: Rect) {
        let inner = super::modal_popup(f, area, 75, 80, " Mail AD Integration (SSSD) ");
        match self.step {
            Step::Intro => {
                let lines = vec![
                    Line::from("Checks the mail box against its known-good AD setup:"),
                    Line::from("  join (realm list, adcli testjoin), sssd.conf, krb5.conf,"),
                    Line::from("  nsswitch, PAM, Dovecot auth, Postfix SASL, clock vs the DC."),
                    Line::from(""),
                    Line::from("The check changes nothing. A repair afterwards puts back only"),
                    Line::from("what drifted (from the backup when there is one) and rejoins"),
                    Line::from("only if the machine account is broken."),
                    Line::from(""),
                    Line::from(Span::styled(
                        " [Enter] run the check   [Esc] close",
                        Style::default().fg(Color::DarkGray),
                    )),
                ];
                f.render_widget(Paragraph::new(lines), inner);
            }
            Step::Credentials => {
                let mut lines = vec![
                    Line::from(
                        "All optional. The admin account is used only if a rejoin is needed;",
                    ),
                    Line::from("the test user checks the AD lookup and an IMAP login."),
                    Line::from(""),
                ];
                for (i, label) in FIELDS.iter().enumerate() {
                    let value = if label.contains("password") {
                        "*".repeat(self.fields[i].chars().count())
                    } else {
                        self.fields[i].clone()
                    };
                    let style = if i == self.focused {
                        Style::default()
                            .fg(Color::Yellow)
                            .add_modifier(Modifier::BOLD)
                    } else {
                        Style::default()
                    };
                    lines.push(Line::from(vec![
                        Span::styled(format!(" {label}: "), style),
                        Span::raw(value),
                    ]));
                }
                lines.push(Line::from(""));
                lines.push(Line::from(Span::styled(
                    " [↑↓/Tab] field   [Enter] next   [Esc] close",
                    Style::default().fg(Color::DarkGray),
                )));
                f.render_widget(Paragraph::new(lines), inner);
            }
            Step::Review => {
                let cmd = command("linux-defender", false, &self.fields[0], &self.fields[2]);
                let lines = vec![
                    Line::from(Span::styled(
                        "This changes the box: drifted files are replaced (old copies quarantined),",
                        Style::default().fg(Color::Yellow),
                    )),
                    Line::from(Span::styled(
                        "sssd, dovecot and postfix restart if their config changed.",
                        Style::default().fg(Color::Yellow),
                    )),
                    Line::from(""),
                    Line::from(format!("  {}", cmd.join(" "))),
                    Line::from(""),
                    Line::from(Span::styled(
                        " [Enter] repair now   [Esc] close",
                        Style::default().fg(Color::Red).add_modifier(Modifier::BOLD),
                    )),
                ];
                f.render_widget(Paragraph::new(lines), inner);
            }
            Step::Checking | Step::Repairing => {
                if let Some(ref log) = self.exec_log {
                    let done = *self.exec_done.lock().unwrap();
                    let help = if self.step == Step::Checking {
                        " [r] repair what drifted   any other key closes"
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
                    self.start(true);
                    self.step = Step::Checking;
                }
            }
            Step::Credentials => match key {
                KeyCode::Up => {
                    self.focused = self.focused.checked_sub(1).unwrap_or(FIELDS.len() - 1)
                }
                KeyCode::Down | KeyCode::Tab => self.focused = (self.focused + 1) % FIELDS.len(),
                KeyCode::Backspace => {
                    self.fields[self.focused].pop();
                }
                KeyCode::Char(c) => self.fields[self.focused].push(c),
                KeyCode::Enter => self.step = Step::Review,
                _ => {}
            },
            Step::Review => {
                if key == KeyCode::Enter {
                    self.start(false);
                    self.step = Step::Repairing;
                }
            }
            Step::Checking | Step::Repairing => {
                let done = *self.exec_done.lock().unwrap();
                match key {
                    KeyCode::Up => self.log_scroll = self.log_scroll.saturating_sub(1),
                    KeyCode::Down => self.log_scroll += 1,
                    KeyCode::Char('r') | KeyCode::Char('R')
                        if done && self.step == Step::Checking =>
                    {
                        self.step = Step::Credentials;
                    }
                    _ if done => return WizardAction::Close,
                    _ => {}
                }
            }
        }
        WizardAction::Continue
    }

    /// Run the check (`check_only`) or the repair as a streamed child.
    /// The repair takes the passwords out of the form into the child's
    /// environment.
    fn start(&mut self, check_only: bool) {
        let log: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        self.exec_done = Arc::new(Mutex::new(false));
        self.log_scroll = 0;
        let exe = std::env::current_exe()
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_else(|_| "linux-defender".into());
        let args = command(&exe, check_only, &self.fields[0], &self.fields[2]);
        let mut env: Vec<(&str, String)> = Vec::new();
        if !check_only {
            for (var, idx) in [(ADMIN_PASSWORD_ENV, 1), (TEST_PASSWORD_ENV, 3)] {
                let secret = std::mem::take(&mut self.fields[idx]);
                if !secret.is_empty() {
                    env.push((var, secret));
                }
            }
        }
        log.lock()
            .unwrap()
            .push(format!("→ Running: {}", args[1..].join(" ")));
        match super::spawn_to_log_env(&args, &env, &log, &self.exec_done) {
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
    fn passwords_never_reach_the_command_line() {
        let args = command("/usr/local/bin/linux-defender", false, " admin ", "alice");
        assert_eq!(
            args,
            [
                "/usr/local/bin/linux-defender",
                "service-restore",
                "--sssd-mail",
                "--sssd-admin",
                "admin",
                "--sssd-test-user",
                "alice"
            ]
        );
        let check = command("ld", true, "", "");
        assert_eq!(
            check,
            ["ld", "service-restore", "--sssd-mail", "--sssd-mail-check"]
        );
    }

    #[test]
    fn the_credentials_form_edits_the_focused_field() {
        let mut w = SssdMailWizard::new();
        w.step = Step::Credentials;
        for c in "adm".chars() {
            w.handle_key(KeyCode::Char(c));
        }
        w.handle_key(KeyCode::Tab);
        for c in "s3cret".chars() {
            w.handle_key(KeyCode::Char(c));
        }
        w.handle_key(KeyCode::Backspace);
        assert_eq!(w.fields[0], "adm");
        assert_eq!(w.fields[1], "s3cre");
        w.handle_key(KeyCode::Up);
        w.handle_key(KeyCode::Up);
        assert_eq!(w.focused, 3, "wraps");
        w.handle_key(KeyCode::Enter);
        assert_eq!(w.step, Step::Review);
    }

    #[test]
    fn after_the_check_r_goes_to_credentials_and_other_keys_close() {
        let mut w = SssdMailWizard::new();
        w.step = Step::Checking;
        w.exec_log = Some(Arc::new(Mutex::new(Vec::new())));
        *w.exec_done.lock().unwrap() = true;
        assert!(matches!(
            w.handle_key(KeyCode::Char('r')),
            WizardAction::Continue
        ));
        assert_eq!(w.step, Step::Credentials);
        w.step = Step::Checking;
        assert!(matches!(w.handle_key(KeyCode::Enter), WizardAction::Close));
    }
}
