/// TUI-native wizard framework.
///
/// Each wizard is a multi-step modal that stays inside ratatui's alternate
/// screen. No shell escape, no subprocess bash.
pub mod fail2ban;
/// Firewall assessment and hardening wizard.
pub mod firewall;
/// IPv6 static address configuration wizard.
pub mod ipv6;
/// nopCommerce check, repair and reinstall wizard.
pub mod nopcommerce;
/// Paranoia hardening tool wizard.
pub mod paranoia;
/// Sliver C2 implant hunter wizard.
pub mod sliver_hunt;
/// Splunk Universal Forwarder deployment wizard.
pub mod splunk_forwarder;
/// Mail AD integration (SSSD) check and repair wizard.
pub mod sssd_mail;

use std::sync::{Arc, Mutex};

use crossterm::event::KeyCode;
use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Clear, List, ListItem, Paragraph};

use crate::core::BoxType;

/// What the app should do after a wizard processes a keypress.
pub enum WizardAction {
    /// Keep the wizard open.
    Continue,
    /// Close the wizard and return to the Tools tab.
    Close,
}

/// Dispatcher enum over all available wizards.
pub enum ActiveWizard {
    /// fail2ban deployment wizard.
    Fail2Ban(fail2ban::Fail2BanWizard),
    /// Firewall assessment and hardening wizard.
    Firewall(firewall::FirewallWizard),
    /// IPv6 static address configuration wizard.
    Ipv6(ipv6::Ipv6Wizard),
    /// Splunk Universal Forwarder deployment wizard.
    SplunkForwarder(splunk_forwarder::SplunkForwarderWizard),
    /// Paranoia hardening tool wizard.
    Paranoia(paranoia::ParanoiaWizard),
    /// Sliver C2 implant hunter wizard.
    SliverHunt(sliver_hunt::SliverHuntWizard),
    /// Mail AD integration (SSSD) wizard.
    SssdMail(sssd_mail::SssdMailWizard),
    /// nopCommerce wizard.
    NopCommerce(nopcommerce::NopCommerceWizard),
}

impl ActiveWizard {
    /// Instantiate the wizard at `idx` in `ALL_WIZARDS`.
    pub fn new(idx: usize, box_type: BoxType) -> Option<Self> {
        match idx {
            0 => Some(ActiveWizard::Fail2Ban(fail2ban::Fail2BanWizard::new())),
            1 => Some(ActiveWizard::Firewall(firewall::FirewallWizard::new(
                box_type,
            ))),
            2 => Some(ActiveWizard::Ipv6(ipv6::Ipv6Wizard::new())),
            3 => Some(ActiveWizard::SplunkForwarder(
                splunk_forwarder::SplunkForwarderWizard::new(box_type),
            )),
            4 => Some(ActiveWizard::Paranoia(paranoia::ParanoiaWizard::new())),
            5 => Some(ActiveWizard::SliverHunt(
                sliver_hunt::SliverHuntWizard::new(),
            )),
            6 => Some(ActiveWizard::SssdMail(sssd_mail::SssdMailWizard::new())),
            7 => Some(ActiveWizard::NopCommerce(
                nopcommerce::NopCommerceWizard::new(),
            )),
            _ => None,
        }
    }

    /// Render the wizard as a modal overlay over `area`.
    pub fn render(&self, f: &mut Frame, area: Rect) {
        match self {
            ActiveWizard::Fail2Ban(w) => w.render(f, area),
            ActiveWizard::Firewall(w) => w.render(f, area),
            ActiveWizard::Ipv6(w) => w.render(f, area),
            ActiveWizard::SplunkForwarder(w) => w.render(f, area),
            ActiveWizard::Paranoia(w) => w.render(f, area),
            ActiveWizard::SliverHunt(w) => w.render(f, area),
            ActiveWizard::SssdMail(w) => w.render(f, area),
            ActiveWizard::NopCommerce(w) => w.render(f, area),
        }
    }

    /// Forward a key event to the active wizard.
    pub fn handle_key(&mut self, key: KeyCode) -> WizardAction {
        match self {
            ActiveWizard::Fail2Ban(w) => w.handle_key(key),
            ActiveWizard::Firewall(w) => w.handle_key(key),
            ActiveWizard::Ipv6(w) => w.handle_key(key),
            ActiveWizard::SplunkForwarder(w) => w.handle_key(key),
            ActiveWizard::Paranoia(w) => w.handle_key(key),
            ActiveWizard::SliverHunt(w) => w.handle_key(key),
            ActiveWizard::SssdMail(w) => w.handle_key(key),
            ActiveWizard::NopCommerce(w) => w.handle_key(key),
        }
    }
}

// ── Shared rendering helpers ──────────────────────────────────────────────────

/// Clear, draw a bordered modal, and return its inner content area.
pub(crate) fn modal_popup(
    f: &mut Frame,
    area: Rect,
    width_pct: u16,
    height_pct: u16,
    title: &str,
) -> Rect {
    let w = (area.width.saturating_mul(width_pct) / 100)
        .max(40)
        .min(area.width);
    let h = (area.height.saturating_mul(height_pct) / 100)
        .max(10)
        .min(area.height);
    let x = area.x + area.width.saturating_sub(w) / 2;
    let y = area.y + area.height.saturating_sub(h) / 2;
    let popup = Rect::new(x, y, w, h);

    f.render_widget(Clear, popup);

    let block = Block::default()
        .title(title.to_string())
        .borders(Borders::ALL)
        .border_style(
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        );
    let inner = block.inner(popup);
    f.render_widget(block, popup);
    inner
}

/// Render a scrollable execution log pane inside `area`.
pub(crate) fn render_exec_log(
    f: &mut Frame,
    area: Rect,
    log: &Arc<Mutex<Vec<String>>>,
    done: bool,
    scroll: usize,
) {
    render_exec_log_with_help(
        f,
        area,
        log,
        done,
        scroll,
        " ══ Execution complete — press any key to close ══",
    );
}

/// [`render_exec_log`] with `done_help` as the key hint once it finishes.
pub(crate) fn render_exec_log_with_help(
    f: &mut Frame,
    area: Rect,
    log: &Arc<Mutex<Vec<String>>>,
    done: bool,
    scroll: usize,
    done_help: &str,
) {
    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Min(0), Constraint::Length(2)])
        .split(area);

    let lines = log.lock().unwrap();
    let total = lines.len();
    let visible = rows[0].height as usize;
    let max_scroll = total.saturating_sub(visible);
    let start = scroll.min(max_scroll);

    let items: Vec<ListItem> = lines
        .iter()
        .skip(start)
        .take(visible)
        .map(|line| {
            let style = if line.starts_with("  ✓") || line.starts_with("══") {
                Style::default().fg(Color::Green)
            } else if line.starts_with("  ✗") || line.contains("ERROR") {
                Style::default().fg(Color::Red)
            } else if line.starts_with("→") {
                Style::default()
                    .fg(Color::Cyan)
                    .add_modifier(Modifier::BOLD)
            } else {
                Style::default().fg(Color::DarkGray)
            };
            ListItem::new(Line::from(Span::styled(line.clone(), style)))
        })
        .collect();
    drop(lines);

    let (title, border_style) = if done {
        (" Output (done) ", Style::default().fg(Color::Green))
    } else {
        (" Output (running…) ", Style::default().fg(Color::Yellow))
    };

    f.render_widget(
        List::new(items).block(
            Block::default()
                .title(title)
                .borders(Borders::ALL)
                .border_style(border_style),
        ),
        rows[0],
    );

    let help = if done {
        done_help
    } else {
        " [↑↓] scroll  [Esc] cancel"
    };
    f.render_widget(
        Paragraph::new(help).style(Style::default().fg(Color::DarkGray)),
        rows[1],
    );
}

// ── Shared execution helpers ──────────────────────────────────────────────────

/// A child process a wizard started. Dropping the guard (the wizard
/// closing, Esc included) stops the child's whole process group: SIGTERM
/// at once, SIGKILL after [`CHILD_KILL_GRACE`] if it is still alive. The
/// escalation runs on its own thread so closing never blocks the UI.
pub(crate) struct ChildGuard {
    /// The running child; the waiter thread takes it out once it exits.
    child: Arc<Mutex<Option<std::process::Child>>>,
}

/// How long a stopped child gets between SIGTERM and SIGKILL.
pub(crate) const CHILD_KILL_GRACE: std::time::Duration = std::time::Duration::from_secs(2);

/// Send `signal` to the process group led by `pid`.
fn signal_group(pid: u32, signal: libc::c_int) {
    // SAFETY: kill(2) takes plain integers and has no memory effects. The
    // group id is the child's pid because it was spawned with
    // process_group(0); a negative pid addresses the whole group.
    unsafe {
        libc::kill(-(pid as libc::pid_t), signal);
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let Some(pid) = self.child.lock().unwrap().as_ref().map(|c| c.id()) else {
            return;
        };
        signal_group(pid, libc::SIGTERM);
        let child = Arc::clone(&self.child);
        std::thread::spawn(move || {
            let deadline = std::time::Instant::now() + CHILD_KILL_GRACE;
            while std::time::Instant::now() < deadline {
                if child.lock().unwrap().is_none() {
                    return;
                }
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
            if child.lock().unwrap().is_some() {
                signal_group(pid, libc::SIGKILL);
            }
        });
    }
}

/// Run `args` with stdin closed and stream its output into `log` as it is
/// produced: stdout lines as `"  …"`, stderr lines as `"  [err] …"`. When
/// it exits, append the exit status and a "press any key" line and set
/// `done`. The child gets its own process group so the returned guard can
/// stop everything it started.
pub(crate) fn spawn_to_log(
    args: &[String],
    log: &Arc<Mutex<Vec<String>>>,
    done: &Arc<Mutex<bool>>,
) -> std::io::Result<ChildGuard> {
    spawn_to_log_env(args, &[], log, done)
}

/// [`spawn_to_log`] with extra environment variables for the child, the
/// way to hand it a secret without putting it on its command line.
pub(crate) fn spawn_to_log_env(
    args: &[String],
    env: &[(&str, String)],
    log: &Arc<Mutex<Vec<String>>>,
    done: &Arc<Mutex<bool>>,
) -> std::io::Result<ChildGuard> {
    use std::io::BufRead;
    use std::os::unix::process::CommandExt;
    use std::process::Stdio;

    let (program, rest) = args
        .split_first()
        .ok_or_else(|| std::io::Error::other("empty command"))?;
    let mut child = std::process::Command::new(program)
        .args(rest)
        .envs(env.iter().map(|(k, v)| (*k, v.as_str())))
        // stdin=null so a password prompt fails fast rather than hanging.
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0)
        .spawn()?;

    let pipes: [(Option<Box<dyn std::io::Read + Send>>, &'static str); 2] = [
        (
            child
                .stdout
                .take()
                .map(|p| Box::new(p) as Box<dyn std::io::Read + Send>),
            "  ",
        ),
        (
            child
                .stderr
                .take()
                .map(|p| Box::new(p) as Box<dyn std::io::Read + Send>),
            "  [err] ",
        ),
    ];
    let readers: Vec<std::thread::JoinHandle<()>> = pipes
        .into_iter()
        .filter_map(|(pipe, prefix)| pipe.map(|p| (p, prefix)))
        .map(|(pipe, prefix)| {
            let log = Arc::clone(log);
            std::thread::spawn(move || {
                let mut reader = std::io::BufReader::new(pipe);
                let mut buf = Vec::new();
                while reader.read_until(b'\n', &mut buf).is_ok_and(|n| n > 0) {
                    let text = String::from_utf8_lossy(&buf);
                    let line = text.trim_end();
                    if !line.trim().is_empty() {
                        log.lock().unwrap().push(format!("{prefix}{line}"));
                    }
                    buf.clear();
                }
            })
        })
        .collect();

    let slot = Arc::new(Mutex::new(Some(child)));
    let waiter_slot = Arc::clone(&slot);
    let log = Arc::clone(log);
    let done = Arc::clone(done);
    std::thread::spawn(move || {
        let status = loop {
            let polled = match waiter_slot.lock().unwrap().as_mut() {
                Some(c) => c.try_wait(),
                None => break None,
            };
            match polled {
                Ok(Some(status)) => break Some(status),
                Ok(None) => std::thread::sleep(std::time::Duration::from_millis(50)),
                Err(_) => break None,
            }
        };
        // Reaped: tell the guard there is nothing left to stop.
        waiter_slot.lock().unwrap().take();
        for r in readers {
            let _ = r.join();
        }
        let mut log = log.lock().unwrap();
        match status {
            Some(s) => log.push(format!(
                "  {} exit {}",
                if s.success() { "✓" } else { "✗" },
                s.code()
                    .map(|c| c.to_string())
                    .unwrap_or_else(|| "by signal".into())
            )),
            None => log.push("  ✗ lost track of the process".into()),
        }
        log.push(String::new());
        log.push("══ Done — press any key to close ══".into());
        drop(log);
        *done.lock().unwrap() = true;
    });
    Ok(ChildGuard { child: slot })
}

/// Run a command and append its stdout/stderr lines + exit status to `log`.
pub(crate) fn run_cmd_to_log(args: &[&str], log: &Arc<Mutex<Vec<String>>>) {
    if args.is_empty() {
        return;
    }
    match std::process::Command::new(args[0])
        .args(&args[1..])
        .output()
    {
        Ok(out) => {
            for line in String::from_utf8_lossy(&out.stdout).lines() {
                if !line.trim().is_empty() {
                    log.lock().unwrap().push(format!("  {}", line));
                }
            }
            for line in String::from_utf8_lossy(&out.stderr).lines() {
                if !line.trim().is_empty() {
                    log.lock().unwrap().push(format!("  [err] {}", line));
                }
            }
            let sym = if out.status.success() { "✓" } else { "✗" };
            let code = out.status.code().unwrap_or(-1);
            log.lock().unwrap().push(format!("  {} exit {}", sym, code));
        }
        Err(e) => {
            log.lock().unwrap().push(format!("  ERROR: {}", e));
        }
    }
}

/// Return `true` if a simple shell command exits 0.
pub(crate) fn cmd_succeeds(cmd: &str) -> bool {
    let parts: Vec<&str> = cmd.split_whitespace().collect();
    if parts.is_empty() {
        return false;
    }
    std::process::Command::new(parts[0])
        .args(&parts[1..])
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

/// Run a command silently and return its stdout.
pub(crate) fn cmd_output(args: &[&str]) -> String {
    if args.is_empty() {
        return String::new();
    }
    std::process::Command::new(args[0])
        .args(&args[1..])
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, Instant};

    /// Poll `cond` until it holds or `timeout` passes.
    fn wait_for(cond: impl Fn() -> bool, timeout: Duration) -> bool {
        let end = Instant::now() + timeout;
        while Instant::now() < end {
            if cond() {
                return true;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        cond()
    }

    /// `["a", "b"]` as owned strings.
    fn cmd(args: &[&str]) -> Vec<String> {
        args.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn output_shows_up_before_the_process_exits() {
        let log = Arc::new(Mutex::new(Vec::new()));
        let done = Arc::new(Mutex::new(false));
        let c = cmd(&[
            "sh",
            "-c",
            "echo first; echo oops >&2; sleep 2; echo second",
        ]);
        let _guard = spawn_to_log(&c, &log, &done).unwrap();
        assert!(wait_for(
            || log.lock().unwrap().iter().any(|l| l == "  first"),
            Duration::from_secs(1)
        ));
        assert!(!*done.lock().unwrap(), "still running");
        assert!(wait_for(|| *done.lock().unwrap(), Duration::from_secs(5)));
        let log = log.lock().unwrap();
        assert!(log.contains(&"  [err] oops".to_string()));
        let second = log.iter().position(|l| l == "  second").unwrap();
        let exit = log.iter().position(|l| l == "  ✓ exit 0").unwrap();
        assert!(second < exit, "exit line comes after all output");
    }

    #[test]
    fn dropping_the_guard_stops_the_whole_group() {
        let log = Arc::new(Mutex::new(Vec::new()));
        let done = Arc::new(Mutex::new(false));
        // The shell ignores TERM, so this exercises the SIGKILL fallback.
        // The pid file shows the backgrounded sleep (group member, not the
        // leader) dies too.
        let dir = tempfile::TempDir::new().unwrap();
        let pidfile = dir.path().join("bg.pid");
        let script = format!(
            "trap '' TERM; sleep 30 & echo $! > {}; wait",
            pidfile.display()
        );
        let guard = spawn_to_log(&cmd(&["sh", "-c", &script]), &log, &done).unwrap();
        assert!(wait_for(|| pidfile.exists(), Duration::from_secs(2)));
        let bg: i32 = std::fs::read_to_string(&pidfile)
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        drop(guard);
        assert!(
            wait_for(
                || *done.lock().unwrap(),
                CHILD_KILL_GRACE + Duration::from_secs(3)
            ),
            "killed and reaped"
        );
        assert!(
            log.lock()
                .unwrap()
                .iter()
                .any(|l| l == "  ✗ exit by signal")
        );
        // The orphaned sleep is reparented and reaped by init; give it a moment.
        assert!(
            wait_for(
                || !std::path::Path::new(&format!("/proc/{bg}")).exists()
                    || std::fs::read_to_string(format!("/proc/{bg}/stat"))
                        .is_ok_and(|s| s.contains(") Z ")),
                Duration::from_secs(3)
            ),
            "background member of the group is gone"
        );
    }

    #[test]
    fn every_catalog_wizard_opens() {
        for (i, def) in crate::tools::catalog::ALL_WIZARDS.iter().enumerate() {
            assert!(
                ActiveWizard::new(i, BoxType::General).is_some(),
                "{} at {i} has no ActiveWizard arm",
                def.name
            );
        }
        assert!(
            ActiveWizard::new(crate::tools::catalog::ALL_WIZARDS.len(), BoxType::General).is_none()
        );
    }

    #[test]
    fn a_missing_program_is_an_error_not_a_hang() {
        let log = Arc::new(Mutex::new(Vec::new()));
        let done = Arc::new(Mutex::new(false));
        assert!(spawn_to_log(&cmd(&["/nonexistent/linux-defender-test"]), &log, &done).is_err());
        assert!(spawn_to_log(&[], &log, &done).is_err());
    }
}
