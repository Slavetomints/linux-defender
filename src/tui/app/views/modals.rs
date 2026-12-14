//! Modal dialogs and overlays: they take every key while open and draw on
//! top of whatever tab is showing.

use crate::tui::app::*;

/// Give `key` to the open modal, if any. Returns true if one took it.
pub(crate) fn handle_modal_key(app: &mut App, key: KeyCode) -> bool {
    // When the "add user" modal is open, route all keys to it.
    if app.user_input_active {
        match key {
            KeyCode::Esc => {
                app.user_input_active = false;
                app.user_input_buf.clear();
            }
            KeyCode::Enter => {
                let username = app.user_input_buf.trim().to_string();
                if !username.is_empty() && !app.authorized_users.contains(&username) {
                    app.authorized_users.push(username);
                }
                app.user_input_active = false;
                app.user_input_buf.clear();
            }
            KeyCode::Backspace => {
                app.user_input_buf.pop();
            }
            KeyCode::Char(c) => {
                app.user_input_buf.push(c);
            }
            _ => {}
        }
        return true;
    }

    // When a wizard is open, route all keys to it; Esc always closes.
    if let Some(ref mut wizard) = app.active_wizard {
        match key {
            KeyCode::Esc => {
                app.active_wizard = None;
            }
            _ => {
                if let crate::wizards::WizardAction::Close = wizard.handle_key(key) {
                    app.active_wizard = None;
                }
            }
        }
        return true;
    }

    // Credential input dialog for OpenCart / PrestaShop restores.
    if app.restore_cred_dialog.is_some() {
        match key {
            KeyCode::Esc => {
                app.restore_cred_dialog = None;
            }
            KeyCode::Tab | KeyCode::Down => {
                if let Some(ref mut dlg) = app.restore_cred_dialog {
                    let svc = dlg.service;
                    dlg.focused = dlg.focused.next(svc);
                }
            }
            KeyCode::BackTab | KeyCode::Up => {
                if let Some(ref mut dlg) = app.restore_cred_dialog {
                    dlg.focused = dlg.focused.prev();
                }
            }
            KeyCode::Enter => {
                if let Some(ref dlg) = app.restore_cred_dialog {
                    let svc = dlg.service;
                    let max_field = dlg.field_count() - 1;
                    if dlg.focused as usize == max_field {
                        // Validate required fields before submitting.
                        let missing = match svc {
                            // Splunk: admin pass(1)
                            RestoreCredService::Splunk => {
                                [1].iter().any(|&i| dlg.fields[i].trim().is_empty())
                            }
                            // OpenCart: DB user(1), DB pass(2), admin pass(7)
                            RestoreCredService::OpenCart => {
                                [1, 2, 7].iter().any(|&i| dlg.fields[i].trim().is_empty())
                            }
                            // PrestaShop: DB user(3), DB pass(4), admin pass(6)
                            RestoreCredService::PrestaShop => {
                                [3, 4, 6].iter().any(|&i| dlg.fields[i].trim().is_empty())
                            }
                        };
                        if missing {
                            // Required field empty: stay on the dialog. `return` here
                            // would exit the whole TUI.
                            return true;
                        }
                        // Last field confirmed — start restore.
                        let dialog = app.restore_cred_dialog.take().unwrap();
                        let service_id = match svc {
                            RestoreCredService::Splunk => "splunk",
                            RestoreCredService::OpenCart => "opencart",
                            RestoreCredService::PrestaShop => "prestashop",
                        };
                        let creds = dialog.into_credentials();
                        app.start_restore(service_id, Some(creds));
                    } else {
                        // Advance to next field.
                        if let Some(ref mut dlg) = app.restore_cred_dialog {
                            dlg.focused = dlg.focused.next(svc);
                        }
                    }
                }
            }
            KeyCode::Backspace => {
                if let Some(ref mut dlg) = app.restore_cred_dialog {
                    let idx = dlg.focused as usize;
                    dlg.fields[idx].pop();
                }
            }
            KeyCode::Char(c) => {
                if let Some(ref mut dlg) = app.restore_cred_dialog {
                    let idx = dlg.focused as usize;
                    dlg.fields[idx].push(c);
                }
            }
            _ => {}
        }
        return true;
    }

    if let Some(ref mut dlg) = app.router_config_dialog {
        match key {
            KeyCode::Esc => {
                app.router_config_dialog = None;
            }
            KeyCode::Tab | KeyCode::Down => {
                dlg.focused = (dlg.focused + 1).min(dlg.field_count() - 1);
            }
            KeyCode::BackTab | KeyCode::Up => {
                dlg.focused = dlg.focused.saturating_sub(1);
            }
            KeyCode::Enter => {
                let max_field = dlg.field_count() - 1;
                if dlg.focused == max_field {
                    let pass_idx = match dlg.step {
                        RouterDialogStep::Harden => 1,
                        RouterDialogStep::ConsoleLockdown => 0,
                    };
                    if dlg.fields[pass_idx].trim().is_empty() {
                        // Required password is empty; stay on dialog
                        return true;
                    }
                    let dialog = app.router_config_dialog.take().unwrap();
                    let (step_id, cli_args) = dialog.into_cli_args();
                    app.start_router(step_id, Some(cli_args));
                } else {
                    dlg.focused += 1;
                }
            }
            KeyCode::Backspace => {
                let idx = dlg.focused;
                dlg.fields[idx].pop();
            }
            KeyCode::Char(c) => {
                let idx = dlg.focused;
                dlg.fields[idx].push(c);
            }
            _ => {}
        }
        return true;
    }

    if app.net_revert_deadline.is_some() {
        let outcome = match key {
            KeyCode::Char('k') | KeyCode::Char('K') => {
                Some(crate::service_restore::network::keep_change())
            }
            KeyCode::Char('r') | KeyCode::Char('R') => {
                Some(crate::service_restore::network::revert_now())
            }
            _ => None,
        };
        if let Some(outcome) = outcome {
            app.net_revert_deadline = None;
            app.restore.push(match outcome {
                Ok(msg) => msg,
                Err(e) => format!("✗ {e}"),
            });
        }
        // Every other key is ignored while the choice is pending, so a
        // stray keypress cannot leave the tab and lose the prompt.
        return true;
    }

    if let Some(ref mut pending) = app.router_pending_confirm
        && pending.modal_open
    {
        match key {
            KeyCode::Char('y') | KeyCode::Char('Y') => {
                if !app.router.job.is_running() {
                    pending.modal_open = false;
                    app.start_router(
                        "confirm",
                        Some(crate::router::CliArgs {
                            confirm: true,
                            ..Default::default()
                        }),
                    );
                }
            }
            KeyCode::Esc => {
                pending.modal_open = false;
            }
            _ => {}
        }
        return true;
    }

    false
}

/// Draw every open overlay, topmost last.
pub(crate) fn render_overlays(f: &mut ratatui::Frame, size: Rect, app: &App) {
    // Wizard overlay renders on top of the full terminal area.
    if let Some(ref wizard) = app.active_wizard {
        wizard.render(f, size);
    }
    if let Some(ref dlg) = app.restore_cred_dialog {
        render_restore_cred_dialog(f, size, dlg);
    }
    if let Some(ref dlg) = app.router_config_dialog {
        render_router_config_dialog(f, size, dlg);
    }
    if let Some(ref pending) = app.router_pending_confirm
        && pending.modal_open
    {
        render_router_confirm_modal(f, size, pending);
    }
    if let Some(deadline) = app.net_revert_deadline {
        render_net_revert_modal(f, size, deadline);
    }
    // User input modal renders on top of everything.
    if app.user_input_active {
        render_user_input_modal(f, size, &app.user_input_buf);
    }
}

/// Render the "Add Authorized User" text-input modal overlay.
fn render_user_input_modal(f: &mut ratatui::Frame, area: Rect, buf: &str) {
    let popup = centered(area, 44, 5);

    f.render_widget(Clear, popup);

    let block = Block::default()
        .title(" Add Authorized User ")
        .borders(Borders::ALL)
        .border_style(
            Style::default()
                .fg(Color::Yellow)
                .add_modifier(Modifier::BOLD),
        );
    let inner = block.inner(popup);
    f.render_widget(block, popup);

    let lines = vec![
        Line::from(Span::styled(
            "Username:",
            Style::default().fg(Color::DarkGray),
        )),
        Line::from(Span::styled(
            format!("> {}_", buf),
            Style::default()
                .fg(Color::White)
                .add_modifier(Modifier::BOLD),
        )),
        Line::from(Span::styled(
            "[Enter] confirm  [Esc] cancel",
            Style::default().fg(Color::DarkGray),
        )),
    ];
    f.render_widget(Paragraph::new(lines), inner);
}

/// Render the credential input dialog shown before OpenCart / PrestaShop / Splunk restore.
fn render_restore_cred_dialog(f: &mut ratatui::Frame, area: Rect, dlg: &RestoreCredDialog) {
    let title = match dlg.service {
        RestoreCredService::Splunk => " Splunk Admin Credentials ",
        RestoreCredService::OpenCart => " OpenCart Credentials ",
        RestoreCredService::PrestaShop => " PrestaShop Credentials ",
    };
    let n = dlg.field_count();
    let focused = dlg.focused as usize;
    let fields = form_fields(n, |i| dlg.field_label(i), &dlg.fields);
    let hint = if focused == n - 1 {
        "[Tab/↓] prev field   [Enter] start restore   [Esc] cancel"
    } else {
        "[Tab/↓] next field   [↑] prev field   [Enter] advance   [Esc] cancel"
    };
    form(f, area, title, &fields, focused, hint);
}

/// Render the configuration input dialog for router Phase 1 / Phase 2 operations.
fn render_router_config_dialog(f: &mut ratatui::Frame, area: Rect, dlg: &RouterConfigDialog) {
    let title = match dlg.step {
        RouterDialogStep::Harden => " Phase 1: Router Hardening Configuration ",
        RouterDialogStep::ConsoleLockdown => " Phase 2: Console Lockdown (Nuke SSH) ",
    };
    let n = dlg.field_count();
    let fields = form_fields(n, |i| dlg.field_label(i), &dlg.fields);
    let hint = if dlg.focused == n - 1 {
        "[Tab/↓] prev field   [Enter] apply & run   [Esc] cancel"
    } else {
        "[Tab/↓] next field   [↑] prev field   [Enter] advance   [Esc] cancel"
    };
    form(f, area, title, &fields, dlg.focused, hint);
}

/// The first `n` dialog fields as form fields; any labelled "password" is masked.
fn form_fields<'a>(
    n: usize,
    label: impl Fn(usize) -> &'static str,
    values: &'a [String],
) -> Vec<FormField<'a>> {
    (0..n)
        .map(|i| {
            let label = label(i);
            FormField {
                label,
                value: values.get(i).map_or("", String::as_str),
                secret: label.to_lowercase().contains("password"),
            }
        })
        .collect()
}

/// The keep/revert prompt after a `--network` restore, with the time left
/// before systemd reverts it.
fn render_net_revert_modal(f: &mut ratatui::Frame, area: Rect, deadline: Instant) {
    let left = deadline.saturating_duration_since(Instant::now()).as_secs();
    let block = Block::default()
        .title(format!(" Network restore: reverts in {left}s "))
        .borders(Borders::ALL)
        .border_style(Style::default().fg(Color::Yellow));
    // Seven rows of content + borders; wide enough for the longest line.
    let inner = popup(f, area, (area.width * 3 / 5).max(66), 9, block);
    let lines = vec![
        Line::from(Span::styled(
            "The new IP addressing is live but not kept yet.",
            Style::default()
                .fg(Color::Yellow)
                .add_modifier(Modifier::BOLD),
        )),
        Line::from("Check the verify lines in the Service Restore log first."),
        Line::from(""),
        Line::from(vec![
            Span::styled(
                "[k] ",
                Style::default()
                    .fg(Color::Green)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::raw("keep it    "),
            Span::styled(
                "[r] ",
                Style::default().fg(Color::Red).add_modifier(Modifier::BOLD),
            ),
            Span::raw("revert now"),
        ]),
        Line::from(""),
        Line::from(Span::styled(
            "Doing nothing reverts it: the timer runs in systemd, not here.",
            Style::default().fg(Color::DarkGray),
        )),
    ];
    f.render_widget(Paragraph::new(lines), inner);
}

/// Render the commit-confirm pending modal dialog.
fn render_router_confirm_modal(f: &mut ratatui::Frame, area: Rect, pending: &RouterPendingConfirm) {
    let remaining_secs = pending
        .deadline
        .saturating_duration_since(Instant::now())
        .as_secs();
    let countdown = crate::router::format_countdown(remaining_secs);

    let title = format!(" VyOS Confirmation Required [Rollback in {}] ", countdown);
    let block = Block::default()
        .title(title)
        .borders(Borders::ALL)
        .border_style(Style::default().fg(Color::Yellow));
    // 13 rows of content + borders. The key hint sits right under the
    // warning so a short terminal cuts the instructions, never the keys.
    let inner = popup(f, area, (area.width * 2 / 3).max(60), 15, block);

    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(2), // Warning banner
            Constraint::Length(2), // Action keys hint
            Constraint::Length(3), // Countdown box
            Constraint::Length(5), // Verification instructions
            Constraint::Min(0),
        ])
        .split(inner);

    let warning_lines = vec![
        Line::from(vec![
            Span::styled(
                "⚠ WARNING: ",
                Style::default()
                    .fg(Color::Yellow)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::raw("Phase 1 changes are applied, but "),
            Span::styled(
                "NOT permanent!",
                Style::default().fg(Color::Red).add_modifier(Modifier::BOLD),
            ),
        ]),
        Line::from("VyOS will automatically roll back to previous settings unless confirmed."),
    ];
    f.render_widget(Paragraph::new(warning_lines), chunks[0]);

    let instructions = vec![
        Line::from(Span::styled(
            "Verification steps:",
            Style::default().add_modifier(Modifier::BOLD),
        )),
        Line::from("  1. Open a separate terminal window now."),
        Line::from("  2. Verify you can SSH into the router with the NEW password:"),
        Line::from(Span::styled(
            "     ssh vyos@172.17.0.1",
            Style::default().fg(Color::Cyan),
        )),
        Line::from("  3. Only confirm if login succeeds and access is verified!"),
    ];
    f.render_widget(Paragraph::new(instructions), chunks[3]);

    let timer_color = if remaining_secs < 60 {
        Color::Red
    } else {
        Color::Yellow
    };
    let timer_block = Block::default()
        .borders(Borders::ALL)
        .border_style(Style::default().fg(timer_color))
        .title(" Rollback Timer ");
    let timer_text = vec![Line::from(vec![
        Span::raw(" Time Remaining: "),
        Span::styled(
            format!("{} (mm:ss)", countdown),
            Style::default()
                .fg(timer_color)
                .add_modifier(Modifier::BOLD),
        ),
    ])];
    f.render_widget(Paragraph::new(timer_text).block(timer_block), chunks[2]);

    let hint = Line::from(vec![
        Span::styled(
            "[y] ",
            Style::default()
                .fg(Color::Green)
                .add_modifier(Modifier::BOLD),
        ),
        Span::raw("keep changes (confirm + save)   "),
        Span::styled(
            "[Esc] ",
            Style::default()
                .fg(Color::DarkGray)
                .add_modifier(Modifier::BOLD),
        ),
        Span::raw("hide dialog"),
    ]);
    f.render_widget(Paragraph::new(hint), chunks[1]);
}
