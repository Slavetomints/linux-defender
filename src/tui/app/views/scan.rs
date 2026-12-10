//! Scan tab: module selection, findings list, finding detail and actions.

use super::View;
use crate::tui::app::*;

/// The Scan tab.
pub(super) struct Scan;

impl View for Scan {
    fn handle_key(&self, app: &mut App, key: KeyCode) {
        let on_modules = app.scan_focus == ScanFocus::Modules;
        let idle = !app.scan_job.is_running();
        match key {
            KeyCode::Esc if app.show_finding_detail => {
                app.show_finding_detail = false;
                app.action_feedback = None;
            }
            KeyCode::Up | KeyCode::Down => move_cursor(app, key),
            KeyCode::Enter => {
                if !on_modules && !app.display_findings().is_empty() {
                    app.show_finding_detail = !app.show_finding_detail;
                    app.action_feedback = None;
                }
            }
            KeyCode::Char('x') if app.show_finding_detail => run_finding_action(app),
            KeyCode::Char(' ') if on_modules && idle => {
                let i = app.scan_cursor;
                app.scan_selected[i] = !app.scan_selected[i];
            }
            KeyCode::Char('s') if on_modules => app.start_scan(),
            KeyCode::Char('S') if on_modules && idle => {
                // Ticks the remediating modules too: they quarantine keys,
                // crontabs and units, so never on one keypress.
                if app.confirm.confirm(
                    Confirmable::ScanAll,
                    format!(
                        "S runs ALL modules, including {} that quarantine or rewrite files",
                        REMEDIATING_MODULES.len()
                    ),
                ) {
                    app.scan_selected.fill(true);
                    app.start_scan();
                }
            }
            KeyCode::Char('a') if on_modules && idle => {
                let all_on = app.scan_selected.iter().all(|&b| b);
                app.scan_selected.fill(!all_on);
            }
            KeyCode::Char('w') => {
                app.auto_scan_enabled = !app.auto_scan_enabled;
                if app.auto_scan_enabled {
                    // Clear last-run times so all due modules start immediately.
                    app.auto_scan_last_run.clear();
                }
            }
            KeyCode::Char('e') if !on_modules => {
                app.action_feedback = Some(match app.export_ir_report() {
                    Ok(path) => format!("Exported: {path}"),
                    Err(e) => format!("Export failed: {e}"),
                });
            }
            KeyCode::Tab => {
                app.scan_focus = match app.scan_focus {
                    ScanFocus::Modules => ScanFocus::Findings,
                    ScanFocus::Findings => ScanFocus::Modules,
                };
            }
            _ => {}
        }
    }

    fn render(&self, f: &mut ratatui::Frame, area: Rect, app: &mut App) {
        render_scan(f, area, app);
    }
}

/// Up/Down in whichever pane has focus, wrapping at the ends.
fn move_cursor(app: &mut App, key: KeyCode) {
    let (cursor, len) = match app.scan_focus {
        ScanFocus::Modules => (&mut app.scan_cursor, SCAN_MODULES.len()),
        ScanFocus::Findings => {
            let n = app.display_findings().len();
            (&mut app.findings_cursor, n)
        }
    };
    if len == 0 {
        return;
    }
    *cursor = if key == KeyCode::Up {
        cursor.checked_sub(1).unwrap_or(len - 1)
    } else {
        (*cursor + 1) % len
    };
}

/// `x` on an open finding: show a manual step, or run its action in the
/// background after a confirming second press.
fn run_finding_action(app: &mut App) {
    let cursor = app.findings_cursor;
    let action = app
        .display_findings()
        .get(cursor)
        .and_then(|f| f.actions.first())
        .cloned();
    match action {
        None => {}
        // Nothing to run: show what to do, never mark it resolved.
        Some(crate::core::Action::Manual(desc)) => {
            app.action_feedback = Some(format!("Do by hand: {desc}"));
        }
        Some(action) => {
            if !app.confirm.confirm(
                Confirmable::FindingAction(cursor),
                format!("Run: {}?", action.description()),
            ) {
                return;
            }
            if app.action_job.is_running() {
                app.action_feedback =
                    Some("An action is still running; wait for it to finish".into());
                return;
            }
            // systemctl stop can take minutes (or forever on a hostile unit):
            // never run it on the UI thread.
            app.action_target = app.display_findings().get(cursor).map(|f| f.identity());
            app.action_feedback = Some(format!("Running: {}…", action.description()));
            app.action_job.start("action", move |_| {
                execute_action(&action).map_err(|e| e.to_string())
            });
        }
    }
}

/// Render the Scan tab: module checklist on the left, findings list on the right.
fn render_scan(f: &mut ratatui::Frame, area: Rect, app: &App) {
    let cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(35), Constraint::Percentage(65)])
        .split(area);

    // Left: module checklist
    let modules_focused = app.scan_focus == ScanFocus::Modules && !app.show_finding_detail;
    let title = if app.scan_job.is_running() {
        match app.scan_log.back() {
            Some(last) => format!(
                " Scan — {} — {} ",
                app.scan_progress,
                crate::core::truncate_chars(last, 40)
            ),
            None => format!(" Scan — {} ", app.scan_progress),
        }
    } else if app.auto_scan_enabled {
        " Scan Modules [AUTO ●30s ◑5m] ".to_string()
    } else {
        " Scan Modules ".to_string()
    };

    let items: Vec<ListItem> = SCAN_MODULES
        .iter()
        .enumerate()
        .map(|(i, (id, label, _, interval))| {
            let checked = app.scan_selected[i];
            let is_cursor = modules_focused && i == app.scan_cursor;
            let checkbox = if checked { "[✓]" } else { "[ ]" };
            let interval_tag = if app.auto_scan_enabled {
                match interval {
                    ScanInterval::Continuous => " ●",
                    ScanInterval::Frequent => " ◑",
                    ScanInterval::OnDemand => "",
                }
            } else {
                ""
            };
            let running_tag = if app.auto_scan_running.contains(id) {
                " ↻"
            } else {
                ""
            };
            let line_style = if is_cursor {
                Style::default()
                    .fg(Color::Yellow)
                    .add_modifier(Modifier::BOLD)
            } else if app.auto_scan_running.contains(id) {
                Style::default().fg(Color::Cyan)
            } else if checked {
                Style::default()
            } else {
                Style::default().fg(Color::DarkGray)
            };
            // `!` marks modules that quarantine, rewrite or stop things.
            let remediates = if REMEDIATING_MODULES.contains(id) {
                "! "
            } else {
                "  "
            };
            ListItem::new(Line::from(Span::styled(
                format!(
                    "{} {}{}{}{}",
                    checkbox, remediates, label, interval_tag, running_tag
                ),
                line_style,
            )))
        })
        .collect();

    let modules_border = if modules_focused {
        Style::default().fg(Color::Yellow)
    } else if app.scan_job.is_running() {
        Style::default().fg(Color::LightYellow)
    } else {
        Style::default().fg(Color::Blue)
    };

    cursor_list(
        f,
        cols[0],
        items,
        Block::default()
            .title(title)
            .borders(Borders::ALL)
            .border_style(modules_border),
        app.scan_cursor,
    );

    // Right: findings list (log-module diagnostic findings are suppressed)
    let findings_focused = app.scan_focus == ScanFocus::Findings && !app.show_finding_detail;
    let display_findings = app.display_findings();
    let findings_title = format!(" Findings ({}) ", display_findings.len());
    let findings_border = if findings_focused {
        Style::default().fg(Color::Yellow)
    } else {
        Style::default().fg(Color::Blue)
    };
    let findings_block = Block::default()
        .title(findings_title)
        .borders(Borders::ALL)
        .border_style(findings_border);

    if display_findings.is_empty() {
        let msg = if app.scan_job.is_running() {
            "Scanning…"
        } else {
            "No findings — [Tab] to module list, [s] to start scan"
        };
        f.render_widget(
            Paragraph::new(msg)
                .block(findings_block)
                .style(Style::default().fg(Color::DarkGray)),
            cols[1],
        );
    } else {
        let inner = findings_block.inner(cols[1]);
        f.render_widget(findings_block, cols[1]);

        let visible = inner.height as usize;
        // scroll so the cursor stays in view
        let start = if app.findings_cursor >= visible {
            app.findings_cursor + 1 - visible
        } else {
            0
        };

        let finding_items: Vec<ListItem> = display_findings
            .into_iter()
            .enumerate()
            .skip(start)
            .take(visible)
            .map(|(i, finding)| {
                let is_cursor = findings_focused && i == app.findings_cursor;
                let resolved_mark = if finding.resolved { "✓ " } else { "" };
                let base_style = if is_cursor {
                    Style::default()
                        .bg(Color::DarkGray)
                        .add_modifier(Modifier::BOLD)
                } else {
                    Style::default()
                };
                let module_prefix =
                    format!("{:<10}", crate::core::truncate_chars(finding.module, 10));
                let line = Line::from(vec![
                    Span::styled(
                        format!("[{}]", finding.severity.label()),
                        base_style
                            .fg(finding.severity.color())
                            .add_modifier(Modifier::BOLD),
                    ),
                    Span::styled(" ", base_style),
                    Span::styled(module_prefix, base_style.fg(Color::DarkGray)),
                    Span::styled(" ", base_style),
                    Span::styled(
                        format!("{:<7}", finding.verdict.label()),
                        base_style.fg(finding.verdict.color()),
                    ),
                    Span::styled(
                        if finding.seen > 1 {
                            format!(" {}{} ×{}", resolved_mark, finding.summary, finding.seen)
                        } else {
                            format!(" {}{}", resolved_mark, finding.summary)
                        },
                        base_style,
                    ),
                ]);
                ListItem::new(line)
            })
            .collect();

        f.render_widget(List::new(finding_items), inner);
    }

    // Detail overlay — drawn on top of the full scan area
    if app.show_finding_detail
        && let Some(finding) = app.display_findings().get(app.findings_cursor).copied()
    {
        render_finding_detail(f, area, finding);
    }
}

/// Render a centred floating overlay with full details for the selected finding.
fn render_finding_detail(f: &mut ratatui::Frame, area: Rect, finding: &Finding) {
    // Floating panel: 90% of the scan area, centred, never past its edges.
    let popup = centered(
        area,
        (area.width * 9 / 10).max(40),
        (area.height * 9 / 10).max(10),
    );

    f.render_widget(Clear, popup);

    let title = format!(
        " [{}] {} — {} ",
        finding.severity.label(),
        finding.verdict.label(),
        finding.module
    );
    let block = Block::default()
        .title(title)
        .borders(Borders::ALL)
        .border_style(
            Style::default()
                .fg(finding.verdict.color())
                .add_modifier(Modifier::BOLD),
        );
    let inner = block.inner(popup);
    f.render_widget(block, popup);

    // Build the content lines
    let mut lines: Vec<Line> = Vec::new();

    // Summary
    lines.push(Line::from(Span::styled(
        finding.summary.clone(),
        Style::default().add_modifier(Modifier::BOLD),
    )));
    lines.push(Line::from(""));

    // Timestamp
    {
        let label_width = 16usize;
        lines.push(Line::from(vec![
            Span::styled(
                format!("  {:<width$}", "found", width = label_width),
                Style::default().fg(Color::DarkGray),
            ),
            Span::styled(
                finding.timestamp.format("%H:%M:%S").to_string(),
                Style::default().fg(Color::DarkGray),
            ),
        ]));
    }
    lines.push(Line::from(""));

    // Path (if present) -- shown before detail so operators can copy it quickly
    if let Some(path) = &finding.path {
        let label_width = 16usize;
        lines.push(Line::from(vec![
            Span::styled(
                format!("  {:<width$}", "path", width = label_width),
                Style::default().fg(Color::DarkGray),
            ),
            Span::styled(
                sanitize(&path.display().to_string()),
                Style::default().fg(Color::Cyan),
            ),
        ]));
        lines.push(Line::from(""));
    }

    // Detail (extended narrative written by the detecting module)
    if !finding.detail.is_empty() {
        lines.push(Line::from(Span::styled(
            "── Detail ───────────────────────────────────────────────",
            Style::default().fg(Color::DarkGray),
        )));
        let wrap_width = inner.width.saturating_sub(4) as usize;
        for chunk in wrap_text(&finding.detail, wrap_width) {
            lines.push(Line::from(format!("  {}", chunk)));
        }
        lines.push(Line::from(""));
    }

    // Context rows
    if !finding.context.is_empty() {
        lines.push(Line::from(Span::styled(
            "── Context ──────────────────────────────────────────────",
            Style::default().fg(Color::DarkGray),
        )));
        for (label, value) in &finding.context {
            let label_width = 16usize;
            lines.push(Line::from(vec![
                Span::styled(
                    format!("  {:<width$}", label, width = label_width),
                    Style::default().fg(Color::DarkGray),
                ),
                Span::raw(value),
            ]));
        }
        lines.push(Line::from(""));
    }

    // Recommendation
    if !finding.recommendation.is_empty() {
        lines.push(Line::from(Span::styled(
            "── Recommendation ───────────────────────────────────────",
            Style::default().fg(Color::DarkGray),
        )));
        // word-wrap to panel width
        let wrap_width = inner.width.saturating_sub(4) as usize;
        for chunk in wrap_text(&finding.recommendation, wrap_width) {
            lines.push(Line::from(format!("  {}", chunk)));
        }
        lines.push(Line::from(""));
    }

    // Actions
    if !finding.actions.is_empty() {
        lines.push(Line::from(Span::styled(
            "── Actions ──────────────────────────────────────────────",
            Style::default().fg(Color::DarkGray),
        )));
        for action in &finding.actions {
            lines.push(Line::from(vec![
                Span::styled(
                    "  [x] ",
                    Style::default()
                        .fg(Color::Yellow)
                        .add_modifier(Modifier::BOLD),
                ),
                Span::raw(action.description()),
            ]));
        }
        lines.push(Line::from(""));
    }

    // Footer
    let resolved_str = if finding.resolved {
        "✓ Resolved"
    } else {
        "○ Not resolved"
    };
    lines.push(Line::from(vec![
        Span::styled(
            resolved_str,
            Style::default().fg(if finding.resolved {
                Color::Green
            } else {
                Color::DarkGray
            }),
        ),
        Span::raw("    "),
        Span::styled("[Esc] back", Style::default().fg(Color::DarkGray)),
        if !finding.actions.is_empty() {
            Span::styled("  [x] execute", Style::default().fg(Color::Yellow))
        } else {
            Span::raw("")
        },
    ]));

    f.render_widget(Paragraph::new(lines), inner);
}

/// Very simple word-wrapper: splits on spaces, respects `width`.
fn wrap_text(s: &str, width: usize) -> Vec<String> {
    if width == 0 {
        return vec![s.to_string()];
    }
    let mut lines = Vec::new();
    let mut current = String::new();
    for word in s.split_whitespace() {
        if current.is_empty() {
            current.push_str(word);
        } else if current.len() + 1 + word.len() <= width {
            current.push(' ');
            current.push_str(word);
        } else {
            lines.push(current.clone());
            current = word.to_string();
        }
    }
    if !current.is_empty() {
        lines.push(current);
    }
    lines
}
