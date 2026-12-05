//! Palo Alto PAN-OS default firewall configuration generator wizard.
//!
//! Collects team number, management workstation IPs, zones, interfaces, and
//! security feature toggles, then generates the complete PAN-OS CLI configuration
//! script (`PAConfig_<timestamp>.txt`) under `/etc/linux-defender/palo-alto/`.

use std::path::Path;

use chrono::Local;
use crossterm::event::KeyCode;
use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, List, ListItem, Paragraph, Wrap};

use crate::tools::palo_alto::{DefaultConfigOptions, PA_OUTPUT_DIR, generate_default_config};

use super::WizardAction;

/// Canonical output directory for Palo Alto generated scripts.
pub const PA_AUDIT_DIR: &str = PA_OUTPUT_DIR;

/// Total number of interactive rows in the wizard form (7 text + 8 toggles).
const FIELD_COUNT: usize = 15;

/// Wizard screen state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Step {
    /// Collecting parameters and feature toggles.
    Configure,
    /// Generation and write succeeded; showing path and paste instructions.
    ExportDone,
}

/// Palo Alto PAN-OS default configuration generator wizard state.
pub struct PaloAltoWizard {
    /// Current wizard screen state.
    step: Step,
    /// Team number input string (`0..=20`, required).
    team_input: String,
    /// Configurable parameters and toggles.
    opts: DefaultConfigOptions,
    /// Active row index (`0..FIELD_COUNT`).
    cursor: usize,
    /// Full path to the generated script once written.
    export_path: Option<String>,
    /// Number of CLI command lines written.
    exported_line_count: usize,
    /// Validation or I/O error message, if any.
    error_msg: Option<String>,
}

impl PaloAltoWizard {
    /// Create a new Palo Alto default config generator wizard with no team pre-filled.
    pub fn new() -> Self {
        Self::with_team(None)
    }

    /// Create a new wizard optionally pre-populating the CCDC team number.
    pub fn with_team(team: Option<u8>) -> Self {
        let defaults = DefaultConfigOptions::with_team(team.unwrap_or(1));
        Self {
            step: Step::Configure,
            team_input: team.map(|t| t.to_string()).unwrap_or_default(),
            opts: defaults,
            cursor: 0,
            export_path: None,
            exported_line_count: 0,
            error_msg: None,
        }
    }

    /// Return the path of the exported `PAConfig_<timestamp>.txt` file, if generated.
    pub fn export_path(&self) -> Option<&str> {
        self.export_path.as_deref()
    }

    /// Parse and validate `team_input` as `0..=20`.
    fn parsed_team(&self) -> Result<u8, String> {
        let trimmed = self.team_input.trim();
        if trimmed.is_empty() {
            return Err("CCDC Team Number (0 for practice, 1-20) is required.".to_string());
        }
        let val: u8 = trimmed
            .parse()
            .map_err(|_| format!("Invalid team number '{}': enter 0-20.", trimmed))?;
        if val > 20 {
            return Err(format!("Team number {} out of range: enter 0-20.", val));
        }
        Ok(val)
    }

    /// Render the wizard modal over `area`.
    pub fn render(&self, f: &mut Frame, area: Rect) {
        let inner = super::modal_popup(
            f,
            area,
            84,
            88,
            " Palo Alto Default PAN-OS Config Wizard (No XML) ",
        );
        match self.step {
            Step::Configure => self.render_configure(f, inner),
            Step::ExportDone => self.render_export_done(f, inner),
        }
    }

    /// Render the interactive parameter & toggle form.
    fn render_configure(&self, f: &mut Frame, area: Rect) {
        let rows = Layout::default()
            .direction(Direction::Vertical)
            .constraints([
                Constraint::Length(4), // storage banner & subnet preview
                Constraint::Min(0),    // scrollable parameters & toggles
                Constraint::Length(3), // validation error / posture note
                Constraint::Length(2), // keybind footer
            ])
            .split(area);

        // Top storage & subnet banner
        let subnet_line = match self.parsed_team() {
            Ok(t) => Span::styled(
                format!("172.25.{}.0/24 (Team {})", u16::from(t) + 20, t),
                Style::default()
                    .fg(Color::Green)
                    .add_modifier(Modifier::BOLD),
            ),
            Err(_) => Span::styled(
                "(enter Team Number 0-20 below)",
                Style::default().fg(Color::Yellow),
            ),
        };
        let banner = vec![
            Line::from(vec![
                Span::styled(" Output Directory: ", Style::default().fg(Color::DarkGray)),
                Span::styled(
                    format!("{}/PAConfig_<timestamp>.txt", PA_AUDIT_DIR),
                    Style::default()
                        .fg(Color::Cyan)
                        .add_modifier(Modifier::BOLD),
                ),
            ]),
            Line::from(vec![
                Span::styled(" Public Subnet:    ", Style::default().fg(Color::DarkGray)),
                subnet_line,
            ]),
        ];
        f.render_widget(
            Paragraph::new(banner).block(
                Block::default()
                    .title(" Target Output & Team Subnet ")
                    .borders(Borders::ALL)
                    .border_style(Style::default().fg(Color::Blue)),
            ),
            rows[0],
        );

        // Form fields (7 text inputs + 8 boolean toggles)
        let items_data: Vec<(String, String, bool)> = vec![
            (
                "Team Number (0=practice, 1-20, req)".into(),
                self.team_input.clone(),
                true,
            ),
            (
                "Ubuntu Workstation Static IP".into(),
                self.opts.ubuntu_mgmt_ip.clone(),
                true,
            ),
            (
                "Windows Workstation Static IP".into(),
                self.opts.windows_mgmt_ip.clone(),
                true,
            ),
            (
                "External (untrust) Zone Name".into(),
                self.opts.ext_zone.clone(),
                true,
            ),
            (
                "Internal (trust/LAN) Zone Name".into(),
                self.opts.int_zone.clone(),
                true,
            ),
            (
                "External L3 Interface (to VyOS)".into(),
                self.opts.ext_interface.clone(),
                true,
            ),
            (
                "Internal L3 Interface (to LAN)".into(),
                self.opts.int_interface.clone(),
                true,
            ),
            (
                "Include 172.20.240.0/24 fallback in permitted-ip".into(),
                toggle_str(self.opts.include_subnet_fallback),
                false,
            ),
            (
                "Create backup Custom Service rules (disabled by default)".into(),
                toggle_str(self.opts.enable_custom_fallback),
                false,
            ),
            (
                "Enable KillReverseShells rule (drop 10/8 & 192.168/16)".into(),
                toggle_str(self.opts.enable_kill_shells),
                false,
            ),
            (
                "Enable Aggregate DoS Protection rules (CCDC_Protection)".into(),
                toggle_str(self.opts.enable_dos_rules),
                false,
            ),
            (
                "Attach Threat Prevention to INBOUND scored servers".into(),
                toggle_str(self.opts.enable_threat_inbound),
                false,
            ),
            (
                "Attach Threat Prevention to OUTBOUND Internet traffic".into(),
                toggle_str(self.opts.enable_threat_outbound),
                false,
            ),
            (
                "Enable Anti-Spyware DNS Sinkhole (CCDC-AntiSpyware)".into(),
                toggle_str(self.opts.enable_dns_sinkhole),
                false,
            ),
            (
                "Enable hourly dynamic updates (Threats & Antivirus)".into(),
                toggle_str(self.opts.enable_auto_updates),
                false,
            ),
        ];

        let list_block = Block::default()
            .title(" Configuration Parameters & Security Toggles ")
            .borders(Borders::ALL)
            .border_style(Style::default().fg(Color::Yellow));
        let inner_h = list_block.inner(rows[1]).height as usize;
        let start = if self.cursor >= inner_h && inner_h > 0 {
            self.cursor + 1 - inner_h
        } else {
            0
        };

        let list_items: Vec<ListItem> = items_data
            .into_iter()
            .enumerate()
            .skip(start)
            .take(inner_h.max(1))
            .map(|(idx, (label, val, is_text))| {
                let active = idx == self.cursor;
                let prefix = if active { "> " } else { "  " };
                let row_style = if active {
                    Style::default()
                        .bg(Color::DarkGray)
                        .add_modifier(Modifier::BOLD)
                } else {
                    Style::default()
                };

                if is_text {
                    let display_val = if active {
                        format!("{}_", val)
                    } else if val.is_empty() {
                        "(required)".to_string()
                    } else {
                        val
                    };
                    let val_color = if active {
                        Color::Yellow
                    } else if display_val == "(required)" {
                        Color::Red
                    } else {
                        Color::Cyan
                    };
                    ListItem::new(Line::from(vec![
                        Span::styled(prefix, row_style.fg(Color::Yellow)),
                        Span::styled(format!("{:<54} ", label), row_style),
                        Span::styled(display_val, row_style.fg(val_color)),
                    ]))
                } else {
                    let enabled = val.starts_with("[x]");
                    let val_color = if enabled {
                        Color::Green
                    } else {
                        Color::DarkGray
                    };
                    ListItem::new(Line::from(vec![
                        Span::styled(prefix, row_style.fg(Color::Yellow)),
                        Span::styled(val, row_style.fg(val_color).add_modifier(Modifier::BOLD)),
                        Span::styled(format!(" {}", label), row_style),
                    ]))
                }
            })
            .collect();

        f.render_widget(List::new(list_items).block(list_block), rows[1]);

        // Status / Validation box
        let status_line = if let Some(ref err) = self.error_msg {
            Line::from(Span::styled(
                format!(" ERROR: {}", err),
                Style::default().fg(Color::Red).add_modifier(Modifier::BOLD),
            ))
        } else {
            Line::from(Span::styled(
                " Embeds 'set cli scripting-mode on'/'configure' at top and 'commit'/'exit'/'set cli scripting-mode off' at bottom.",
                Style::default().fg(Color::DarkGray),
            ))
        };
        f.render_widget(
            Paragraph::new(status_line)
                .block(
                    Block::default()
                        .borders(Borders::ALL)
                        .border_style(Style::default().fg(if self.error_msg.is_some() {
                            Color::Red
                        } else {
                            Color::DarkGray
                        })),
                )
                .wrap(Wrap { trim: false }),
            rows[2],
        );

        f.render_widget(
            Paragraph::new(
                " [Tab/Up/Down] move  [type/Backspace] edit  [Space] toggle  [Enter] generate script  [Esc] cancel",
            )
            .style(Style::default().fg(Color::Yellow)),
            rows[3],
        );
    }

    /// Render the generation completion screen with path & paste instructions.
    fn render_export_done(&self, f: &mut Frame, area: Rect) {
        let rows = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Min(0), Constraint::Length(2)])
            .split(area);

        let written_path = self.export_path.as_deref().unwrap_or("(unknown)");
        let pub_octet = self.parsed_team().map(|t| u16::from(t) + 20).unwrap_or(21);

        let lines = vec![
            Line::from(""),
            Line::from(Span::styled(
                " [OK] Default PAN-OS configuration script generated!",
                Style::default()
                    .fg(Color::Green)
                    .add_modifier(Modifier::BOLD),
            )),
            Line::from(""),
            Line::from(vec![
                Span::styled("   Saved to:      ", Style::default().fg(Color::DarkGray)),
                Span::styled(
                    written_path.to_string(),
                    Style::default()
                        .fg(Color::Cyan)
                        .add_modifier(Modifier::BOLD),
                ),
            ]),
            Line::from(vec![
                Span::styled("   CLI Commands:  ", Style::default().fg(Color::DarkGray)),
                Span::raw(format!(
                    "{} lines  |  Public Subnet: 172.25.{}.0/24",
                    self.exported_line_count, pub_octet
                )),
            ]),
            Line::from(""),
            Line::from(Span::styled(
                "   Instructions for applying configuration to Palo Alto:",
                Style::default()
                    .fg(Color::Yellow)
                    .add_modifier(Modifier::BOLD),
            )),
            Line::from("   1. Log in via SSH to Palo Alto at 172.20.240.200 (or console)."),
            Line::from(
                "   2. Copy and paste the entire contents of the saved file into the operational CLI.",
            ),
            Line::from(Span::styled(
                "      Note: 'set cli scripting-mode on' and 'configure' are already added at the top;",
                Style::default().fg(Color::Green),
            )),
            Line::from(Span::styled(
                "            'commit', 'exit', and 'set cli scripting-mode off' run automatically at the end.",
                Style::default().fg(Color::Green),
            )),
            Line::from(
                "   3. (Optional) Rotate admin password: set mgt-config users admin password",
            ),
            Line::from("   4. (Optional) Clear stale sessions:    delete admin-sessions"),
            Line::from(""),
            Line::from(Span::styled(
                "   Posture Note:",
                Style::default().add_modifier(Modifier::BOLD),
            )),
            Line::from(Span::styled(
                "   - Primary App-ID rules are ACTIVE (with *Private destinations for upstream VyOS NAT).",
                Style::default().fg(Color::DarkGray),
            )),
            Line::from(Span::styled(
                "   - Backup CustomFallback rules are DISABLED ('disabled yes') except Splunk NTP UDP/123.",
                Style::default().fg(Color::DarkGray),
            )),
            Line::from(Span::styled(
                "   - To enable a fallback if scoring fails: set rulebase security rules <Name> disabled no ; commit",
                Style::default().fg(Color::DarkGray),
            )),
        ];

        f.render_widget(
            Paragraph::new(lines)
                .block(
                    Block::default()
                        .title(" Generation Complete ")
                        .borders(Borders::ALL)
                        .border_style(Style::default().fg(Color::Green)),
                )
                .wrap(Wrap { trim: false }),
            rows[0],
        );

        f.render_widget(
            Paragraph::new(" Press any key to close and return to Tab 8")
                .style(Style::default().fg(Color::DarkGray)),
            rows[1],
        );
    }

    /// Handle a keypress and return whether the wizard should close.
    pub fn handle_key(&mut self, key: KeyCode) -> WizardAction {
        match self.step {
            Step::Configure => self.handle_configure_key(key),
            Step::ExportDone => WizardAction::Close,
        }
    }

    /// Handle keypresses on the configuration form.
    fn handle_configure_key(&mut self, key: KeyCode) -> WizardAction {
        match key {
            KeyCode::Tab | KeyCode::Down => {
                self.cursor = (self.cursor + 1) % FIELD_COUNT;
            }
            KeyCode::BackTab | KeyCode::Up => {
                self.cursor = self.cursor.checked_sub(1).unwrap_or(FIELD_COUNT - 1);
            }
            KeyCode::Char(' ') | KeyCode::Left | KeyCode::Right if self.cursor >= 7 => {
                self.toggle_current();
                self.error_msg = None;
            }
            KeyCode::Char(c) if self.cursor < 7 => {
                self.push_char(c);
                self.error_msg = None;
            }
            KeyCode::Backspace if self.cursor < 7 => {
                self.pop_char();
                self.error_msg = None;
            }
            KeyCode::Enter => {
                self.generate_and_export();
            }
            KeyCode::Esc => return WizardAction::Close,
            _ => {}
        }
        WizardAction::Continue
    }

    /// Flip the boolean feature toggle at the current cursor row.
    fn toggle_current(&mut self) {
        match self.cursor {
            7 => self.opts.include_subnet_fallback = !self.opts.include_subnet_fallback,
            8 => self.opts.enable_custom_fallback = !self.opts.enable_custom_fallback,
            9 => self.opts.enable_kill_shells = !self.opts.enable_kill_shells,
            10 => self.opts.enable_dos_rules = !self.opts.enable_dos_rules,
            11 => self.opts.enable_threat_inbound = !self.opts.enable_threat_inbound,
            12 => self.opts.enable_threat_outbound = !self.opts.enable_threat_outbound,
            13 => self.opts.enable_dns_sinkhole = !self.opts.enable_dns_sinkhole,
            14 => self.opts.enable_auto_updates = !self.opts.enable_auto_updates,
            _ => {}
        }
    }

    /// Append a character to the currently selected text field.
    fn push_char(&mut self, c: char) {
        match self.cursor {
            0 => {
                if c.is_ascii_digit() && self.team_input.len() < 2 {
                    self.team_input.push(c);
                }
            }
            1 => push_bounded(&mut self.opts.ubuntu_mgmt_ip, c, 64),
            2 => push_bounded(&mut self.opts.windows_mgmt_ip, c, 64),
            3 => push_bounded(&mut self.opts.ext_zone, c, 64),
            4 => push_bounded(&mut self.opts.int_zone, c, 64),
            5 => push_bounded(&mut self.opts.ext_interface, c, 64),
            6 => push_bounded(&mut self.opts.int_interface, c, 64),
            _ => {}
        }
    }

    /// Remove the last character from the currently selected text field.
    fn pop_char(&mut self) {
        match self.cursor {
            0 => {
                self.team_input.pop();
            }
            1 => {
                self.opts.ubuntu_mgmt_ip.pop();
            }
            2 => {
                self.opts.windows_mgmt_ip.pop();
            }
            3 => {
                self.opts.ext_zone.pop();
            }
            4 => {
                self.opts.int_zone.pop();
            }
            5 => {
                self.opts.ext_interface.pop();
            }
            6 => {
                self.opts.int_interface.pop();
            }
            _ => {}
        }
    }

    /// Validate inputs, generate the default PAN-OS script, and write to `/etc/linux-defender/palo-alto/`.
    fn generate_and_export(&mut self) {
        self.export_to_dir(Path::new(PA_AUDIT_DIR));
    }

    /// Generate and write `PAConfig_<timestamp>.txt` inside `out_dir` (no fallback path).
    fn export_to_dir(&mut self, out_dir: &Path) {
        let team = match self.parsed_team() {
            Ok(t) => t,
            Err(msg) => {
                self.error_msg = Some(msg);
                self.cursor = 0;
                return;
            }
        };
        self.opts.team = team;

        let rendered = match generate_default_config(&self.opts) {
            Ok(s) => s,
            Err(e) => {
                self.error_msg = Some(e.to_string());
                return;
            }
        };

        if let Err(e) = std::fs::create_dir_all(out_dir) {
            self.error_msg = Some(format!("Cannot create {}: {}", out_dir.display(), e));
            return;
        }

        let ts = Local::now().format("%Y%m%d_%H%M%S");
        let file_path = out_dir.join(format!("PAConfig_{}.txt", ts));

        match std::fs::write(&file_path, &rendered) {
            Ok(_) => {
                self.exported_line_count = rendered.lines().count();
                self.export_path = Some(file_path.to_string_lossy().into_owned());
                self.error_msg = None;
                self.step = Step::ExportDone;
            }
            Err(e) => {
                self.error_msg = Some(format!("Failed to write {}: {}", file_path.display(), e));
            }
        }
    }
}

impl Default for PaloAltoWizard {
    fn default() -> Self {
        Self::new()
    }
}

/// Render a boolean toggle as `[x]` or `[ ]`.
fn toggle_str(enabled: bool) -> String {
    if enabled {
        "[x]".to_string()
    } else {
        "[ ]".to_string()
    }
}

/// Push a non-control, non-space printable character into `buf` up to `max_len`.
fn push_bounded(buf: &mut String, c: char, max_len: usize) {
    if !c.is_control() && c != ' ' && buf.len() < max_len {
        buf.push(c);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wizard_defaults_use_linux_defender_dir() {
        let wiz = PaloAltoWizard::new();
        assert_eq!(wiz.step, Step::Configure);
        assert_eq!(wiz.cursor, 0);
        assert_eq!(PA_AUDIT_DIR, "/etc/linux-defender/palo-alto");
        assert!(wiz.export_path().is_none());
        assert!(wiz.opts.enable_custom_fallback);
        assert!(wiz.opts.enable_dns_sinkhole);
    }

    #[test]
    fn wizard_with_team_prefills_team_input() {
        let wiz = PaloAltoWizard::with_team(Some(5));
        assert_eq!(wiz.team_input, "5");
        assert_eq!(wiz.parsed_team(), Ok(5));
    }

    #[test]
    fn empty_team_blocks_generation_with_error() {
        let mut wiz = PaloAltoWizard::new();
        wiz.handle_key(KeyCode::Enter);
        assert!(wiz.error_msg.is_some());
        assert_eq!(wiz.step, Step::Configure);
        assert!(wiz.export_path().is_none());
    }

    #[test]
    fn navigation_and_toggle_flipping() {
        let mut wiz = PaloAltoWizard::new();
        assert_eq!(wiz.cursor, 0);
        wiz.handle_key(KeyCode::BackTab);
        assert_eq!(wiz.cursor, FIELD_COUNT - 1);
        assert!(wiz.opts.enable_auto_updates);
        wiz.handle_key(KeyCode::Char(' '));
        assert!(!wiz.opts.enable_auto_updates);
    }

    #[test]
    fn export_to_temp_dir_writes_paconfig_and_completes() {
        let tmp = tempfile::tempdir().unwrap();
        let mut wiz = PaloAltoWizard::with_team(Some(1));
        wiz.export_to_dir(tmp.path());

        assert_eq!(wiz.step, Step::ExportDone);
        assert!(wiz.error_msg.is_none());
        let path = wiz.export_path().expect("export path should be populated");
        assert!(path.contains("PAConfig_"));
        assert!(path.ends_with(".txt"));

        let content = std::fs::read_to_string(path).unwrap();
        assert!(content.starts_with("set cli scripting-mode on\nconfigure\n"));
        assert!(content.ends_with("commit\nexit\nset cli scripting-mode off\n"));
        assert!(content.contains("172.25.21.10/32"));
    }
}
