//! Tools tab: downloadable binaries, nftbuild, and the TUI wizards.

use super::View;
use crate::tui::app::*;
use crate::tui::tools_view::SelectedTool;

/// The Tools tab.
pub(super) struct Tools;

impl View for Tools {
    fn handle_key(&self, app: &mut App, key: KeyCode) {
        let total = SelectedTool::total();
        match key {
            KeyCode::Up if total > 0 => {
                app.tools_cursor = app.tools_cursor.checked_sub(1).unwrap_or(total - 1);
            }
            KeyCode::Down if total > 0 => app.tools_cursor = (app.tools_cursor + 1) % total,
            KeyCode::Char('d') => download(app),
            KeyCode::Char('r') => run(app),
            _ => {}
        }
    }

    fn render(&self, f: &mut ratatui::Frame, area: Rect, app: &mut App) {
        crate::tui::tools_view::render(
            f,
            area,
            SelectedTool::from_cursor(app.tools_cursor),
            app.download_status.as_deref(),
            app.nft_config.as_deref(),
        );
    }
}

/// Download the tool under the cursor.
fn download(app: &mut App) {
    let SelectedTool::Binary(i) = SelectedTool::from_cursor(app.tools_cursor) else {
        return;
    };
    let Some(tool) = crate::tools::catalog::ALL_TOOLS.get(i) else {
        return;
    };
    let tool = (*tool).clone();
    if app.download_job.is_running() {
        app.download_status = Some("A download is still running; wait for it to finish".into());
        return;
    }
    app.download_status = Some(format!("{}: downloading…", tool.name));
    app.download_job.start(
        "download",
        move |_| match crate::tools::downloader::download(&tool) {
            Ok(result) => Ok(format!(
                "{}: downloaded to {}{}",
                tool.name,
                result.path.display(),
                if result.hash_new {
                    " (first download: hash recorded, not verified)"
                } else {
                    ""
                }
            )),
            Err(e) => Err(format!("{}: download failed — {}", tool.name, e)),
        },
    );
}

/// Run the selection: apply nftbuild (after confirmation) or open a wizard.
fn run(app: &mut App) {
    match SelectedTool::from_cursor(app.tools_cursor) {
        // Only nftbuild has a run action; the others are run from a shell.
        SelectedTool::Binary(i)
            if crate::tools::catalog::ALL_TOOLS
                .get(i)
                .is_some_and(|t| t.name != "nftbuild") =>
        {
            app.action_feedback = Some(format!(
                "Run {} from a terminal; only nftbuild is applied from here",
                crate::tools::catalog::ALL_TOOLS[i].name
            ));
        }
        SelectedTool::Binary(_) => apply_nftbuild(app),
        SelectedTool::Wizard(idx) => {
            if let Some(w) = crate::wizards::ActiveWizard::new(idx, app.box_type) {
                app.active_wizard = Some(w);
            }
        }
    }
}

/// Apply nftbuild's rules in the background, rolling back if a scored
/// service goes down.
fn apply_nftbuild(app: &mut App) {
    if app.nftbuild_job.is_running() {
        app.action_feedback = Some("nftbuild is still applying; wait for its result".into());
        return;
    }
    // nftbuild applies rules immediately and can cut scored services off.
    if !app.confirm.confirm(
        Confirmable::Nftbuild,
        format!(
            "nftbuild APPLIES {} firewall rules NOW and may drop scored services",
            app.box_type.label()
        ),
    ) {
        return;
    }
    let box_type = app.box_type;
    let opts = crate::tools::nftbuild::RunOptions::default();
    let checks: Vec<crate::score_check::ServiceCheck> =
        app.services.iter().map(|h| h.check.clone()).collect();
    app.action_feedback =
        Some("nftbuild: applying, then re-checking scored services (~15s)…".into());
    app.nftbuild_job.start("nftbuild", move |_| {
        crate::tools::nftbuild::apply_with_rollback(box_type, &opts, &checks)
            .map(|o| {
                let summary = if o.rolled_back {
                    format!(
                        "nftbuild ROLLED BACK: {} went down after apply; previous ruleset restored",
                        o.regressions.join(", ")
                    )
                } else if !o.regressions.is_empty() {
                    format!(
                        "nftbuild applied but {} went down and rollback FAILED — check nft by hand",
                        o.regressions.join(", ")
                    )
                } else {
                    let kept: Vec<String> = o
                        .dependencies
                        .iter()
                        .map(|d| format!("{}:{}", d.addr, d.port))
                        .collect();
                    format!(
                        "nftbuild applied; kept open: {}; all scored checks still up (list idle peers in {})",
                        if kept.is_empty() {
                            "none".to_string()
                        } else {
                            kept.join(", ")
                        },
                        crate::tools::nftbuild::DEPENDENCIES_FILE
                    )
                };
                // After a rollback the previous ruleset is live, not this one.
                let loaded = (!o.rolled_back).then_some(o.config);
                (loaded, summary)
            })
            .map_err(|e| e.to_string())
    });
}
