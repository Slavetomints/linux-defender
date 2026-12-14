//! `LD_PRELOAD` hijacking.
//!
//! A library listed in `/etc/ld.so.preload` is loaded into every dynamically
//! linked process on the system, which makes it one of the most powerful
//! rootkit footholds available. The file is absent on a stock install, so any
//! content at all is worth an operator's attention.

use std::path::Path;

use crate::core::scan::effective_line;
use crate::core::{
    DefenderContext, Finding, Result, Severity, prompt_yes, require_root, try_clear_immutable,
};

/// Path to the system-wide loader preload configuration file.
const PRELOAD_FILE: &str = "/etc/ld.so.preload";

/// Check `/etc/ld.so.preload` and `$LD_PRELOAD` for loader hijacking.
pub fn run(ctx: &DefenderContext) -> Result {
    check_preload_file(ctx)?;
    check_environment(ctx);
    Ok(())
}

/// Inspect `/etc/ld.so.preload` for injected library paths and offer removal.
fn check_preload_file(ctx: &DefenderContext) -> Result {
    let path = Path::new(PRELOAD_FILE);

    if std::fs::symlink_metadata(path).is_err() {
        ctx.log_msg(&format!("[✓] {} is absent", PRELOAD_FILE));
        return Ok(());
    }
    // Present but unreadable (FIFO, bad permissions) is not "absent": the
    // loader may still read it.
    let Some(contents) = crate::core::scan::read_text_lossy(path) else {
        ctx.emit(
            Finding::new(
                Severity::Critical,
                "ld_preload",
                format!("{} exists but could not be read", PRELOAD_FILE),
                "The file does not exist on a stock system; inspect it with `ls -la` and `stat`.",
            )
            .with_path(path.to_path_buf()),
        );
        return Ok(());
    };

    let entries = parse_preload(&contents);
    ctx.debug(&format!("{} has {} entry(s)", PRELOAD_FILE, entries.len()));

    if entries.is_empty() {
        ctx.log_msg(&format!("[✓] {} exists but is empty", PRELOAD_FILE));
        return Ok(());
    }

    let missing: Vec<&str> = entries
        .iter()
        .filter(|e| !Path::new(e.as_str()).exists())
        .map(|e| e.as_str())
        .collect();

    let detail = format!(
        "Libraries: {}\nMissing from disk: {}",
        entries.join(", "),
        if missing.is_empty() {
            "none".to_string()
        } else {
            missing.join(", ")
        }
    );

    if ctx.in_tui() {
        let is_root = require_root().is_ok();

        // Capture the preload file content as evidence before any changes.
        ctx.log_evidence_file(path);

        let mut removed = false;
        let mut kept: Vec<String> = Vec::new();
        if is_root {
            // The preload file goes first: while it exists, every new process
            // loads the listed libraries, and pulling a library out from under
            // it makes every dynamically linked program print loader errors.
            try_clear_immutable(path);
            let mut all_ok = ctx.remove_path_logged(path);
            let verifier = crate::core::pkg::PkgVerifier::new();
            for entry in &entries {
                let lib_path = Path::new(entry.as_str());
                if !lib_path.exists() {
                    continue;
                }
                // A real system library (libc, libjemalloc) listed here is
                // the abuse, not the artifact; never quarantine it.
                if verifier.is_pristine(lib_path) {
                    kept.push(entry.clone());
                    continue;
                }
                try_clear_immutable(lib_path);
                if !ctx.remove_path_logged(lib_path) {
                    all_ok = false;
                }
            }
            removed = all_ok;
        }

        ctx.emit(
            Finding::new(
                Severity::Critical,
                "ld_preload",
                format!(
                    "{} preloads {} library(s) into every process",
                    PRELOAD_FILE,
                    entries.len()
                ),
                detail,
            )
            .with_path(path.to_path_buf())
            .with_context("removed", removed.to_string())
            .with_context("package-owned libraries kept", kept.join(", "))
            .with_verdict(
                if removed {
                    crate::core::Verdict::Remove
                } else {
                    crate::core::Verdict::Investigate
                },
                "ld.so.preload does not exist on a stock system. The file and any unpackaged \
                 libraries it listed were moved to quarantine.",
            ),
        );
    } else {
        println!(
            "[!] {} preloads {} library(s) into every process:",
            PRELOAD_FILE,
            entries.len()
        );
        for entry in &entries {
            let exists_tag = if Path::new(entry).exists() {
                ""
            } else {
                "  (missing from disk)"
            };
            println!("    - {}{}", entry, exists_tag);
        }
        println!("[!] This file is empty or absent on a stock system.");

        if require_root().is_err() {
            println!("[!] Not running as root — skipping removal option.");
            return Ok(());
        }

        if prompt_yes(&format!("[?] Move {} to quarantine? (y/N)", PRELOAD_FILE))? {
            try_clear_immutable(path);
            if ctx.remove_path_logged(path) {
                println!("[+] Moved {} to quarantine", PRELOAD_FILE);
            }
        }
    }

    Ok(())
}

/// Check where `$LD_PRELOAD` is set: shell startup files and the
/// environment of running processes. The defender's own environment says
/// nothing (sudo drops LD_PRELOAD), so it is not consulted.
fn check_environment(ctx: &DefenderContext) {
    let found = crate::core::scan::report_variable(
        ctx,
        "ld_preload",
        "LD_PRELOAD",
        "LD_PRELOAD loads a library into every program started from that \
         environment; it is the classic userland rootkit hook.",
    );
    if found == 0 {
        ctx.log_msg("[✓] LD_PRELOAD is not set in startup files or running processes");
    }
}

/// Parse non-comment lines from a preload file into a list of library paths.
fn parse_preload(contents: &str) -> Vec<String> {
    contents
        .lines()
        .filter_map(effective_line)
        .flat_map(str::split_whitespace)
        .map(str::to_string)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_empty_file_has_no_entries() {
        assert!(parse_preload("").is_empty());
        assert!(parse_preload("\n\n   \n").is_empty());
    }

    #[test]
    fn reads_one_library_per_line() {
        let entries = parse_preload("/lib/evil.so\n/usr/lib/other.so\n");
        assert_eq!(entries, vec!["/lib/evil.so", "/usr/lib/other.so"]);
    }

    #[test]
    fn reads_space_separated_libraries() {
        let entries = parse_preload("/lib/a.so /lib/b.so\n");
        assert_eq!(entries, vec!["/lib/a.so", "/lib/b.so"]);
    }

    #[test]
    fn ignores_comments() {
        let entries = parse_preload("# installed by the admin\n/lib/real.so\n");
        assert_eq!(entries, vec!["/lib/real.so"]);
    }
}
