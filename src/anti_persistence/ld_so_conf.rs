//! Dynamic loader search path (`ld.so.conf`).
//!
//! `ld.so.conf` and the files in `/etc/ld.so.conf.d` tell the dynamic loader
//! where to look for shared libraries. A directory listed there is searched
//! before the default ones for every binary on the system, so an attacker who
//! adds a directory they control can shadow `libc` or `libpam` without ever
//! touching `/etc/ld.so.preload`, and no environment variable is involved.
//!
//! Two things are reported:
//!
//! 1. A search directory that a non-root user can write to, or that lives
//!    under a world-writable tree such as `/tmp` or `/home`. Anyone who can
//!    write there can inject a library into root processes.
//! 2. A config file that no package owns, or that changed since its package
//!    installed it (a directory appended to `libc.conf`). Admins do add their own (CUDA,
//!    vendor SDKs), so this is a prompt to look, not proof of compromise.
//!
//! This is read-only: a wrong edit to the loader path breaks every
//! dynamically linked program on the box, including the shell used to fix it.

use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use crate::core::pkg::PkgVerifier;
use crate::core::scan::{effective_line, read_text_file, references_untrusted_dir};
use crate::core::{Action, DefenderContext, Finding, Result, Severity, Verdict};

/// The top-level loader config file.
const LD_SO_CONF: &str = "/etc/ld.so.conf";
/// Drop-in directory included by the stock `ld.so.conf`.
const LD_SO_CONF_D: &str = "/etc/ld.so.conf.d";

/// Why a search directory is dangerous.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DirRisk {
    /// The path sits under a world-writable tree (`/tmp`, `/home`, ...).
    UntrustedTree,
    /// The directory is owned by a user other than root.
    NotRootOwned(u32),
    /// The directory is group- or world-writable.
    Writable(u32),
}

impl DirRisk {
    /// One-line description for the finding.
    fn describe(&self) -> String {
        match self {
            DirRisk::UntrustedTree => "lies under a world-writable directory".to_string(),
            DirRisk::NotRootOwned(uid) => format!("owned by uid {uid}, not root"),
            DirRisk::Writable(mode) => format!("group/world-writable (mode {:o})", mode & 0o7777),
        }
    }
}

/// Report loader search directories an attacker could write to, and loader
/// config files that no package owns.
pub fn run(ctx: &DefenderContext) -> Result {
    let files = config_files();
    if files.is_empty() {
        ctx.log_msg("[✓] No dynamic loader config present");
        return Ok(());
    }

    let verifier = PkgVerifier::new();
    verifier.prime(&files);
    let mut flagged = 0u32;
    for file in &files {
        let Some(contents) = read_text_file(file) else {
            continue;
        };
        let dirs = search_dirs(&contents);

        for dir in &dirs {
            let risks = dir_risks(dir, std::fs::metadata(dir).ok().as_ref());
            if !risks.is_empty() {
                flagged += 1;
                report_risky_dir(ctx, file, dir, &risks);
            }
        }

        if !verifier.is_pristine(file) {
            flagged += 1;
            report_unowned_file(ctx, file, &dirs, verifier.owner(file).as_deref());
        }
    }

    ctx.log_msg(&format!(
        "[✓] Loader config audit: {} file(s) checked, {} finding(s)",
        files.len(),
        flagged
    ));
    Ok(())
}

/// `ld.so.conf` plus every `*.conf` in `ld.so.conf.d`, sorted.
fn config_files() -> Vec<PathBuf> {
    let mut files = Vec::new();
    if Path::new(LD_SO_CONF).is_file() {
        files.push(PathBuf::from(LD_SO_CONF));
    }
    let mut dropins: Vec<PathBuf> = std::fs::read_dir(LD_SO_CONF_D)
        .into_iter()
        .flatten()
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|x| x == "conf") && p.is_file())
        .collect();
    dropins.sort();
    files.extend(dropins);
    files
}

/// Library search directories named in one loader config file.
///
/// `include` lines pull in other files (the drop-ins are read separately) and
/// `hwcap` lines name capability subdirectories, so neither is a search path.
/// Entries may be separated by spaces, tabs, commas or colons.
pub fn search_dirs(contents: &str) -> Vec<String> {
    contents
        .lines()
        .filter_map(effective_line)
        .filter(|l| !l.starts_with("include ") && !l.starts_with("hwcap "))
        .flat_map(|l| l.split(|c: char| c.is_whitespace() || c == ',' || c == ':'))
        .filter(|d| d.starts_with('/'))
        .map(str::to_string)
        .collect()
}

/// What makes `dir` dangerous as a library search path. `meta` is the
/// directory's metadata, or `None` when it does not exist (only the path
/// itself can be judged then).
pub fn dir_risks(dir: &str, meta: Option<&std::fs::Metadata>) -> Vec<DirRisk> {
    let mut risks = Vec::new();
    // The shared list matches on "/tmp/" etc., so test the path as a prefix.
    if references_untrusted_dir(&format!("{}/", dir.trim_end_matches('/'))) {
        risks.push(DirRisk::UntrustedTree);
    }
    if let Some(meta) = meta {
        if meta.uid() != 0 {
            risks.push(DirRisk::NotRootOwned(meta.uid()));
        }
        if meta.mode() & 0o022 != 0 {
            risks.push(DirRisk::Writable(meta.mode()));
        }
    }
    risks
}

/// Emit a finding for a search directory a non-root user could plant a library in.
fn report_risky_dir(ctx: &DefenderContext, file: &Path, dir: &str, risks: &[DirRisk]) {
    let reasons: Vec<String> = risks.iter().map(DirRisk::describe).collect();
    ctx.log_evidence_line(&file.display().to_string(), dir);
    ctx.emit(
        Finding::new(
            Severity::Critical,
            "ld_so_conf",
            format!("Loader searches writable directory {dir}"),
            format!(
                "Config: {}\nDirectory: {}\nReasons: {}",
                file.display(),
                dir,
                reasons.join("; ")
            ),
        )
        .with_path(file.to_path_buf())
        .with_context("config", file.display().to_string())
        .with_context("directory", dir.to_string())
        .with_context("reasons", reasons.join("; "))
        .with_verdict(
            Verdict::Remove,
            "Every dynamically linked program, including root daemons, searches this \
             directory for its libraries. Whoever can write to it can replace libc or \
             libpam. Remove the line, then run `ldconfig`.",
        )
        .with_action(Action::Manual(format!(
            "remove {dir} from {} and run ldconfig",
            file.display()
        ))),
    );
}

/// Emit a finding for a loader config file that no package installed, or that
/// changed since `package` installed it.
fn report_unowned_file(ctx: &DefenderContext, file: &Path, dirs: &[String], package: Option<&str>) {
    ctx.log_evidence_file(file);
    let listed = if dirs.is_empty() {
        "none".to_string()
    } else {
        dirs.join(", ")
    };
    ctx.emit(
        Finding::new(
            Severity::Medium,
            "ld_so_conf",
            match package {
                Some(pkg) => format!("Modified loader config {} (package {pkg})", file.display()),
                None => format!("Unpackaged loader config {}", file.display()),
            },
            format!("Config: {}\nSearch directories: {}", file.display(), listed),
        )
        .with_path(file.to_path_buf())
        .with_context("config", file.display().to_string())
        .with_context("directories", listed)
        .with_verdict(
            Verdict::Investigate,
            "No package installed this file as it stands (it is unpackaged, or changed \
             since its package installed it). Admins add these for vendor libraries, \
             but so do attackers shadowing system libraries. Check that every listed \
             directory holds only libraries you expect.",
        )
        .with_action(Action::Manual(format!(
            "confirm {} is expected; if not, remove it and run ldconfig",
            file.display()
        ))),
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stock_ubuntu_files_yield_their_dirs() {
        let libc = "# libc default configuration\n/usr/local/lib\n";
        assert_eq!(search_dirs(libc), vec!["/usr/local/lib"]);

        let multiarch = "# Multiarch support\n/usr/local/lib/x86_64-linux-gnu\n/lib/x86_64-linux-gnu\n/usr/lib/x86_64-linux-gnu\n";
        assert_eq!(search_dirs(multiarch).len(), 3);
    }

    #[test]
    fn include_and_hwcap_lines_are_not_search_dirs() {
        let top = "include /etc/ld.so.conf.d/*.conf\nhwcap 1 nosegneg\n";
        assert!(search_dirs(top).is_empty());
    }

    #[test]
    fn separators_other_than_newlines_are_honoured() {
        assert_eq!(
            search_dirs("/opt/a:/opt/b, /opt/c\t/opt/d"),
            vec!["/opt/a", "/opt/b", "/opt/c", "/opt/d"]
        );
    }

    #[test]
    fn a_dir_under_tmp_is_risky_even_if_missing() {
        assert_eq!(dir_risks("/tmp/.lib", None), vec![DirRisk::UntrustedTree]);
        assert_eq!(dir_risks("/dev/shm", None), vec![DirRisk::UntrustedTree]);
        assert_eq!(
            dir_risks("/home/bob/lib", None),
            vec![DirRisk::UntrustedTree]
        );
    }

    #[test]
    fn a_system_dir_path_alone_is_not_risky() {
        assert!(dir_risks("/usr/local/lib", None).is_empty());
        assert!(dir_risks("/usr/lib/x86_64-linux-gnu", None).is_empty());
    }

    #[test]
    fn a_writable_dir_is_risky() {
        let tmp = tempfile::TempDir::new().unwrap();
        let dir = tmp.path().join("lib");
        std::fs::create_dir(&dir).unwrap();
        std::fs::set_permissions(&dir, std::os::unix::fs::PermissionsExt::from_mode(0o777))
            .unwrap();
        let meta = std::fs::metadata(&dir).unwrap();
        let risks = dir_risks("/opt/lib", Some(&meta));
        assert!(risks.iter().any(|r| matches!(r, DirRisk::Writable(_))));
    }
}
