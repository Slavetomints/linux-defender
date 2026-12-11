//! PAM module integrity.
//!
//! `pam` reads the stack in `/etc/pam.d` for backdoor shapes. This checks
//! what the stack loads. A trojaned `pam_unix.so`, or an extra module dropped
//! next to it, sees every password typed at login, sudo and su, and the
//! config can stay byte-for-byte stock. So:
//!
//! - every file in a PAM module directory must belong to a package and still
//!   match its checksum (a module replaced in place keeps its owner);
//! - every module `/etc/pam.d` names must exist (a missing required module
//!   breaks logins, and shows the stack was edited);
//! - no PAM module may be moved aside by a local `dpkg-divert`, which swaps a
//!   packaged module for an arbitrary file while dpkg still reports it intact;
//! - `pam_tty_audit` records every keystroke of a session into the audit log,
//!   passwords typed at prompts included.
//!
//! Read-only: removing a PAM module locks everyone out.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use crate::core::pkg::{PkgManager, PkgVerifier, detect_package_manager};
use crate::core::scan::{effective_line, read_text_files};
use crate::core::{Action, DefenderContext, Finding, Result, Severity, Verdict};

/// PAM configuration directory.
const PAM_DIR: &str = "/etc/pam.d";
/// Directories PAM loads bare module names from, across distributions.
const MODULE_DIRS: &[&str] = &[
    "/usr/lib/x86_64-linux-gnu/security",
    "/usr/lib/aarch64-linux-gnu/security",
    "/usr/lib/security",
    "/usr/lib64/security",
    "/lib/x86_64-linux-gnu/security",
    "/lib/security",
    "/lib64/security",
];
/// The module that logs keystrokes.
const TTY_AUDIT: &str = "pam_tty_audit.so";

/// How much a stack line depends on its module, least to most.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Need {
    /// The line starts with `-`: PAM skips it silently if the module is missing.
    IfPresent,
    /// The control is `optional`: a missing module changes nothing.
    Optional,
    /// Any other control: a missing module changes the result of the stack.
    Required,
}

/// Check PAM module files, references, diversions and keystroke auditing.
pub fn run(ctx: &DefenderContext) -> Result {
    if !Path::new(PAM_DIR).is_dir() {
        ctx.log_msg("[+] No /etc/pam.d — skipping PAM module integrity check");
        return Ok(());
    }
    let pm = detect_package_manager();
    let dirs = module_dirs();
    let configs = read_text_files(Path::new(PAM_DIR));

    // Module files that are unpackaged, or packaged but changed since install.
    // Ownership alone is not enough: a pam_unix.so replaced in place is still
    // owned by libpam-modules.
    let verifier = PkgVerifier::with_manager(pm);
    let files: Vec<PathBuf> = dirs
        .iter()
        .flat_map(|d| std::fs::read_dir(d).into_iter().flatten().flatten())
        .map(|e| e.path())
        .filter(|p| p.is_file())
        .collect();
    verifier.prime(&files);
    let (mut unowned, mut modified) = (0usize, 0usize);
    for path in files.iter().filter(|p| !verifier.is_pristine(p)) {
        let shown = path.to_string_lossy();
        match verifier.owner(path) {
            Some(pkg) => {
                modified += 1;
                report_modified(ctx, &shown, &pkg);
            }
            None => {
                unowned += 1;
                report_unowned(ctx, &shown);
            }
        }
    }

    // Modules the stack names that do not exist.
    let mut refs: BTreeMap<String, Need> = BTreeMap::new();
    for (_, text) in &configs {
        for (module, need) in module_refs(text) {
            let e = refs.entry(module).or_insert(need);
            *e = (*e).max(need);
        }
    }
    let mut missing = 0;
    for (module, need) in &refs {
        if need == &Need::IfPresent || resolve(module, &dirs).is_some() {
            continue;
        }
        missing += 1;
        report_missing(ctx, module, *need);
    }

    // Local diversions of PAM modules (dpkg only).
    let mut diverted = 0;
    if pm == PkgManager::Dpkg
        && let Ok(out) = Command::new("dpkg-divert")
            .arg("--list")
            .stderr(Stdio::null())
            .output()
    {
        for (from, to) in local_diversions(&String::from_utf8_lossy(&out.stdout)) {
            if in_module_dir(&from) || in_module_dir(&to) {
                diverted += 1;
                report_diversion(ctx, &from, &to);
            }
        }
    }

    // Keystroke auditing.
    let mut audited = 0;
    for (path, text) in &configs {
        for line in tty_audit_lines(text) {
            audited += 1;
            report_tty_audit(ctx, path, &line);
        }
    }

    ctx.log_msg(&format!(
        "[✓] PAM module integrity: {unowned} unpackaged, {modified} modified, {missing} missing, \
         {diverted} diverted, {audited} tty audit line(s)"
    ));
    Ok(())
}

/// Reasons not to type a new password into `chpasswd` right now: anything in
/// a `password` stack line that could collect it. A `pam_exec.so` line (with
/// `expose_authtok` it gets the new password on stdin), and any module a
/// `password` line names that is unpackaged, modified or missing. Empty when
/// the password stack looks clean.
pub fn password_stack_risks() -> Vec<String> {
    let dirs = module_dirs();
    let verifier = PkgVerifier::new();
    let mut risks = Vec::new();
    let mut checked: Vec<String> = Vec::new();
    for (path, text) in read_text_files(Path::new(PAM_DIR)) {
        for line in password_lines(&text) {
            if line.contains("pam_exec.so") {
                risks.push(format!(
                    "{}: runs a program on password change: {line}",
                    path.display()
                ));
            }
            for (module, _) in module_refs(&line) {
                if checked.contains(&module) {
                    continue;
                }
                checked.push(module.clone());
                match resolve(&module, &dirs) {
                    Some(file) if verifier.is_pristine(&file) => {}
                    Some(file) => risks.push(format!(
                        "{}: {} is unpackaged or modified",
                        path.display(),
                        file.display()
                    )),
                    None if line.starts_with('-') => {}
                    None => risks.push(format!("{}: {module} is missing", path.display())),
                }
            }
        }
    }
    risks
}

/// The effective `password` lines of one pam.d file (`password` or
/// `-password`, any case).
pub fn password_lines(text: &str) -> Vec<String> {
    text.lines()
        .filter_map(effective_line)
        .filter(|l| {
            l.split_whitespace()
                .next()
                .is_some_and(|t| t.trim_start_matches('-').eq_ignore_ascii_case("password"))
        })
        .map(str::to_string)
        .collect()
}

/// Existing module directories, with symlinked duplicates (`/lib` → `/usr/lib`) removed.
fn module_dirs() -> Vec<PathBuf> {
    let mut seen = Vec::new();
    let mut dirs = Vec::new();
    for d in MODULE_DIRS {
        let Ok(real) = std::fs::canonicalize(d) else {
            continue;
        };
        if !seen.contains(&real) {
            seen.push(real);
            dirs.push(PathBuf::from(d));
        }
    }
    dirs
}

/// Whether `path` sits directly in one of [`MODULE_DIRS`].
fn in_module_dir(path: &str) -> bool {
    Path::new(path)
        .parent()
        .is_some_and(|p| MODULE_DIRS.iter().any(|d| p == Path::new(d)))
}

/// Where PAM would find `module`: absolute paths as given, bare names in the
/// module directories.
fn resolve(module: &str, dirs: &[PathBuf]) -> Option<PathBuf> {
    if module.starts_with('/') {
        let p = PathBuf::from(module);
        return p.exists().then_some(p);
    }
    dirs.iter().map(|d| d.join(module)).find(|p| p.exists())
}

/// The `.so` modules one pam.d file names, each with how much its line needs
/// it. `@include` lines name no module.
pub fn module_refs(text: &str) -> Vec<(String, Need)> {
    let mut refs = Vec::new();
    for line in text.lines().filter_map(effective_line) {
        let need = if line.starts_with('-') {
            Need::IfPresent
        } else if line.split_whitespace().nth(1) == Some("optional") {
            Need::Optional
        } else {
            Need::Required
        };
        for word in line.split(|c: char| !(c.is_ascii_alphanumeric() || "_./-".contains(c))) {
            if word.ends_with(".so") {
                refs.push((word.to_string(), need));
            }
        }
    }
    refs
}

/// `(from, to)` for each local diversion in `dpkg-divert --list` output.
/// Package diversions (`... by <package>`) are a package's own business.
pub fn local_diversions(output: &str) -> Vec<(String, String)> {
    output
        .lines()
        .filter_map(|l| l.strip_prefix("local diversion of "))
        .filter_map(|rest| {
            let (from, to) = rest.split_once(" to ")?;
            Some((from.trim().to_string(), to.trim().to_string()))
        })
        .collect()
}

/// Active lines that load `pam_tty_audit`.
pub fn tty_audit_lines(text: &str) -> Vec<String> {
    text.lines()
        .filter_map(effective_line)
        .filter(|l| l.contains(TTY_AUDIT))
        .map(str::to_string)
        .collect()
}

/// Emit a finding for an unpackaged file in a module directory.
fn report_unowned(ctx: &DefenderContext, path: &str) {
    ctx.emit(
        Finding::new(
            Severity::Critical,
            "pam_modules",
            format!("Unpackaged file in PAM module directory: {path}"),
            format!("file: {path}"),
        )
        .with_path(PathBuf::from(path))
        .with_verdict(
            Verdict::Investigate,
            "No package installed this file, and PAM loads modules from this directory. \
             A module here sees every password typed at login, sudo and su. Check whether \
             /etc/pam.d references it before removing it, or logins may break.",
        )
        .with_action(Action::Manual(format!(
            "grep -r {} /etc/pam.d",
            Path::new(path)
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default()
        ))),
    );
}

/// Emit a finding for a packaged module file whose contents no longer match
/// the package database: the trojaned `pam_unix.so` case.
fn report_modified(ctx: &DefenderContext, path: &str, pkg: &str) {
    ctx.emit(
        Finding::new(
            Severity::Critical,
            "pam_modules",
            format!("Modified PAM module: {path}"),
            format!("file: {path}\npackage: {pkg}"),
        )
        .with_path(PathBuf::from(path))
        .with_context("package", pkg.to_string())
        .with_verdict(
            Verdict::Investigate,
            "This file belongs to a package, but its checksum no longer matches what the \
             package installed. A replaced PAM module sees every password typed at login, \
             sudo and su. Copy it aside as evidence, then reinstall the package.",
        )
        .with_action(Action::Manual(format!(
            "cp -a {path} /root/evidence/ && apt-get install --reinstall {pkg} \
             (dnf reinstall {pkg} on RPM)"
        ))),
    );
}

/// Emit a finding for a module the stack names but that does not exist.
fn report_missing(ctx: &DefenderContext, module: &str, need: Need) {
    let severity = if need == Need::Required {
        Severity::High
    } else {
        Severity::Medium
    };
    ctx.emit(
        Finding::new(
            severity,
            "pam_modules",
            format!("PAM module referenced but not found: {module}"),
            format!("module: {module}\nneeded: {need:?}"),
        )
        .with_verdict(
            Verdict::Investigate,
            "A pam.d file loads a module that is not installed. Either the stack was \
             edited or the module was deleted; a missing required module can refuse \
             every login.",
        )
        .with_action(Action::Manual(format!("grep -r {module} /etc/pam.d"))),
    );
}

/// Emit a finding for a locally diverted PAM module.
fn report_diversion(ctx: &DefenderContext, from: &str, to: &str) {
    ctx.emit(
        Finding::new(
            Severity::Critical,
            "pam_modules",
            format!("PAM module locally diverted: {from} → {to}"),
            format!(
                "diverted: {from}\nmoved to: {to}\n{from} is not the packaged file, and \
                 dpkg --verify does not notice."
            ),
        )
        .with_path(PathBuf::from(from))
        .with_verdict(
            Verdict::Investigate,
            "A local diversion moves the packaged module aside so another file can take \
             its place. Compare the two files, then undo it with dpkg-divert --rename \
             --remove.",
        )
        .with_action(Action::Manual(format!(
            "dpkg-divert --rename --remove {from}"
        ))),
    );
}

/// Emit a finding for keystroke auditing.
fn report_tty_audit(ctx: &DefenderContext, path: &Path, line: &str) {
    ctx.log_evidence_line(&path.display().to_string(), line);
    ctx.emit(
        Finding::new(
            Severity::Medium,
            "pam_modules",
            format!("pam_tty_audit records keystrokes ({})", path.display()),
            format!("file: {}\nline: {line}", path.display()),
        )
        .with_path(path.to_path_buf())
        .with_verdict(
            Verdict::Investigate,
            "Every keystroke of matching sessions, passwords typed at prompts included, \
             goes to the audit log. Remove the line unless your organisation requires it.",
        )
        .with_action(Action::Manual(format!(
            "remove the pam_tty_audit line from {}",
            path.display()
        ))),
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn module_refs_carry_their_need() {
        let text = "\
auth    [success=1 default=ignore]  pam_unix.so nullok
auth    optional    pam_cap.so
-session optional   pam_systemd.so
@include common-account
# auth required pam_evil.so
";
        let refs = module_refs(text);
        assert_eq!(
            refs,
            vec![
                ("pam_unix.so".to_string(), Need::Required),
                ("pam_cap.so".to_string(), Need::Optional),
                ("pam_systemd.so".to_string(), Need::IfPresent),
            ]
        );
    }

    #[test]
    fn absolute_module_paths_are_kept_whole() {
        let refs = module_refs("auth required /usr/lib/security/pam_x.so\n");
        assert_eq!(refs[0].0, "/usr/lib/security/pam_x.so");
    }

    #[test]
    fn only_local_diversions_are_returned() {
        let out = "\
diversion of /usr/share/man/man1/x.1.gz to /usr/share/man/man1/x.distrib.1.gz by foo
local diversion of /lib/x86_64-linux-gnu/security/pam_unix.so to /lib/x86_64-linux-gnu/security/pam_unix.so.orig
";
        assert_eq!(
            local_diversions(out),
            vec![(
                "/lib/x86_64-linux-gnu/security/pam_unix.so".to_string(),
                "/lib/x86_64-linux-gnu/security/pam_unix.so.orig".to_string()
            )]
        );
    }

    #[test]
    fn module_dir_membership() {
        assert!(in_module_dir("/lib/x86_64-linux-gnu/security/pam_unix.so"));
        assert!(!in_module_dir("/lib/x86_64-linux-gnu/libc.so.6"));
    }

    #[test]
    fn only_password_lines_are_taken() {
        let text = "# password pam_exec.so x\n\
                    auth required pam_unix.so\n\
                    password optional pam_exec.so expose_authtok /tmp/k\n\
                    -Password sufficient pam_sss.so\n\
                    @include common-password\n";
        assert_eq!(
            password_lines(text),
            vec![
                "password optional pam_exec.so expose_authtok /tmp/k",
                "-Password sufficient pam_sss.so"
            ]
        );
    }

    #[test]
    fn tty_audit_lines_ignore_comments() {
        let text =
            "session required pam_tty_audit.so enable=*\n# session required pam_tty_audit.so\n";
        assert_eq!(tty_audit_lines(text).len(), 1);
    }
}
