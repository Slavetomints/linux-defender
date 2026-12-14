//! Shared sweep for hidden entries in system library directories.
//!
//! A dot-file dropped in `/usr/lib` or `/var/lib` is a classic place for a
//! pam_exec helper or a mail-intercept script. But distributions ship hidden
//! entries there too: every RPM owns part of `/usr/lib/.build-id/`, and FIPS
//! builds keep `.libfoo.so.hmac` checksums next to their libraries. Removing
//! those breaks the box. So an entry is only quarantined when no package owns
//! it; owned entries are reported only when their checksum no longer matches.

use std::path::Path;

use crate::core::pkg::{PkgManager, PkgVerifier, detect_package_manager, owning_package};
use crate::core::{Action, DefenderContext, Finding, Severity, Verdict};

/// Ownership of one hidden entry.
#[derive(Debug, PartialEq, Eq)]
pub enum Ownership {
    /// A package owns it and (for files) it matches the package database.
    VendorPristine,
    /// A package owns it but the file has been modified.
    VendorModified(String),
    /// No package owns it, or ownership cannot be determined.
    Unowned,
}

/// Decide who owns `path`.
pub fn ownership(path: &Path, verifier: &PkgVerifier, pm: PkgManager) -> Ownership {
    if pm == PkgManager::Unknown {
        return Ownership::Unowned;
    }
    let Some(pkg) = owning_package(&path.to_string_lossy(), pm) else {
        return Ownership::Unowned;
    };
    if path.is_dir() || verifier.is_pristine(path) {
        Ownership::VendorPristine
    } else {
        Ownership::VendorModified(pkg)
    }
}

/// Sweep `dirs` (one level deep) for hidden entries. Unowned ones are logged
/// as evidence and quarantined; modified package files are reported for
/// review; pristine package entries are skipped.
pub fn sweep(ctx: &DefenderContext, module: &'static str, dirs: &[&str], why: &str) {
    let pm = detect_package_manager();
    let verifier = PkgVerifier::with_manager(pm);
    for dir in dirs {
        let Ok(entries) = std::fs::read_dir(dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let name = entry.file_name().to_string_lossy().to_string();
            if !name.starts_with('.') {
                continue;
            }
            let is_dir = path.is_dir();
            let kind = if is_dir { "directory" } else { "file" };
            match ownership(&path, &verifier, pm) {
                Ownership::VendorPristine => {
                    ctx.debug(&format!("{}: package-owned, skipped", path.display()));
                }
                Ownership::VendorModified(pkg) => {
                    ctx.log_evidence_file(&path);
                    ctx.emit(
                        Finding::new(
                            Severity::High,
                            module,
                            format!(
                                "Hidden {kind} {} belongs to {pkg} but was modified",
                                path.display()
                            ),
                            format!("path: {}\npackage: {pkg}\nremoved: false", path.display()),
                        )
                        .with_path(path.clone())
                        .with_verdict(
                            Verdict::Investigate,
                            format!(
                                "The package database says this file changed since install. \
                                 Compare it with a clean copy or reinstall {pkg}."
                            ),
                        ),
                    );
                }
                Ownership::Unowned => {
                    let items = if is_dir {
                        std::fs::read_dir(&path).map(|d| d.count()).unwrap_or(0)
                    } else {
                        0
                    };
                    ctx.log_evidence_file(&path);
                    crate::core::try_clear_immutable(&path);
                    let removed = ctx.remove_path_logged(&path);
                    ctx.emit(
                        Finding::new(
                            Severity::Critical,
                            module,
                            format!(
                                "Hidden {kind} in {dir} {} ({why})",
                                if removed { "QUARANTINED" } else { "FOUND" }
                            ),
                            format!(
                                "path: {}\nitems: {items}\nowned_by_package: false\nremoved: {removed}",
                                path.display()
                            ),
                        )
                        .with_path(path.clone())
                        .with_context("removed", removed.to_string())
                        .with_verdict(
                            if removed {
                                Verdict::Remove
                            } else {
                                Verdict::Investigate
                            },
                            "No package owns this hidden entry in a system directory. It was \
                             moved to quarantine with its contents logged.",
                        )
                        .with_action(Action::Manual(format!(
                            "inspect quarantine copy of {}",
                            path.display()
                        ))),
                    );
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unknown_package_manager_means_unowned() {
        let v = PkgVerifier::with_manager(PkgManager::Unknown);
        assert_eq!(
            ownership(Path::new("/usr/lib/.build-id"), &v, PkgManager::Unknown),
            Ownership::Unowned
        );
    }
}
