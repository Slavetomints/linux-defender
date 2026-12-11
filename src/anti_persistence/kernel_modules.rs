//! Loaded kernel modules and module-load persistence.
//!
//! A malicious module runs in ring 0 and can hide itself from `lsmod`, so a
//! clean result here is not proof of safety. What this can do reliably is spot
//! a loaded module with no backing file in the kernel's module tree, and find
//! the config that would reload one at boot.

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::core::scan::{effective_line, read_text_file, read_text_files};
use crate::core::{Action, DefenderContext, DefenderError, Finding, Result, Severity};

/// Files that list modules to load at boot.
const LOAD_CONFIG_FILES: &[&str] = &["/etc/modules"];
/// Directories containing drop-in module-load configuration files.
const LOAD_CONFIG_DIRS: &[&str] = &["/etc/modules-load.d", "/usr/lib/modules-load.d"];

/// A module currently loaded into the kernel.
#[derive(Debug, PartialEq, Eq)]
pub struct Module {
    /// Module name as reported by the kernel.
    pub name: String,
    /// Memory footprint in bytes.
    pub size: u64,
    /// Other modules that depend on this one.
    pub used_by: Vec<String>,
}

/// Report loaded modules with no file on disk, and modules set to load at boot.
pub fn run(ctx: &DefenderContext) -> Result {
    let modules = loaded_modules()?;
    ctx.debug(&format!("{} module(s) loaded", modules.len()));
    ctx.log_msg(&format!("[+] {} kernel module(s) loaded", modules.len()));

    report_untracked(ctx, &modules)?;
    report_hidden_modules(ctx, &modules);
    report_load_config(ctx);
    report_modprobe_hooks(ctx);

    ctx.emit(Finding::new(
        Severity::Info,
        "kernel_modules",
        "A rootkit module can unlink itself from the module list — treat a clean result as weak evidence",
        "Use specialized rootkit detectors (rkhunter, chkrootkit) for stronger assurance.",
    ));

    Ok(())
}

/// Modules with no matching file under the running kernel's module tree.
fn report_untracked(ctx: &DefenderContext, modules: &[Module]) -> Result {
    let Some(release) = kernel_release() else {
        ctx.emit(Finding::new(
            Severity::Medium,
            "kernel_modules",
            "Could not determine kernel release — on-disk module check skipped",
            "",
        ));
        return Ok(());
    };

    let tree = PathBuf::from(format!("/lib/modules/{}", release));
    if !tree.is_dir() {
        ctx.emit(Finding::new(
            Severity::Medium,
            "kernel_modules",
            format!(
                "{} does not exist — on-disk module check skipped",
                tree.display()
            ),
            "",
        ));
        return Ok(());
    }

    let available = available_modules(&tree);
    ctx.debug(&format!(
        "{} module file(s) under {}",
        available.len(),
        tree.display()
    ));

    let untracked: Vec<&Module> = modules
        .iter()
        .filter(|m| !available.contains(&normalise(&m.name)))
        .collect();

    if untracked.is_empty() {
        ctx.log_msg(&format!(
            "[✓] Every loaded module has a file in {}",
            tree.display()
        ));
        return Ok(());
    }

    for module in untracked {
        ctx.emit(Finding::new(
            Severity::High,
            "kernel_modules",
            format!("Module '{}' has no file under {}", module.name, tree.display()),
            format!(
                "name: {}\nused_by: {}\nnote: built-in and out-of-tree modules can explain this, but so can a rootkit.",
                module.name,
                if module.used_by.is_empty() { "-".to_string() } else { module.used_by.join(", ") }
            ),
        ));
    }

    Ok(())
}

/// Report modules configured to load at boot.
fn report_load_config(ctx: &DefenderContext) {
    let mut entries: Vec<(PathBuf, Vec<String>)> = Vec::new();

    for file in LOAD_CONFIG_FILES {
        let path = Path::new(file);
        if let Some(contents) = read_text_file(path) {
            let names = config_modules(&contents);
            if !names.is_empty() {
                entries.push((path.to_path_buf(), names));
            }
        }
    }

    for dir in LOAD_CONFIG_DIRS {
        for (path, contents) in read_text_files(Path::new(dir)) {
            let names = config_modules(&contents);
            if !names.is_empty() {
                entries.push((path, names));
            }
        }
    }

    if entries.is_empty() {
        ctx.log_msg("[✓] No modules are configured to load at boot");
        return;
    }

    for (path, names) in entries {
        ctx.emit(
            Finding::new(
                Severity::Medium,
                "kernel_modules",
                format!(
                    "Boot-load config {} enables: {}",
                    path.display(),
                    names.join(", ")
                ),
                format!("file: {}\nmodules: {}", path.display(), names.join(", ")),
            )
            .with_path(path),
        );
    }
}

/// `install`/`remove` lines in modprobe.d run an arbitrary shell command as
/// root whenever the named module loads (often at every boot). Distros use
/// a handful (`/bin/true` to blacklist, chaining to the real modprobe);
/// anything that runs something else is reported. A file that is an
/// unmodified package file is trusted whatever its hooks look like (older
/// `alsa-base` chains with `&&`); added or edited files are held to the
/// strict stock forms of [`modprobe_hook_is_benign`].
fn report_modprobe_hooks(ctx: &DefenderContext) {
    let verifier = crate::core::pkg::PkgVerifier::new();
    for dir in [
        "/etc/modprobe.d",
        "/run/modprobe.d",
        "/usr/lib/modprobe.d",
        "/lib/modprobe.d",
    ] {
        for (path, contents) in read_text_files(Path::new(dir)) {
            if verifier.is_pristine(&path) {
                continue;
            }
            for line in contents.lines().filter_map(effective_line) {
                let mut words = line.split_whitespace();
                let kind = words.next().unwrap_or("");
                if kind != "install" && kind != "remove" {
                    continue;
                }
                let module = words.next().unwrap_or("?");
                let cmd: Vec<&str> = words.collect();
                let cmd = cmd.join(" ");
                if modprobe_hook_is_benign(&cmd) {
                    continue;
                }
                let reasons = crate::core::scan::suspicious_matches(&cmd);
                ctx.emit(
                    Finding::new(
                        if reasons.is_empty() {
                            Severity::Medium
                        } else {
                            Severity::Critical
                        },
                        "kernel_modules",
                        format!("modprobe {kind} hook for {module} runs: {cmd}"),
                        format!(
                            "file: {}\nline: {}\npatterns: {}",
                            path.display(),
                            line,
                            reasons.join(", ")
                        ),
                    )
                    .with_path(path.clone()),
                );
            }
        }
    }
}

/// Stock hook commands: blacklisting with exactly `/bin/true` or
/// `/bin/false`, or chaining to the real modprobe with options, module names
/// and the variables kmod expands. kmod runs the command through `/bin/sh`,
/// so anything a shell would interpret (`;`, `&&`, `|`, `$(...)`, backticks,
/// redirections) is not stock. Neither is a modprobe told to read another
/// config (`-C`) or module tree (`-d`), which can carry hooks of its own.
fn modprobe_hook_is_benign(cmd: &str) -> bool {
    const BLOCKERS: &[&str] = &[
        "/bin/true",
        "/bin/false",
        "/usr/bin/true",
        "/usr/bin/false",
        "true",
        "false",
    ];
    const MODPROBE: &[&str] = &[
        "/sbin/modprobe",
        "/usr/sbin/modprobe",
        "/bin/modprobe",
        "/usr/bin/modprobe",
        "modprobe",
    ];
    const SHELL_SYNTAX: &[char] = &[
        ';', '&', '|', '$', '`', '(', ')', '<', '>', '\\', '"', '\'', '{', '}', '*', '?',
    ];
    let words: Vec<&str> = cmd.split_whitespace().collect();
    let Some((&program, args)) = words.split_first() else {
        return false;
    };
    if BLOCKERS.contains(&program) {
        return args.is_empty();
    }
    if !MODPROBE.contains(&program) {
        return false;
    }
    args.iter().all(|w| {
        let expanded_by_kmod = matches!(*w, "$CMDLINE_OPTS" | "$MODPROBE_OPTIONS");
        let other_config = matches!(*w, "-C" | "--config" | "-d" | "--dirname")
            || w.starts_with("--config=")
            || w.starts_with("--dirname=")
            || w.starts_with('/');
        expanded_by_kmod || (!other_config && !w.contains(SHELL_SYNTAX))
    })
}

/// Read and parse the currently loaded modules from `/proc/modules`.
fn loaded_modules() -> Result<Vec<Module>> {
    let contents = read_text_file(Path::new("/proc/modules"))
        .ok_or_else(|| DefenderError::Command("could not read /proc/modules".to_string()))?;
    Ok(parse_proc_modules(&contents))
}

/// Return the running kernel release string from `uname -r`.
fn kernel_release() -> Option<String> {
    let output = Command::new("uname").arg("-r").output().ok()?;
    let release = String::from_utf8_lossy(&output.stdout).trim().to_string();
    (!release.is_empty()).then_some(release)
}

/// Walk the kernel module tree and return all normalised module names present on disk.
fn available_modules(tree: &Path) -> HashSet<String> {
    walkdir::WalkDir::new(tree)
        .into_iter()
        .filter_map(|e| e.ok())
        .filter_map(|entry| {
            let name = entry.path().file_name()?.to_str()?;
            module_stem(name).map(normalise)
        })
        .collect()
}

/// Strip compression and `.ko` suffixes from a module filename, returning the bare stem.
fn module_stem(filename: &str) -> Option<&str> {
    let stem = filename
        .strip_suffix(".zst")
        .or_else(|| filename.strip_suffix(".xz"))
        .or_else(|| filename.strip_suffix(".gz"))
        .unwrap_or(filename);

    stem.strip_suffix(".ko")
}

/// Replace hyphens with underscores so module names compare consistently.
fn normalise(name: &str) -> String {
    name.replace('-', "_")
}

/// Parse `/proc/modules` text into a list of `Module` structs.
fn parse_proc_modules(contents: &str) -> Vec<Module> {
    contents
        .lines()
        .filter(|line| !line.trim().is_empty())
        .filter_map(|line| {
            let fields: Vec<&str> = line.split_whitespace().collect();
            if fields.len() < 4 {
                return None;
            }

            let used_by = match fields[3] {
                "-" => Vec::new(),
                list => list
                    .split(',')
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
                    .collect(),
            };

            Some(Module {
                name: fields[0].to_string(),
                size: fields[1].parse().unwrap_or(0),
                used_by,
            })
        })
        .collect()
}

/// Cross-check /sys/module/ against lsmod — anything visible in sysfs but absent
/// from /proc/modules removed itself from the module list (list_del_init), a classic
/// rootkit self-hiding technique.
fn report_hidden_modules(ctx: &DefenderContext, lsmod: &[Module]) {
    let lsmod_names: HashSet<String> = lsmod.iter().map(|m| normalise(&m.name)).collect();

    let sysfs = Path::new("/sys/module");
    let entries = match std::fs::read_dir(sysfs) {
        Ok(e) => e,
        Err(err) => {
            ctx.debug(&format!("/sys/module unreadable: {}", err));
            return;
        }
    };

    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_dir() {
            continue;
        }
        // Built-in pseudo-entries lack an `initstate` file; real loadable modules have one.
        if !path.join("initstate").exists() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().into_owned();
        let norm = normalise(&name);
        if !lsmod_names.contains(&norm) {
            ctx.emit(
                Finding::new(
                    Severity::Critical,
                    "kernel_modules",
                    format!(
                        "Module '{}' visible in /sys/module/ but hidden from lsmod — rootkit indicator",
                        name
                    ),
                    format!(
                        "name: {}\nsysfs path: {}\n\n\
                         Kernel modules can call list_del_init(&THIS_MODULE->list) to remove \
                         themselves from /proc/modules while remaining fully loaded and active. \
                         This is the primary self-hiding technique used by LKM rootkits. \
                         The module cannot be listed by lsmod or removed by name with rmmod \
                         once hidden, but it remains in /sys/module/. \
                         Inspect /sys/module/{}/initstate for its load state and attempt \
                         rmmod {} — if that fails, a reboot is required to unload it.",
                        name,
                        path.display(),
                        name,
                        name,
                    ),
                )
                .with_action(Action::Manual(format!("rmmod {}", name))),
            );
        }
    }
}

/// Parse a module-load config file, returning the list of module names to load.
fn config_modules(contents: &str) -> Vec<String> {
    contents
        .lines()
        .filter_map(effective_line)
        .map(str::to_string)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const PROC_MODULES: &str = "\
nf_tables 274432 1 - Live 0x0000000000000000
overlay 155648 0 - Live 0x0000000000000000
snd_hda_intel 57344 3 snd_hda_codec,snd_hwdep Live 0x0000000000000000
";

    #[test]
    fn parses_name_and_size() {
        let modules = parse_proc_modules(PROC_MODULES);
        assert_eq!(modules.len(), 3);
        assert_eq!(modules[0].name, "nf_tables");
        assert_eq!(modules[0].size, 274432);
    }

    #[test]
    fn a_dash_means_nothing_depends_on_it() {
        let modules = parse_proc_modules(PROC_MODULES);
        assert!(modules[0].used_by.is_empty());
    }

    #[test]
    fn parses_the_dependant_list() {
        let modules = parse_proc_modules(PROC_MODULES);
        assert_eq!(modules[2].used_by, vec!["snd_hda_codec", "snd_hwdep"]);
    }

    #[test]
    fn malformed_lines_are_skipped() {
        assert!(parse_proc_modules("garbage\n\nalso garbage\n").is_empty());
    }

    #[test]
    fn config_modules_ignores_comments_and_blanks() {
        let config = "# Load these at boot\n\nnf_tables\nbr_netfilter\n";
        assert_eq!(config_modules(config), vec!["nf_tables", "br_netfilter"]);
    }

    #[test]
    fn module_stem_strips_compression_suffixes() {
        assert_eq!(module_stem("nf_tables.ko"), Some("nf_tables"));
        assert_eq!(module_stem("nf_tables.ko.zst"), Some("nf_tables"));
        assert_eq!(module_stem("nf_tables.ko.xz"), Some("nf_tables"));
        assert_eq!(module_stem("nf_tables.ko.gz"), Some("nf_tables"));
    }

    #[test]
    fn module_stem_rejects_metadata_files() {
        assert_eq!(module_stem("modules.dep"), None);
        assert_eq!(module_stem("modules.alias.bin"), None);
    }

    #[test]
    fn hyphen_and_underscore_names_normalise_together() {
        assert_eq!(normalise("snd-hda-intel"), normalise("snd_hda_intel"));
    }

    #[test]
    fn modprobe_hooks_benign_vs_backdoor() {
        for cmd in [
            "/bin/true",
            "/bin/false",
            "/usr/bin/false",
            "/sbin/modprobe --ignore-install snd $CMDLINE_OPTS",
            "/sbin/modprobe -i snd-hda-intel $MODPROBE_OPTIONS",
            "modprobe --ignore-install nouveau",
        ] {
            assert!(modprobe_hook_is_benign(cmd), "{cmd}");
        }
        for cmd in [
            "",
            "/bin/true && /usr/local/lib/.helper",
            "/bin/false; /tmp/x",
            "/bin/true /usr/local/lib/.helper",
            "/opt/.x/run $MODPROBE_OPTIONS",
            "/sbin/modprobe --ignore-install x; /tmp/.x/beacon",
            "/sbin/modprobe $(/usr/local/.x) snd",
            "/sbin/modprobe snd `id`",
            "/sbin/modprobe snd > /dev/null",
            "/sbin/modprobe -C /root/.x.conf snd",
            "/sbin/modprobe --config=/root/.x.conf snd",
            "/sbin/modprobe -d /tmp/tree snd",
            "/usr/local/lib/.helper",
        ] {
            assert!(!modprobe_hook_is_benign(cmd), "{cmd}");
        }
    }
}
