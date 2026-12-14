//! Stopgap block of kernel modules with known local privilege escalations.
//!
//! Until a patched kernel is installed, the cheapest defence against a
//! kernel LPE in a module is to stop that module loading. Most of these load
//! on demand when an unprivileged process opens a socket or a device, so a
//! foothold can pull them in at will.
//!
//! The block is written to `/run/modprobe.d`, a tmpfs, so it disappears on
//! reboot and can never stop the box booting. Each module gets
//! `install <m> /bin/false` and `blacklist <m>`, plus `alias <m> off` when it
//! has softdeps (kmod 29 ignores `install` for those). KVM nested
//! virtualisation is turned off too. Afterwards `modprobe -n -v` confirms
//! that no module would load.
//!
//! Each module carries a cost: `tun` breaks OpenVPN and some container
//! networking, `esp4`/`esp6`/`ah6` break IPsec, `pppoe` PPP links, `ksmbd`
//! the in-kernel SMB server and `sctp` telephony stacks. On a router box the
//! VPN and PPP modules are left alone. Blocking is asked once for the whole
//! list, and unloading each loaded module separately. The prompt shows the
//! running kernel release, a CVE record link for each flaw (where the fixed
//! kernel versions are listed: compare them with the release), and says
//! that nested virtualisation goes off with the block.
//!
//! Without a terminal (the TUI) or root, unblocked modules are reported.

use std::collections::HashSet;
use std::path::Path;
use std::process::Command;

use crate::core::scan::read_text_file;
use crate::core::{
    Action, BoxType, DefenderContext, Finding, Result, Severity, Verdict, prompt_yes, require_root,
};

/// Modules to block and the flaw each one carries. `sctp_diag` precedes
/// `sctp` so it is unloaded first.
pub const LPE_MODULES: &[(&str, &str)] = &[
    ("algif_aead", "Copy Fail CVE-2026-31431"),
    (
        "esp4",
        "Dirty Frag CVE-2026-43284, Fragnesia CVE-2026-46300, DirtyClone CVE-2026-43503",
    ),
    (
        "esp6",
        "Dirty Frag CVE-2026-43284, Fragnesia CVE-2026-46300, DirtyClone CVE-2026-43503",
    ),
    ("rxrpc", "Dirty Frag CVE-2026-43500"),
    ("rds", "PinTheft CVE-2026-43494"),
    ("act_pedit", "pedit COW CVE-2026-46331"),
    ("ah6", "DirtyAH6 CVE-2026-80844"),
    ("tun", "TUNderflow CVE-2026-81000"),
    ("pppoe", "PPPoEject CVE-2026-68121"),
    (
        "ksmbd",
        "kernel SMB server RCE flaws, Oct 2026 (precaution)",
    ),
    ("sctp_diag", "DiagSpill CVE-2026-74469"),
    ("sctp", "DiagSpill CVE-2026-74469"),
];

/// Base of the public CVE record pages.
const CVE_RECORD: &str = "https://www.cve.org/CVERecord?id=";

/// Modules a router needs for VPN and uplink, never blocked on one.
const ROUTER_NEEDS: &[&str] = &["esp4", "esp6", "ah6", "tun", "pppoe"];
/// The temporary modprobe configuration this writes.
const CONF: &str = "/run/modprobe.d/disable-kernel-lpe-modules.conf";
/// Directories modprobe reads configuration from.
const MODPROBE_DIRS: &[&str] = &[
    "/etc/modprobe.d",
    "/run/modprobe.d",
    "/lib/modprobe.d",
    "/usr/lib/modprobe.d",
];
/// KVM parameters that report nested virtualisation.
const KVM_NESTED: &[&str] = &[
    "/sys/module/kvm_intel/parameters/nested",
    "/sys/module/kvm_amd/parameters/nested",
];

/// What `modprobe -n -v <module>` says would happen on a load request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Block {
    /// An `install … /bin/false` rule, ours or an identical one, applies.
    Ours,
    /// Another `install` rule applies; the module cannot load either way.
    Other(String),
    /// `alias <m> off` leaves nothing to load.
    Aliased,
    /// The module would load. Holds the line that shows it.
    Open(String),
}

/// Block the listed modules until reboot, interactively.
pub fn run(ctx: &DefenderContext) -> Result {
    let release = read_text_file(Path::new("/proc/sys/kernel/osrelease"))
        .unwrap_or_default()
        .trim()
        .to_string();
    let builtin = read_text_file(Path::new(&format!(
        "/lib/modules/{release}/modules.builtin"
    )))
    .unwrap_or_default();
    let skip_router = ctx.box_type() == BoxType::Router;
    let (built_in, candidates): (Vec<_>, Vec<_>) = LPE_MODULES
        .iter()
        .copied()
        .filter(|(m, _)| !(skip_router && ROUTER_NEEDS.contains(m)))
        .partition(|(m, _)| is_builtin(&builtin, m));

    let open: Vec<(&str, &str)> = candidates
        .iter()
        .copied()
        .filter(|(m, _)| matches!(dry_run(m, false), Block::Open(_)))
        .collect();

    if !built_in.is_empty() {
        ctx.log_msg(&format!(
            "[!] Built into the running kernel, cannot be blocked: {}",
            names(&built_in)
        ));
    }
    if open.is_empty() {
        ctx.log_msg("[✓] Every listed LPE module is already blocked or built in");
        report_kvm_nested(ctx);
        return Ok(());
    }

    let can_change = ctx.interactive() && require_root().is_ok();
    if ctx.interactive() && !can_change {
        println!("[!] Not running as root — modules are listed, not blocked.");
    }
    let listing: Vec<String> = open
        .iter()
        .map(|(m, why)| {
            let links = cve_links(why);
            if links.is_empty() {
                format!("{m}: {why}")
            } else {
                format!("{m}: {why}\n      {}", links.join("\n      "))
            }
        })
        .collect();
    let approved = can_change
        && prompt_yes(&format!(
            "[?] Running kernel {release}. Block these kernel modules until reboot?\n    {}\n    \
             tun breaks OpenVPN, esp/ah break IPsec, ksmbd the kernel SMB server. KVM \
             nested virtualisation is turned off too (kvm_intel/kvm_amd nested=0): \
             VMs inside guests stop working. (y/N)",
            listing.join("\n    ")
        ))?;

    if !approved {
        report_open(ctx, &open);
        report_kvm_nested(ctx);
        return Ok(());
    }

    let softdeps = softdep_modules(&release);
    if !write_conf(ctx, &candidates, &softdeps) {
        report_open(ctx, &open);
        return Ok(());
    }

    let loaded = loaded_modules();
    for (m, why) in &candidates {
        if loaded.contains(&module_key(m))
            && prompt_yes(&format!(
                "[?] {m} is loaded ({why}). Unload it now? Anything using it stops. (y/N)"
            ))?
        {
            ctx.run_remediation(&["modprobe", "-r", m]);
        }
    }

    let still_open: Vec<(&str, &str)> = candidates
        .iter()
        .copied()
        .filter(|(m, _)| {
            let state = dry_run(m, softdeps.contains(&module_key(m)));
            if let Block::Other(how) = &state {
                ctx.log_msg(&format!(
                    "[+] {m} was already blocked by `install {m} {how}`"
                ));
            }
            matches!(state, Block::Open(_))
        })
        .collect();
    let still_loaded: Vec<(&str, &str)> = {
        let now = loaded_modules();
        candidates
            .iter()
            .copied()
            .filter(|(m, _)| now.contains(&module_key(m)))
            .collect()
    };
    ctx.log_msg(&format!(
        "[✓] {} module(s) blocked until reboot in {CONF}; install a patched kernel before rebooting",
        candidates.len() - still_open.len()
    ));
    if !still_open.is_empty() {
        report_open(ctx, &still_open);
    }
    for (m, why) in still_loaded {
        ctx.emit(
            Finding::new(
                Severity::High,
                "lpe_modules",
                format!("{m} is blocked but still loaded"),
                format!("module: {m}\nflaw: {why}"),
            )
            .with_context("module", m)
            .with_verdict(
                Verdict::Investigate,
                "Something is using it, so it could not be unloaded. Reboot into a \
                 patched kernel, or stop what uses it (lsmod shows the holders).",
            )
            .with_action(Action::Manual(format!("modprobe -r {m}"))),
        );
    }
    report_kvm_nested(ctx);
    Ok(())
}

/// A module name as kmod compares it: `-` and `_` are the same.
pub fn module_key(name: &str) -> String {
    name.replace('-', "_")
}

/// The module a `.ko` path stands for, compressed suffixes included.
pub fn module_of(path: &str) -> String {
    let file = path.trim().rsplit('/').next().unwrap_or("");
    module_key(file.split(".ko").next().unwrap_or(file))
}

/// Whether `modules.builtin` lists `module`.
pub fn is_builtin(builtin: &str, module: &str) -> bool {
    builtin.lines().any(|l| module_of(l) == module_key(module))
}

/// Classify `modprobe -n -v` output. kmod prints `insmod` lines for a
/// module's dependencies, then either an `install` line (blocked) or an
/// `insmod` of the module itself (open). `alias_off` says the name was
/// turned off, in which case printing nothing for the module is a block.
pub fn block_state(module: &str, out: &str, alias_off: bool) -> Block {
    let lines: Vec<&str> = out
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();
    if let Some(cmd) = lines.iter().find_map(|l| l.strip_prefix("install ")) {
        return if cmd.contains("/bin/false") {
            Block::Ours
        } else {
            Block::Other(cmd.trim().to_string())
        };
    }
    let own = lines.iter().find(|l| {
        l.strip_prefix("insmod ")
            .is_some_and(|f| module_of(f) == module_key(module))
    });
    if alias_off && own.is_none() {
        return Block::Aliased;
    }
    Block::Open(
        own.or(lines.first())
            .map_or_else(|| "no output".to_string(), |l| (*l).to_string()),
    )
}

/// The module a `softdep` line declares dependencies for.
pub fn softdep_name(line: &str) -> Option<String> {
    let mut w = line.split_whitespace();
    (w.next()? == "softdep").then(|| w.next().map(module_key))?
}

/// The configuration that blocks `modules`.
pub fn render_conf(modules: &[(&str, &str)], softdeps: &HashSet<String>) -> String {
    let mut t =
        String::from("# Temporary kernel LPE mitigations by linux-defender, cleared on reboot\n");
    for (m, why) in modules {
        t.push_str(&format!("# {why}\ninstall {m} /bin/false\nblacklist {m}\n"));
        if softdeps.contains(&module_key(m)) {
            t.push_str(&format!(
                "# softdeps make kmod 29 ignore install for {m}: turn the name off too\nalias {m} off\n"
            ));
        }
    }
    t.push_str("# Januscape CVE-2026-53359: no nested virtualisation\noptions kvm_intel nested=0\noptions kvm_amd nested=0\n");
    t
}

/// Run `modprobe -n -v` for one module and classify it; `alias_off` as in
/// [`block_state`].
fn dry_run(module: &str, alias_off: bool) -> Block {
    let out = Command::new("modprobe")
        .args(["-n", "-v", module])
        .output()
        .map(|o| {
            let mut s = String::from_utf8_lossy(&o.stdout).into_owned();
            s.push_str(&String::from_utf8_lossy(&o.stderr));
            s
        })
        .unwrap_or_default();
    block_state(module, &out, alias_off)
}

/// Names of loaded modules.
fn loaded_modules() -> HashSet<String> {
    read_text_file(Path::new("/proc/modules"))
        .unwrap_or_default()
        .lines()
        .filter_map(|l| l.split_whitespace().next().map(module_key))
        .collect()
}

/// Modules with softdeps, from the kernel's list and every modprobe file.
fn softdep_modules(release: &str) -> HashSet<String> {
    let mut texts: Vec<String> = read_text_file(Path::new(&format!(
        "/lib/modules/{release}/modules.softdep"
    )))
    .into_iter()
    .collect();
    for dir in MODPROBE_DIRS {
        for entry in std::fs::read_dir(dir).into_iter().flatten().flatten() {
            let path = entry.path();
            if path.extension().is_some_and(|e| e == "conf")
                && let Some(t) = read_text_file(&path)
            {
                texts.push(t);
            }
        }
    }
    texts
        .iter()
        .flat_map(|t| t.lines())
        .filter_map(softdep_name)
        .collect()
}

/// Write [`render_conf`] to the runtime modprobe directory.
fn write_conf(ctx: &DefenderContext, modules: &[(&str, &str)], softdeps: &HashSet<String>) -> bool {
    let result = std::fs::create_dir_all("/run/modprobe.d")
        .and_then(|()| std::fs::write(CONF, render_conf(modules, softdeps)));
    match result {
        Ok(()) => {
            let msg = format!("Wrote {CONF} blocking {}", names(modules));
            ctx.log_msg(&format!("[+] {msg}"));
            let _ = ctx.log(&msg);
            true
        }
        Err(e) => {
            ctx.log_msg(&format!("[!] Could not write {CONF}: {e}"));
            false
        }
    }
}

/// Space-separated module names.
fn names(modules: &[(&str, &str)]) -> String {
    modules
        .iter()
        .map(|(m, _)| *m)
        .collect::<Vec<_>>()
        .join(" ")
}

/// A CVE record link for each `CVE-YYYY-N` id in `text`.
pub fn cve_links(text: &str) -> Vec<String> {
    text.split(|c: char| !(c.is_ascii_alphanumeric() || c == '-'))
        .filter(|w| {
            let mut parts = w.splitn(3, '-');
            parts.next() == Some("CVE")
                && parts
                    .next()
                    .is_some_and(|y| y.len() == 4 && y.bytes().all(|b| b.is_ascii_digit()))
                && parts
                    .next()
                    .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
        })
        .map(|id| format!("{CVE_RECORD}{id}"))
        .collect()
}

/// One finding for every module that can still load; loaded ones are worse.
fn report_open(ctx: &DefenderContext, open: &[(&str, &str)]) {
    let loaded = loaded_modules();
    for (m, why) in open {
        let is_loaded = loaded.contains(&module_key(m));
        ctx.emit(
            Finding::new(
                if is_loaded {
                    Severity::High
                } else {
                    Severity::Medium
                },
                "lpe_modules",
                format!(
                    "Kernel module {m} can be loaded ({why}){}",
                    if is_loaded { ", and is loaded" } else { "" }
                ),
                format!(
                    "module: {m}\nflaw: {why}\nloaded: {is_loaded}{}",
                    cve_links(why)
                        .iter()
                        .map(|l| format!("\nrecord: {l}"))
                        .collect::<String>()
                ),
            )
            .with_context("module", *m)
            .with_verdict(
                Verdict::Investigate,
                format!(
                    "Unprivileged code can usually make the kernel load {m} on demand. \
                     Unless a scored service needs it, block it until a patched kernel \
                     is installed."
                ),
            )
            .with_action(Action::Manual(format!(
                "echo 'install {m} /bin/false' >> {CONF} && modprobe -r {m}"
            ))),
        );
    }
}

/// Report KVM nested virtualisation left on.
fn report_kvm_nested(ctx: &DefenderContext) {
    for path in KVM_NESTED {
        let on = read_text_file(Path::new(path)).is_some_and(|v| matches!(v.trim(), "1" | "Y"));
        if on {
            ctx.emit(
                Finding::new(
                    Severity::Medium,
                    "lpe_modules",
                    "KVM nested virtualisation is on",
                    format!("{path} = Y\nflaw: Januscape CVE-2026-53359"),
                )
                .with_path(Path::new(path).to_path_buf())
                .with_verdict(
                    Verdict::Investigate,
                    "Takes effect when the KVM module is next loaded. Reload it, or \
                     reboot, once no VM is running.",
                ),
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const KO: &str = "/lib/modules/6.8.0-1-generic/kernel/net/sctp/sctp.ko.zst";

    #[test]
    fn module_names_compare_like_kmod() {
        assert_eq!(module_of(KO), "sctp");
        assert_eq!(module_of("kernel/net/sctp/sctp_diag.ko"), "sctp_diag");
        assert_eq!(module_key("algif-aead"), "algif_aead");
    }

    #[test]
    fn builtin_matches_whole_names() {
        let builtin = "kernel/net/sctp/sctp_diag.ko\nkernel/crypto/algif_aead.ko\n";
        assert!(is_builtin(builtin, "algif_aead"));
        assert!(is_builtin(builtin, "sctp_diag"));
        assert!(!is_builtin(builtin, "sctp"), "sctp_diag is not sctp");
    }

    #[test]
    fn an_install_line_means_blocked_even_after_dependency_loads() {
        let out = "insmod /lib/modules/x/kernel/crypto/af_alg.ko\ninstall /bin/false\n";
        assert_eq!(block_state("algif_aead", out, false), Block::Ours);
        assert_eq!(
            block_state("ksmbd", "install /bin/true", false),
            Block::Other("/bin/true".into())
        );
    }

    #[test]
    fn an_insmod_of_the_module_itself_means_open() {
        let out = "insmod /lib/modules/x/kernel/crypto/af_alg.ko\ninsmod /lib/modules/x/kernel/crypto/algif_aead.ko.zst\n";
        match block_state("algif_aead", out, false) {
            Block::Open(line) => assert!(line.ends_with("algif_aead.ko.zst")),
            other => panic!("expected Open, got {other:?}"),
        }
        assert_eq!(block_state("ksmbd", "", true), Block::Aliased);
        assert!(matches!(block_state("ksmbd", "", false), Block::Open(_)));
    }

    #[test]
    fn softdep_modules_also_get_an_alias_off() {
        assert_eq!(
            softdep_name("softdep ksmbd pre: crc32"),
            Some("ksmbd".into())
        );
        assert_eq!(softdep_name("install ksmbd /bin/false"), None);
        let conf = render_conf(
            &[("ksmbd", "x"), ("tun", "y")],
            &HashSet::from(["ksmbd".into()]),
        );
        assert!(conf.contains("install ksmbd /bin/false\nblacklist ksmbd\n"));
        assert!(conf.contains("alias ksmbd off"));
        assert!(!conf.contains("alias tun off"));
        assert!(conf.contains("options kvm_intel nested=0"));
    }

    #[test]
    fn every_cve_gets_a_record_link() {
        let links = cve_links(LPE_MODULES[1].1);
        assert_eq!(links.len(), 3);
        assert_eq!(links[0], format!("{CVE_RECORD}CVE-2026-43284"));
        assert!(cve_links("kernel SMB server RCE flaws, Oct 2026").is_empty());
        assert!(cve_links("CVE-26-1 CVE-2026- CVE-2026-x").is_empty());
    }

    #[test]
    fn sctp_diag_is_unloaded_before_sctp() {
        let pos = |m| LPE_MODULES.iter().position(|(n, _)| *n == m).unwrap();
        assert!(pos("sctp_diag") < pos("sctp"));
    }
}
