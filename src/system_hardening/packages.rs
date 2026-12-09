//! Integrity of the packages that run logins, privilege and boot.
//!
//! A replaced `sshd`, `sudo`, `pam_unix.so` or `libc` defeats every other
//! check on the box. Two levels of trust:
//!
//! - **`--package-integrity`** verifies each installed critical package with
//!   `dpkg --verify` or `rpm -V` (conffiles are not compared: they are meant
//!   to change). On dpkg it also flags a package whose `md5sums` file has
//!   been deleted or emptied, which otherwise makes `dpkg --verify` silently
//!   pass every file. Failing packages are reinstalled on an explicit yes and
//!   verified again.
//! - **`--verify-signed-packages`** (dpkg only) trusts nothing local: it
//!   downloads the installed version of each critical package through apt's
//!   signed repository chain, unpacks it, and compares every shipped file
//!   byte for byte with the one on disk. An attacker who rewrote both a
//!   binary and its `md5sums` is caught here. It needs the mirror.
//!
//! Without root or a terminal (the TUI), tampered packages are reported with
//! the reinstall command.

use std::collections::HashSet;
use std::fs::File;
use std::io::Read;
use std::os::unix::fs::DirBuilderExt;
use std::path::Path;
use std::process::{Command, Stdio};

use crate::core::pkg::{PkgManager, detect_package_manager};
use crate::core::scan::read_text_file;
use crate::core::{
    Action, DefenderContext, Finding, Result, Severity, Verdict, prompt_yes, require_root,
};

/// Debian/Ubuntu packages behind logins, privilege, core tools and boot.
pub const DEB_CRITICAL: &[&str] = &[
    "openssh-server",
    "openssh-client",
    "openssh-sftp-server",
    "sudo",
    "login",
    "passwd",
    "util-linux",
    "coreutils",
    "bash",
    "libc6",
    "apt",
    "dpkg",
    "libpam-modules",
    "libpam-modules-bin",
    "libpam-runtime",
    "libpam0g",
    "libpam-krb5",
    "libpam-sss",
    "libnss-sss",
    "krb5-user",
    "libkrb5-3",
    "sssd",
    "sssd-common",
    "postfix",
    "postfix-ldap",
    "dovecot-core",
    "dovecot-imapd",
    "dovecot-pop3d",
    "dovecot-ldap",
    "systemd",
    "openssl",
    "grub-common",
    "grub2-common",
    "grub-pc",
    "grub-pc-bin",
    "grub-efi-amd64",
    "grub-efi-amd64-bin",
    "grub-efi-amd64-signed",
    "shim-signed",
    "initramfs-tools",
    "initramfs-tools-core",
    "linux-base",
    "kmod",
    "busybox-initramfs",
    "procps",
    "iproute2",
    "findutils",
];

/// RHEL/Fedora/Rocky equivalents of [`DEB_CRITICAL`].
pub const RPM_CRITICAL: &[&str] = &[
    "openssh-server",
    "openssh-clients",
    "sudo",
    "shadow-utils",
    "util-linux",
    "coreutils",
    "bash",
    "glibc",
    "rpm",
    "dnf",
    "yum",
    "pam",
    "sssd",
    "sssd-client",
    "krb5-libs",
    "postfix",
    "dovecot",
    "systemd",
    "openssl",
    "openssl-libs",
    "grub2-common",
    "grub2-pc",
    "grub2-efi-x64",
    "shim-x64",
    "dracut",
    "kmod",
    "procps-ng",
    "iproute",
    "findutils",
];

/// Shipped paths whose content does not matter for integrity.
const IGNORED_PREFIXES: &[&str] = &[
    "/usr/share/doc/",
    "/usr/share/man/",
    "/usr/share/info/",
    "/usr/share/locale/",
    "/usr/share/lintian/",
];

/// dpkg's per-package control files.
const DPKG_INFO: &str = "/var/lib/dpkg/info";
/// dpkg's package database.
const DPKG_STATUS: &str = "/var/lib/dpkg/status";

/// One package that failed verification, and why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tampered {
    /// Package name.
    pub package: String,
    /// One entry per problem: `changed /path`, `missing /path` or
    /// `no md5sums for /path`.
    pub problems: Vec<String>,
}

/// Verify critical packages and, interactively, reinstall the failing ones.
pub fn run(ctx: &DefenderContext) -> Result {
    let pm = detect_package_manager();
    if pm == PkgManager::Unknown {
        ctx.log_msg("[!] Neither dpkg nor rpm found — package integrity not checked");
        return Ok(());
    }
    let packages = installed_critical(pm);
    ctx.log_msg(&format!(
        "[+] Verifying {} critical package(s)...",
        packages.len()
    ));
    let bad = tampered(pm, &packages);
    if bad.is_empty() {
        ctx.log_msg("[✓] Every critical package matches the package database");
        return Ok(());
    }

    let names: Vec<&str> = bad.iter().map(|t| t.package.as_str()).collect();
    let can_change = ctx.interactive() && require_root().is_ok();
    if ctx.interactive() && !can_change {
        println!("[!] Not running as root — tampered packages are listed, not reinstalled.");
    }
    for t in &bad {
        println!("    {}: {}", t.package, summary(&t.problems));
    }
    let approved = can_change
        && prompt_yes(&format!(
            "[?] Reinstall {} from the package mirror? (y/N)",
            names.join(" ")
        ))?;
    if !approved {
        for t in &bad {
            report(ctx, pm, t, false);
        }
        return Ok(());
    }

    ctx.run_remediation(&reinstall_command(pm, &names));
    let names: Vec<String> = names.iter().map(|s| s.to_string()).collect();
    let still = tampered(pm, &names);
    ctx.log_msg(&format!(
        "[✓] Reinstalled {} package(s), {} still failing",
        names.len(),
        still.len()
    ));
    for t in &still {
        report(ctx, pm, t, true);
    }
    Ok(())
}

/// Compare every critical package with its signed `.deb` from the mirror.
pub fn run_signed(ctx: &DefenderContext) -> Result {
    if detect_package_manager() != PkgManager::Dpkg {
        ctx.log_msg("[!] Signed package comparison needs dpkg and apt — skipped");
        return Ok(());
    }
    // Created, not reused: a directory someone planted at this name in the
    // world-writable temp dir makes this fail instead of being written into.
    let work = std::env::temp_dir().join(format!("defender-signed-{}", std::process::id()));
    if let Err(e) = std::fs::DirBuilder::new().mode(0o700).create(&work) {
        ctx.log_msg(&format!("[!] Cannot create {}: {e}", work.display()));
        return Ok(());
    }
    let packages = installed_critical(PkgManager::Dpkg);
    let as_root = require_root().is_ok();
    let mut differing = 0;
    let mut unverified = Vec::new();
    for pkg in &packages {
        ctx.progress(&format!("Comparing {pkg} with its signed package"));
        match compare_with_signed(pkg, &work, as_root) {
            Ok(diffs) => {
                for (path, spec) in diffs {
                    differing += 1;
                    ctx.emit(
                        Finding::new(
                            Severity::Critical,
                            "packages",
                            format!("{path} differs from the signed {spec} package"),
                            format!("file: {path}\npackage: {spec}"),
                        )
                        .with_path(path.clone().into())
                        .with_context("package", pkg.clone())
                        .with_verdict(
                            Verdict::Remove,
                            "The file on disk is not what the distribution shipped, and \
                             the local checksums did not say so. Keep a copy as evidence, \
                             then reinstall the package.",
                        )
                        .with_action(Action::Manual(format!(
                            "cp -a {path} /root/evidence/ ; apt-get --reinstall install {pkg}"
                        ))),
                    );
                }
            }
            Err(why) => unverified.push(format!("{pkg} ({why})")),
        }
    }
    let _ = std::fs::remove_dir_all(&work);
    if !unverified.is_empty() {
        ctx.emit(
            Finding::new(
                Severity::Medium,
                "packages",
                format!(
                    "{} critical package(s) could not be compared",
                    unverified.len()
                ),
                unverified.join("\n"),
            )
            .with_verdict(
                Verdict::Investigate,
                "The mirror was unreachable or no longer has the installed version. \
                 These packages are only as trustworthy as the local checksums.",
            ),
        );
    }
    ctx.log_msg(&format!(
        "[✓] Compared {} package(s) with signed copies: {differing} file(s) differ, {} not compared",
        packages.len() - unverified.len(),
        unverified.len()
    ));
    Ok(())
}

/// Installed packages from the critical list for this package manager.
fn installed_critical(pm: PkgManager) -> Vec<String> {
    match pm {
        PkgManager::Dpkg => {
            let status = read_text_file(Path::new(DPKG_STATUS)).unwrap_or_default();
            let wanted: HashSet<&str> = DEB_CRITICAL.iter().copied().collect();
            let mut found: Vec<String> = installed_in(&status)
                .into_iter()
                .filter(|p| wanted.contains(p.as_str()))
                .collect();
            found.sort();
            found.dedup();
            found
        }
        PkgManager::Rpm => {
            let out = Command::new("rpm")
                .args(["-q", "--qf", "%{NAME}\\n"])
                .args(RPM_CRITICAL)
                .stderr(Stdio::null())
                .output()
                .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
                .unwrap_or_default();
            let wanted: HashSet<&str> = RPM_CRITICAL.iter().copied().collect();
            let mut found: Vec<String> = out
                .lines()
                .map(str::trim)
                .filter(|l| wanted.contains(l))
                .map(str::to_string)
                .collect();
            found.sort();
            found.dedup();
            found
        }
        PkgManager::Unknown => Vec::new(),
    }
}

/// Names of packages in dpkg status text whose files are on disk: the third
/// word of `Status:` is `installed` or a trigger state, whatever the
/// selection, so held packages and ones marked for removal count.
pub fn installed_in(status: &str) -> Vec<String> {
    status
        .split("\n\n")
        .filter_map(|stanza| {
            let mut name = None;
            let mut on_disk = false;
            for line in stanza.lines() {
                if let Some(n) = line.strip_prefix("Package: ") {
                    name = Some(n.trim().to_string());
                }
                if let Some(st) = line.strip_prefix("Status: ") {
                    on_disk = matches!(
                        st.split_whitespace().nth(2),
                        Some("installed" | "triggers-pending" | "triggers-awaited")
                    );
                }
            }
            name.filter(|_| on_disk)
        })
        .collect()
}

/// Verify `packages` in parallel and return the failing ones, sorted.
fn tampered(pm: PkgManager, packages: &[String]) -> Vec<Tampered> {
    let threads = std::thread::available_parallelism().map_or(2, |n| n.get());
    let chunk = packages.len().div_ceil(threads).max(1);
    let mut out: Vec<Tampered> = std::thread::scope(|s| {
        let handles: Vec<_> = packages
            .chunks(chunk)
            .map(|part| {
                s.spawn(move || {
                    part.iter()
                        .filter_map(|p| {
                            let problems = verify(pm, p);
                            (!problems.is_empty()).then(|| Tampered {
                                package: p.clone(),
                                problems,
                            })
                        })
                        .collect::<Vec<_>>()
                })
            })
            .collect();
        handles
            .into_iter()
            .filter_map(|h| h.join().ok())
            .flatten()
            .collect()
    });
    out.sort_by(|a, b| a.package.cmp(&b.package));
    out
}

/// Problems with one package.
fn verify(pm: PkgManager, pkg: &str) -> Vec<String> {
    let (bin, args): (&str, [&str; 2]) = match pm {
        PkgManager::Dpkg => ("dpkg", ["--verify", pkg]),
        PkgManager::Rpm => ("rpm", ["-V", pkg]),
        PkgManager::Unknown => return Vec::new(),
    };
    let out = Command::new(bin)
        .args(args)
        .stderr(Stdio::null())
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
        .unwrap_or_default();
    let mut problems = parse_verify(&out);
    if pm == PkgManager::Dpkg
        && let Some(p) = missing_md5sums(pkg)
    {
        problems.push(p);
    }
    problems
}

/// Content problems in `dpkg --verify` or `rpm -V` output, as `changed
/// /path` or `missing /path`. Conffiles (marked `c`) and documentation are
/// skipped; only a checksum change (`5` in the third flag) counts as changed,
/// since mode or mtime alone differ for many harmless reasons.
pub fn parse_verify(output: &str) -> Vec<String> {
    output
        .lines()
        .filter_map(|line| {
            let fields: Vec<&str> = line.split_whitespace().collect();
            let (&flags, &path) = (fields.first()?, fields.last()?);
            if !path.starts_with('/') || IGNORED_PREFIXES.iter().any(|p| path.starts_with(p)) {
                return None;
            }
            let conffile = fields.len() >= 3 && fields[fields.len() - 2] == "c";
            if flags == "missing" {
                return (!conffile).then(|| format!("missing {path}"));
            }
            (!conffile && flags.chars().nth(2) == Some('5')).then(|| format!("changed {path}"))
        })
        .collect()
}

/// A problem line when `pkg` has no usable md5sums yet ships a regular file
/// that is not a conffile: dpkg writes md5sums for every such package, so a
/// missing one means `dpkg --verify` has nothing to check against.
fn missing_md5sums(pkg: &str) -> Option<String> {
    let read = |ext| {
        info_path(pkg, ext)
            .and_then(|f| read_text_file(Path::new(&f)))
            .unwrap_or_default()
    };
    if !read("md5sums").trim().is_empty() {
        return None;
    }
    let is_file = |p: &str| std::fs::symlink_metadata(p).is_ok_and(|m| m.file_type().is_file());
    first_unverified_file(&read("list"), &read("conffiles"), is_file)
        .map(|p| format!("no md5sums for {p}"))
}

/// The first path of a dpkg file list that is not a conffile and is a
/// regular file.
pub fn first_unverified_file<'a>(
    list: &'a str,
    conffiles: &str,
    is_file: impl Fn(&str) -> bool,
) -> Option<&'a str> {
    // Newer dpkg may append flags after a conffile's path.
    let conf: HashSet<&str> = conffiles
        .lines()
        .filter_map(|l| l.split_whitespace().next())
        .collect();
    list.lines()
        .map(str::trim)
        .find(|p| !p.is_empty() && !conf.contains(p) && is_file(p))
}

/// A dpkg control file of `pkg`: `<pkg>.<ext>`, else the multi-arch
/// `<pkg>:<arch>.<ext>`.
fn info_path(pkg: &str, ext: &str) -> Option<String> {
    let exact = format!("{DPKG_INFO}/{pkg}.{ext}");
    if Path::new(&exact).exists() {
        return Some(exact);
    }
    let (prefix, suffix) = (format!("{pkg}:"), format!(".{ext}"));
    std::fs::read_dir(DPKG_INFO)
        .ok()?
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .find(|n| n.starts_with(&prefix) && n.ends_with(&suffix))
        .map(|n| format!("{DPKG_INFO}/{n}"))
}

/// The command that reinstalls `packages`, keeping modified conffiles.
fn reinstall_command<'a>(pm: PkgManager, packages: &[&'a str]) -> Vec<&'a str> {
    let mut cmd: Vec<&str> = match pm {
        PkgManager::Dpkg => vec![
            "apt-get",
            "-y",
            "-o",
            "Dpkg::Options::=--force-confold",
            "--reinstall",
            "install",
        ],
        PkgManager::Rpm => vec!["dnf", "-y", "reinstall"],
        PkgManager::Unknown => return Vec::new(),
    };
    cmd.extend_from_slice(packages);
    cmd
}

/// First few problems, for one line of output.
fn summary(problems: &[String]) -> String {
    let mut s = problems
        .iter()
        .take(3)
        .cloned()
        .collect::<Vec<_>>()
        .join(", ");
    if problems.len() > 3 {
        s.push_str(&format!(", and {} more", problems.len() - 3));
    }
    s
}

/// Emit a finding for a tampered package. `after_reinstall` means a
/// reinstall already ran and did not fix it.
fn report(ctx: &DefenderContext, pm: PkgManager, t: &Tampered, after_reinstall: bool) {
    let (summary_line, advice) = if after_reinstall {
        (
            format!("{} is STILL tampered after reinstall", t.package),
            "The package cache or the local checksums may themselves be compromised. \
             Run --verify-signed-packages to compare against the mirror.",
        )
    } else {
        (
            format!("{} fails verification: {}", t.package, summary(&t.problems)),
            "A file of a login, privilege or boot package no longer matches what was \
             installed, or its checksums were deleted. Keep a copy as evidence, then \
             reinstall the package.",
        )
    };
    ctx.emit(
        Finding::new(
            Severity::Critical,
            "packages",
            summary_line,
            format!("package: {}\n{}", t.package, t.problems.join("\n")),
        )
        .with_context("package", t.package.clone())
        .with_verdict(Verdict::Remove, advice)
        .with_action(Action::Manual(
            reinstall_command(pm, &[&t.package]).join(" "),
        )),
    );
}

/// Download the installed version of `pkg`, unpack it and return every
/// shipped file whose live copy differs, with the `name=version` compared.
fn compare_with_signed(
    pkg: &str,
    work: &Path,
    as_root: bool,
) -> std::result::Result<Vec<(String, String)>, String> {
    let query = |field: &str| {
        Command::new("dpkg-query")
            .args(["-W", &format!("-f=${{{field}}}"), pkg])
            .stderr(Stdio::null())
            .output()
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
            .unwrap_or_default()
    };
    let version = query("Version");
    if version.is_empty() {
        return Err("version unknown".into());
    }
    let spec = format!("{pkg}={version}");
    let dir = work.join(pkg);
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;

    let mut download = Command::new("apt-get");
    if as_root {
        // apt drops to _apt for downloads, which cannot write the work dir.
        download.args(["-o", "APT::Sandbox::User=root"]);
    }
    let ok = download
        .args(["download", &spec])
        .current_dir(&dir)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success());
    if !ok {
        return Err("download failed".into());
    }
    let deb = std::fs::read_dir(&dir)
        .map_err(|e| e.to_string())?
        .flatten()
        .map(|e| e.path())
        .find(|p| p.extension().is_some_and(|e| e == "deb"))
        .ok_or("no .deb downloaded")?;
    let tree = dir.join("x");
    let unpacked = Command::new("dpkg-deb")
        .arg("-x")
        .arg(&deb)
        .arg(&tree)
        .status()
        .is_ok_and(|s| s.success());
    if !unpacked {
        return Err("unpack failed".into());
    }

    let mut diffs = Vec::new();
    for entry in walkdir::WalkDir::new(&tree).into_iter().flatten() {
        if !entry.file_type().is_file() {
            continue;
        }
        let Ok(rel) = entry.path().strip_prefix(&tree) else {
            continue;
        };
        let live = format!("/{}", rel.display());
        if live.starts_with("/etc/") || IGNORED_PREFIXES.iter().any(|p| live.starts_with(p)) {
            continue;
        }
        // Removed files are dpkg --verify's job; diversions move files away.
        if !Path::new(&live).exists() {
            continue;
        }
        if !same_contents(entry.path(), Path::new(&live)).unwrap_or(false) {
            diffs.push((live, spec.clone()));
        }
    }
    let _ = std::fs::remove_dir_all(&dir);
    Ok(diffs)
}

/// Whether two files hold the same bytes.
fn same_contents(a: &Path, b: &Path) -> std::io::Result<bool> {
    let (mut fa, mut fb) = (File::open(a)?, File::open(b)?);
    if fa.metadata()?.len() != fb.metadata()?.len() {
        return Ok(false);
    }
    let (mut buf_a, mut buf_b) = (vec![0u8; 65536], vec![0u8; 65536]);
    loop {
        let n = fa.read(&mut buf_a)?;
        if n == 0 {
            return Ok(true);
        }
        fb.read_exact(&mut buf_b[..n])?;
        if buf_a[..n] != buf_b[..n] {
            return Ok(false);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn held_and_removal_marked_packages_are_installed() {
        let status = "\
Package: bash
Status: install ok installed

Package: sudo
Status: hold ok installed

Package: gone
Status: deinstall ok config-files

Package: libc6
Architecture: amd64
Status: install ok triggers-pending
";
        assert_eq!(installed_in(status), vec!["bash", "sudo", "libc6"]);
    }

    #[test]
    fn only_checksum_changes_and_missing_files_count() {
        let out = "\
??5??????   /usr/sbin/sshd
??5?????? c /etc/ssh/sshd_config
.M.......   /usr/bin/sudo
missing     /usr/lib/x86_64-linux-gnu/security/pam_unix.so
missing   c /etc/pam.d/sudo
??5??????   /usr/share/doc/sudo/changelog.gz
S.5....T.    /usr/bin/passwd
";
        assert_eq!(
            parse_verify(out),
            vec![
                "changed /usr/sbin/sshd",
                "missing /usr/lib/x86_64-linux-gnu/security/pam_unix.so",
                "changed /usr/bin/passwd",
            ]
        );
    }

    #[test]
    fn a_package_without_md5sums_is_flagged_by_its_first_real_file() {
        let list = "/.\n/etc\n/etc/foo.conf\n/usr/bin/foo\n";
        let conffiles = "/etc/foo.conf obsolete\n";
        let is_file = |p: &str| p == "/etc/foo.conf" || p == "/usr/bin/foo";
        assert_eq!(
            first_unverified_file(list, conffiles, is_file),
            Some("/usr/bin/foo")
        );
        assert_eq!(
            first_unverified_file("/.\n/etc/foo.conf\n", conffiles, is_file),
            None
        );
    }

    #[test]
    fn reinstall_keeps_conffiles_on_dpkg() {
        let cmd = reinstall_command(PkgManager::Dpkg, &["sudo", "bash"]);
        assert!(cmd.contains(&"Dpkg::Options::=--force-confold"));
        assert_eq!(&cmd[cmd.len() - 2..], ["sudo", "bash"]);
        assert_eq!(
            reinstall_command(PkgManager::Rpm, &["sudo"]),
            ["dnf", "-y", "reinstall", "sudo"]
        );
    }

    #[test]
    fn byte_comparison_detects_a_same_length_change() {
        let dir = tempfile::tempdir().unwrap();
        let (a, b, c) = (
            dir.path().join("a"),
            dir.path().join("b"),
            dir.path().join("c"),
        );
        std::fs::write(&a, b"original").unwrap();
        std::fs::write(&b, b"original").unwrap();
        std::fs::write(&c, b"0riginal").unwrap();
        assert!(same_contents(&a, &b).unwrap());
        assert!(!same_contents(&a, &c).unwrap());
    }
}
