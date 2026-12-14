//! Rootkit detection via independent source cross-check.
//!
//! Rootkits hide processes and ports by intercepting kernel interfaces such as
//! the getdents64 syscall or netlink sockets.  By comparing two independent
//! views of the same data — one from the kernel's `/proc` filesystem and one
//! from userspace tools (`ps`, `ss`/`netstat`) — we can surface discrepancies
//! that indicate tampering.
//!
//! ## Check 1 — Hidden processes
//! PIDs visible in `/proc` but absent from `ps` output, or vice versa, suggest
//! a rootkit is intercepting one of the two enumeration paths.
//!
//! ## Check 2 — Hidden listening ports
//! Ports listed in `/proc/net/tcp[6]` as LISTEN (state `0A`) but absent from
//! `ss -tlnp` / `netstat -tlnp`, or ports reported by those tools but absent
//! from `/proc/net/tcp`, indicate a rootkit hiding a backdoor listener.

use std::collections::HashSet;

use crate::core::{DefenderContext, Finding, Result, Severity, Verdict};

// ── Process helpers ──────────────────────────────────────────────────────────

/// Enumerate all numeric directories under `/proc` as PIDs.
fn pids_from_proc() -> HashSet<u32> {
    let Ok(dir) = std::fs::read_dir("/proc") else {
        return HashSet::new();
    };
    dir.flatten()
        .filter_map(|e| e.file_name().to_string_lossy().parse::<u32>().ok())
        .collect()
}

/// Run `ps -eo pid --no-headers`. Returns the PIDs it printed and the PID of
/// the `ps` process itself (which lists itself and is gone by the time we
/// look at /proc), or `None` when `ps` cannot be run.
fn pids_from_ps() -> Option<(HashSet<u32>, u32)> {
    let child = std::process::Command::new("ps")
        .args(["--no-headers", "-eo", "pid"])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
        .ok()?;
    let own = child.id();
    let out = child.wait_with_output().ok()?;
    if !out.status.success() {
        return None;
    }
    let pids = String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter_map(|l| l.trim().parse::<u32>().ok())
        .collect();
    Some((pids, own))
}

/// True when `/proc/<pid>` is a live process (thread-group leader), checked
/// with stat rather than a directory listing.
fn pid_alive(pid: u32) -> bool {
    std::fs::read_to_string(format!("/proc/{pid}/status"))
        .ok()
        .and_then(|s| {
            s.lines()
                .find_map(|l| l.strip_prefix("Tgid:\t"))
                .and_then(|v| v.trim().parse::<u32>().ok())
        })
        .is_some_and(|tgid| tgid == pid)
}

/// PIDs that answer to a direct stat of `/proc/<pid>` but are missing from
/// the `/proc` directory listing.
///
/// A getdents64-hooking rootkit filters directory listings, so it hides from
/// our own `read_dir("/proc")` just as it hides from `ps`. It does not
/// usually filter `stat`/`open` of a known path, so probing every PID number
/// finds it. Thread IDs are also stat-able without being listed; they are
/// excluded by requiring `Tgid == pid`.
fn pids_hidden_from_listing(listed: &HashSet<u32>) -> Vec<u32> {
    let pid_max = std::fs::read_to_string("/proc/sys/kernel/pid_max")
        .ok()
        .and_then(|s| s.trim().parse::<u32>().ok())
        .unwrap_or(32768);
    let highest = listed.iter().copied().max().unwrap_or(0);
    // Most hidden processes sit near the live PID range; probing all 4M
    // possible PIDs every 30 s would be wasteful.
    let limit = pid_max.min(highest.saturating_add(65536).max(65536));
    (1..=limit)
        .filter(|pid| !listed.contains(pid))
        .filter(|pid| std::fs::metadata(format!("/proc/{pid}")).is_ok())
        .filter(|pid| pid_alive(*pid))
        .filter(|pid| !listed.contains(pid) && !pids_from_proc().contains(pid))
        .collect()
}

/// Read a single field from `/proc/<pid>/status`.
fn read_status_field(pid: u32, field: &str) -> String {
    let path = format!("/proc/{}/status", pid);
    let Ok(contents) = std::fs::read_to_string(&path) else {
        return String::new();
    };
    let prefix = format!("{}:\t", field);
    contents
        .lines()
        .find_map(|l| l.strip_prefix(&prefix))
        .unwrap_or("")
        .split_whitespace()
        .next()
        .unwrap_or("")
        .to_string()
}

/// Read `/proc/<pid>/cmdline`, replacing NUL bytes with spaces.
fn read_cmdline(pid: u32) -> String {
    std::fs::read(format!("/proc/{}/cmdline", pid))
        .ok()
        .map(|b| {
            String::from_utf8_lossy(&b)
                .replace('\0', " ")
                .trim()
                .chars()
                .take(120)
                .collect()
        })
        .unwrap_or_default()
}

/// Read the exe symlink for a PID.
fn read_exe(pid: u32) -> String {
    std::fs::read_link(format!("/proc/{}/exe", pid))
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_default()
}

// ── Port helpers ─────────────────────────────────────────────────────────────

/// Parse the local port (decimal) out of a `host:port` hex field from
/// `/proc/net/tcp[6]`.  The format is `XXXX…XXXX:PPPP` where the part after
/// the colon is the port in uppercase hexadecimal.
fn parse_hex_port(addr: &str) -> Option<u16> {
    u16::from_str_radix(addr.split(':').nth(1)?, 16).ok()
}

/// Collect all LISTEN (state `0A`) local ports from a `/proc/net/tcp[6]` file.
fn ports_from_proc_net(contents: &str) -> HashSet<u16> {
    let mut ports = HashSet::new();
    for line in contents.lines().skip(1) {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 4 {
            continue;
        }
        if fields[3] != "0A" {
            continue; // only LISTEN
        }
        if let Some(port) = parse_hex_port(fields[1]) {
            ports.insert(port);
        }
    }
    ports
}

/// Run `ss -tlnp` (falling back to `netstat -tlnp`) and collect the set of
/// listening local ports from the output.
fn ports_from_ss() -> HashSet<u16> {
    // Try `ss` first; fall back to `netstat`.
    let output = std::process::Command::new("ss")
        .args(["-tlnp"])
        .output()
        .or_else(|_| {
            std::process::Command::new("netstat")
                .args(["-tlnp"])
                .output()
        });

    let Ok(out) = output else {
        return HashSet::new();
    };

    let text = String::from_utf8_lossy(&out.stdout);
    parse_ss_ports(&text)
}

/// Parse listening ports from the text output of `ss -tlnp` or `netstat -tlnp`.
///
/// `ss` format (after the header line):
/// ```text
/// LISTEN  0  128  0.0.0.0:22  0.0.0.0:*  ...
/// ```
/// `netstat` format (after two header lines):
/// ```text
/// tcp  0  0  0.0.0.0:22  0.0.0.0:*  LISTEN  ...
/// ```
fn parse_ss_ports(output: &str) -> HashSet<u16> {
    let mut ports = HashSet::new();

    for line in output.lines() {
        let trimmed = line.trim();

        // `ss` output: lines starting with "LISTEN"
        if trimmed.starts_with("LISTEN") {
            let fields: Vec<&str> = trimmed.split_whitespace().collect();
            // LISTEN  backlog  recv-q  local:port  peer:port  ...
            if let Some(local) = fields.get(3)
                && let Some(port_str) = local.rsplit(':').next()
                && let Ok(port) = port_str.parse::<u16>()
            {
                ports.insert(port);
            }
            continue;
        }

        // `netstat` output: lines starting with "tcp" and containing "LISTEN"
        if (trimmed.starts_with("tcp") || trimmed.starts_with("tcp6")) && trimmed.contains("LISTEN")
        {
            let fields: Vec<&str> = trimmed.split_whitespace().collect();
            // tcp  recv-q  send-q  local:port  foreign:port  state  ...
            if let Some(local) = fields.get(3)
                && let Some(port_str) = local.rsplit(':').next()
                && let Ok(port) = port_str.parse::<u16>()
            {
                ports.insert(port);
            }
        }
    }

    ports
}

// ── Helpers for checks 3-6 ───────────────────────────────────────────────────

/// Return all numeric PID directories currently present under `/proc`.
fn numeric_proc_dirs() -> Vec<u32> {
    let Ok(dir) = std::fs::read_dir("/proc") else {
        return Vec::new();
    };
    dir.flatten()
        .filter_map(|e| e.file_name().to_string_lossy().parse::<u32>().ok())
        .collect()
}

/// Run `ss -ulnp` and return the set of bound UDP local ports.
fn udp_ports_from_ss() -> HashSet<u16> {
    // -a, not -l: /proc/net/udp also lists connected sockets (QUIC, DHCP
    // client), which `ss -l` leaves out.
    let Ok(out) = std::process::Command::new("ss").args(["-uanp"]).output() else {
        return HashSet::new();
    };
    parse_ss_udp_ports(&String::from_utf8_lossy(&out.stdout))
}

/// Bound UDP ports from `ss -ulnp` output. Columns are
/// `State Recv-Q Send-Q Local:Port Peer:Port Process`, so the local address
/// is field 3. (Field 4 is the peer, `0.0.0.0:*`, which never parses as a
/// port: reading it made every UDP port look hidden.)
fn parse_ss_udp_ports(text: &str) -> HashSet<u16> {
    let mut ports = HashSet::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if !(trimmed.starts_with("UNCONN") || trimmed.starts_with("ESTAB")) {
            continue;
        }
        let fields: Vec<&str> = trimmed.split_whitespace().collect();
        if let Some(local) = fields.get(3)
            && let Some(port_str) = local.rsplit(':').next()
            && let Ok(port) = port_str.parse::<u16>()
        {
            ports.insert(port);
        }
    }
    ports
}

/// Return the last `n` lines from dmesg, or None if dmesg is unavailable.
fn get_kernel_version() -> Option<String> {
    let out = std::process::Command::new("uname")
        .arg("-r")
        .output()
        .ok()?;
    let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if s.is_empty() { None } else { Some(s) }
}

/// Return the last `n` lines of `dmesg`, or None if unavailable.
fn read_dmesg_tail(n: usize) -> Option<Vec<String>> {
    let out = std::process::Command::new("dmesg").output().ok()?;
    let text = String::from_utf8_lossy(&out.stdout);
    let lines: Vec<String> = text.lines().map(|l| l.to_string()).collect();
    let start = lines.len().saturating_sub(n);
    Some(lines[start..].to_vec())
}

/// True when every LD_PRELOAD entry is a bare library name that exists in
/// the directory of the process's own executable, i.e. the application
/// shipping and preloading its own helper.
fn preload_is_app_local(value: &str, exe: &str) -> bool {
    let exe = exe.trim_end_matches(" (deleted)");
    let Some(dir) = std::path::Path::new(exe).parent() else {
        return false;
    };
    let entries: Vec<&str> = value.split([':', ' ']).filter(|e| !e.is_empty()).collect();
    !entries.is_empty()
        && entries
            .iter()
            .all(|e| !e.contains('/') && dir.join(e).is_file())
}

// ── Entry point ──────────────────────────────────────────────────────────────

/// Run rootkit cross-check: hidden processes and hidden listening ports.
pub fn run(ctx: &DefenderContext) -> Result {
    ctx.log_msg("[+] Running rootkit cross-check (proc vs ps, proc/net vs ss)...");

    let mut findings = 0;

    // ── Check 1: Hidden processes ────────────────────────────────────────────
    // ps runs first, /proc is listed after: a process that exits in between
    // shows up in ps only, one that starts in between in /proc only. Each
    // discrepancy is re-checked before it is reported.
    let ps = pids_from_ps();
    let proc_pids = pids_from_proc();
    let ps_pids = ps.as_ref().map(|(p, _)| p.clone()).unwrap_or_default();

    if ps.is_none() {
        findings += 1;
        ctx.emit(
            Finding::new(
                Severity::Medium,
                "rootkit_cross_check",
                "ps could not be run — process cross-check skipped",
                "Without ps there is nothing to compare /proc against. A missing or \
                 broken ps is itself worth a look.",
            )
            .with_verdict(
                Verdict::Investigate,
                "Check `ls -l $(command -v ps)` and its package.",
            ),
        );
    }

    if let Some((_, ps_self)) = &ps {
        // In /proc but not in ps: still alive, and still missing from a
        // second ps run.
        let second = pids_from_ps().map(|(p, _)| p).unwrap_or_default();
        for &pid in proc_pids.difference(&ps_pids) {
            if pid <= 2 || !pid_alive(pid) || second.contains(&pid) {
                continue;
            }

            let exe = read_exe(pid);
            let cmdline = read_cmdline(pid);
            let name = read_status_field(pid, "Name");
            let uid = read_status_field(pid, "Uid");

            findings += 1;
            ctx.emit(
                Finding::new(
                    Severity::Critical,
                    "rootkit_cross_check",
                    format!("PID {} visible in /proc but hidden from ps", pid),
                    format!(
                        "pid: {}\nname: {}\nexe: {}\ncmdline: {}\nuid: {}",
                        pid, name, exe, cmdline, uid
                    ),
                )
                .with_context("pid", pid.to_string())
                .with_context("name", name.clone())
                .with_context("exe", exe.clone())
                .with_context("uid", uid.clone())
                .with_verdict(
                    Verdict::Investigate,
                    format!(
                        "PID {} is present in /proc but absent from two ps runs. ps or the \
                         library it uses is likely hooked. Investigate exe '{}' — take a \
                         memory image before killing the process.",
                        pid, exe
                    ),
                ),
            );
        }

        // In ps but not in /proc: ignore ps itself and anything that has
        // simply exited since.
        for &pid in ps_pids.difference(&proc_pids) {
            if pid <= 2 || pid == *ps_self || !pid_alive(pid) {
                continue;
            }
            findings += 1;
            ctx.emit(
                Finding::new(
                    Severity::Critical,
                    "rootkit_cross_check",
                    format!("PID {} alive but missing from the /proc listing", pid),
                    format!("pid: {}\nname: {}", pid, read_status_field(pid, "Name")),
                )
                .with_context("pid", pid.to_string())
                .with_verdict(
                    Verdict::Investigate,
                    format!(
                        "PID {} answers to stat but is filtered out of directory listings. \
                         That is what a getdents64 hook does.",
                        pid
                    ),
                ),
            );
        }
    }

    // Brute force: catches a process hidden from every directory listing
    // (including ours), which comparing two listings can never see.
    for pid in pids_hidden_from_listing(&proc_pids) {
        if ps_pids.contains(&pid) {
            continue; // already handled above
        }
        findings += 1;
        let name = read_status_field(pid, "Name");
        let exe = read_exe(pid);
        ctx.emit(
            Finding::new(
                Severity::Critical,
                "rootkit_cross_check",
                format!(
                    "PID {} ({}) is running but hidden from every /proc listing",
                    pid, name
                ),
                format!(
                    "pid: {}\nname: {}\nexe: {}\ncmdline: {}",
                    pid,
                    name,
                    exe,
                    read_cmdline(pid)
                ),
            )
            .with_context("pid", pid.to_string())
            .with_context("exe", exe.clone())
            .with_verdict(
                Verdict::Investigate,
                format!(
                    "Found by probing /proc/<pid> directly; readdir never returns it. This is \
                     the signature of a kernel rootkit hooking getdents64. Image memory, then \
                     check `cat /proc/{}/maps` and the loaded modules.",
                    pid
                ),
            ),
        );
    }

    ctx.log_msg(&format!(
        "[+] Process cross-check: {} in /proc, {} in ps, {} discrepanc{}",
        proc_pids.len(),
        ps_pids.len(),
        findings,
        if findings == 1 { "y" } else { "ies" },
    ));

    // ── Check 2: Hidden listening ports ──────────────────────────────────────
    let mut proc_ports = HashSet::new();
    for path in &["/proc/net/tcp", "/proc/net/tcp6"] {
        if let Ok(contents) = std::fs::read_to_string(path) {
            proc_ports.extend(ports_from_proc_net(&contents));
        }
    }

    let ss_ports = ports_from_ss();

    let port_findings_start = findings;
    // No ss/netstat output at all means the tools are missing or broken,
    // not that every port is hidden.
    let ss_usable = !(ss_ports.is_empty() && !proc_ports.is_empty());
    if !ss_usable {
        findings += 1;
        ctx.emit(
            Finding::new(
                Severity::Medium,
                "rootkit_cross_check",
                "ss/netstat returned no listening ports — port cross-check skipped",
                "/proc/net lists listeners but ss and netstat printed none. Either the tools \
                 are missing or they have been tampered with.",
            )
            .with_verdict(
                Verdict::Investigate,
                "Check the ss/netstat binaries and packages.",
            ),
        );
    }

    // Ports in /proc/net but hidden from ss/netstat
    for &port in proc_ports
        .difference(&ss_ports)
        .filter(|_| ss_usable)
        .copied()
        .collect::<Vec<_>>()
        .iter()
    {
        findings += 1;
        ctx.emit(
            Finding::new(
                Severity::Critical,
                "rootkit_cross_check",
                format!(
                    "Port {} in LISTEN state in /proc/net but hidden from ss/netstat",
                    port
                ),
                format!(
                    "port: {}\nvisible_in: /proc/net/tcp[6]\nhidden_from: ss/netstat",
                    port
                ),
            )
            .with_context("port", port.to_string())
            .with_verdict(
                Verdict::Investigate,
                format!(
                    "Port {} is listed as LISTEN in the kernel's /proc/net/tcp but does not \
                     appear in ss or netstat output. A rootkit is likely filtering the \
                     results of those tools. Block this port at the firewall immediately \
                     and investigate what is binding it.",
                    port
                ),
            ),
        );
    }

    // Ports reported by ss/netstat but absent from /proc/net (userspace injection)
    for &port in ss_ports
        .difference(&proc_ports)
        .filter(|_| ss_usable)
        .copied()
        .collect::<Vec<_>>()
        .iter()
    {
        findings += 1;
        ctx.emit(
            Finding::new(
                Severity::Critical,
                "rootkit_cross_check",
                format!(
                    "Port {} reported by ss/netstat but absent from /proc/net",
                    port
                ),
                format!(
                    "port: {}\nvisible_in: ss/netstat\nhidden_from: /proc/net/tcp[6]",
                    port
                ),
            )
            .with_context("port", port.to_string())
            .with_verdict(
                Verdict::Investigate,
                format!(
                    "Port {} appears in ss/netstat output but has no matching entry in \
                     /proc/net/tcp. This is unusual and may indicate tampering with ss \
                     or netstat. Verify with an independent tool.",
                    port
                ),
            ),
        );
    }

    let port_findings = findings - port_findings_start;
    ctx.log_msg(&format!(
        "[+] Port cross-check: {} in /proc/net, {} in ss/netstat, {} discrepanc{}",
        proc_ports.len(),
        ss_ports.len(),
        port_findings,
        if port_findings == 1 { "y" } else { "ies" },
    ));

    // ── Check 3: LD_PRELOAD in live process environments ─────────────────────
    let ld_findings_start = findings;
    for pid in numeric_proc_dirs() {
        let environ_path = format!("/proc/{}/environ", pid);
        let Ok(raw) = std::fs::read(&environ_path) else {
            continue;
        };
        for entry in raw.split(|&b| b == 0) {
            let Ok(s) = std::str::from_utf8(entry) else {
                continue;
            };
            let Some(val) = s.strip_prefix("LD_PRELOAD=") else {
                continue;
            };
            if val.is_empty() {
                continue;
            }
            // Skip obviously legitimate paths
            if val.contains("/usr/lib/valgrind")
                || val.contains("libasan.so")
                || val.contains("libtsan.so")
                || val.contains("libubsan.so")
            {
                continue;
            }
            // Applications preload their own helper from their install dir
            // (Firefox sets LD_PRELOAD=libmozsandbox.so for its children).
            if preload_is_app_local(val, &read_exe(pid)) {
                continue;
            }
            let comm = std::fs::read_to_string(format!("/proc/{}/comm", pid)).unwrap_or_default();
            let name = comm.trim();
            findings += 1;
            ctx.emit(
                Finding::new(
                    Severity::Critical,
                    "rootkit_cross_check",
                    format!(
                        "Process {} (pid {}) has LD_PRELOAD={} set — possible userspace rootkit",
                        name, pid, val
                    ),
                    format!("pid: {}\nname: {}\nLD_PRELOAD: {}", pid, name, val),
                )
                .with_context("pid", pid.to_string())
                .with_context("name", name.to_string())
                .with_context("LD_PRELOAD", val.to_string())
                .with_verdict(
                    Verdict::Investigate,
                    format!(
                        "Process {} has LD_PRELOAD set to '{}'. This injects a library into \
                         the process before any other code runs. Verify the library is legitimate; \
                         if not, it is a userspace rootkit or implant.",
                        name, val
                    ),
                ),
            );
            break; // one finding per process is enough
        }
    }
    ctx.log_msg(&format!(
        "[+] LD_PRELOAD check: {} suspicious process{}",
        findings - ld_findings_start,
        if findings - ld_findings_start == 1 {
            ""
        } else {
            "es"
        },
    ));

    // ── Check 4: Deleted libraries still mapped ───────────────────────────────
    let del_findings_start = findings;
    for pid in numeric_proc_dirs() {
        let maps_path = format!("/proc/{}/maps", pid);
        let Ok(contents) = std::fs::read_to_string(&maps_path) else {
            continue;
        };
        let comm = std::fs::read_to_string(format!("/proc/{}/comm", pid)).unwrap_or_default();
        let name = comm.trim().to_string();
        let mut reported = std::collections::HashSet::new();
        for line in contents.lines() {
            if !line.ends_with(" (deleted)") {
                continue;
            }
            // Extract the path field (last whitespace-delimited token before " (deleted)")
            let without_suffix = line.trim_end_matches(" (deleted)");
            let path = without_suffix.split_whitespace().last().unwrap_or("");
            if !path.starts_with('/') {
                continue;
            }
            if path.starts_with("/dev/") || path.starts_with("/memfd:") {
                continue;
            }
            // Shared objects only (`libx.so`, `libx.so.6`), not the loader
            // cache `/etc/ld.so.cache`, which ldconfig replaces on every
            // package install.
            let base = path.rsplit('/').next().unwrap_or(path);
            if !(base.ends_with(".so") || base.contains(".so.")) || base == "ld.so.cache" {
                continue;
            }
            // A package upgrade replaces the file at the same path; the old
            // copy stays mapped until restart. Only a library whose path is
            // now empty is unexplained.
            if std::path::Path::new(path).exists() {
                continue;
            }
            if !reported.insert(path.to_string()) {
                continue; // deduplicate per pid
            }
            findings += 1;
            ctx.emit(
                Finding::new(
                    Severity::High,
                    "rootkit_cross_check",
                    format!(
                        "Process {} (pid {}) has deleted shared library still mapped: {} — possible library rootkit",
                        name, pid, path
                    ),
                    format!("pid: {}\nname: {}\ndeleted lib: {}", pid, name, path),
                )
                .with_context("pid", pid.to_string())
                .with_context("name", name.clone())
                .with_context("deleted_lib", path.to_string())
                .with_verdict(
                    Verdict::Investigate,
                    format!(
                        "Process {} has the library '{}' mapped into its address space but the \
                         file has been deleted from disk. This is a known library-rootkit \
                         technique — load a malicious .so, delete the file to hinder analysis, \
                         but keep running from the already-mapped pages.",
                        name, path
                    ),
                ),
            );
        }
    }
    ctx.log_msg(&format!(
        "[+] Deleted-lib check: {} deleted-but-mapped librar{}",
        findings - del_findings_start,
        if findings - del_findings_start == 1 {
            "y"
        } else {
            "ies"
        },
    ));

    // ── Check 5: UDP port hiding ──────────────────────────────────────────────
    let udp_findings_start = findings;
    let mut udp_proc_ports = HashSet::new();
    for path in &["/proc/net/udp", "/proc/net/udp6"] {
        if let Ok(contents) = std::fs::read_to_string(path) {
            // For UDP, include all entries regardless of state (UDP has no LISTEN state)
            for line in contents.lines().skip(1) {
                let fields: Vec<&str> = line.split_whitespace().collect();
                if fields.len() < 2 {
                    continue;
                }
                if let Some(port) = parse_hex_port(fields[1]) {
                    udp_proc_ports.insert(port);
                }
            }
        }
    }
    let udp_ss_ports = udp_ports_from_ss();
    let udp_usable = !(udp_ss_ports.is_empty() && !udp_proc_ports.is_empty());
    for &port in udp_proc_ports
        .difference(&udp_ss_ports)
        .filter(|_| udp_usable)
        .copied()
        .collect::<Vec<_>>()
        .iter()
    {
        findings += 1;
        ctx.emit(
            Finding::new(
                Severity::Critical,
                "rootkit_cross_check",
                format!(
                    "UDP port {} in /proc/net/udp but hidden from ss — possible rootkit",
                    port
                ),
                format!(
                    "port: {}\nvisible_in: /proc/net/udp[6]\nhidden_from: ss -ulnp",
                    port
                ),
            )
            .with_context("port", port.to_string())
            .with_verdict(
                Verdict::Investigate,
                format!(
                    "UDP port {} is bound in the kernel's /proc/net/udp but does not appear in \
                     ss output. A rootkit is likely filtering ss results. Identify the process \
                     binding this port and block it at the firewall.",
                    port
                ),
            ),
        );
    }
    ctx.log_msg(&format!(
        "[+] UDP port cross-check: {} in /proc/net/udp, {} in ss, {} discrepanc{}",
        udp_proc_ports.len(),
        udp_ss_ports.len(),
        findings - udp_findings_start,
        if findings - udp_findings_start == 1 {
            "y"
        } else {
            "ies"
        },
    ));

    // ── Check 6: dmesg rootkit signatures ─────────────────────────────────────
    let dmesg_findings_start = findings;
    // These are kernel mechanism names, not rootkit-specific symbols.
    // We do NOT include rootkit-specific symbol names like "nic_fw" or "hide_self" --
    // those only catch one specific rootkit and add false confidence.
    const DMESG_SIGS: &[&str] = &[
        "register_kretprobe",
        "register_kprobe",
        "kprobe: registered",
    ];
    if let Some(dmesg_lines) = read_dmesg_tail(500) {
        for line in &dmesg_lines {
            for sig in DMESG_SIGS {
                if line.contains(sig) {
                    findings += 1;
                    ctx.emit(
                        Finding::new(
                            Severity::High,
                            "rootkit_cross_check",
                            format!(
                                "dmesg contains rootkit-associated string '{}': {}",
                                sig,
                                line.trim()
                            ),
                            format!("signature: {}\ndmesg line: {}", sig, line.trim()),
                        )
                        .with_context("signature", sig.to_string())
                        .with_context("dmesg_line", line.trim().to_string())
                        .with_verdict(
                            Verdict::Investigate,
                            format!(
                                "The kernel log contains '{}' which is associated with kernel \
                                 probes or rootkit activity. Review the full dmesg output around \
                                 this line to determine when and how the probe was registered.",
                                sig
                            ),
                        ),
                    );
                    break; // one finding per line is enough
                }
            }
        }
    }
    ctx.log_msg(&format!(
        "[+] dmesg check: {} rootkit signature match{}",
        findings - dmesg_findings_start,
        if findings - dmesg_findings_start == 1 {
            ""
        } else {
            "es"
        },
    ));

    // ── Check 7: out-of-tree kernel modules ───────────────────────────────────
    // Any module loaded that is NOT under /lib/modules/$(uname -r)/ was not
    // installed by a package manager and is a strong rootkit indicator.
    let oottree_findings_start = findings;
    if let Some(kernel_ver) = get_kernel_version() {
        let modules_dir = format!("/lib/modules/{}", kernel_ver);
        if let Ok(lsmod_out) = std::process::Command::new("lsmod").output() {
            let lsmod_str = String::from_utf8_lossy(&lsmod_out.stdout);
            for line in lsmod_str.lines().skip(1) {
                // lsmod: Name  Size  Used by
                let mod_name = match line.split_whitespace().next() {
                    Some(n) => n,
                    None => continue,
                };
                // Check modinfo for the filename
                let modinfo = std::process::Command::new("modinfo")
                    .args(["-F", "filename", mod_name])
                    .output()
                    .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
                    .unwrap_or_default();
                if modinfo == "(builtin)" {
                    continue;
                }
                // modinfo resolves names through modules.dep. A module loaded
                // with `insmod /tmp/x.ko` is not in it, so modinfo prints
                // nothing: that is the rootkit case, not one to skip.
                if modinfo.is_empty() {
                    findings += 1;
                    ctx.emit(
                        Finding::new(
                            Severity::Critical,
                            "rootkit_cross_check",
                            format!(
                                "Loaded kernel module '{}' is unknown to modinfo (no file in /lib/modules/{})",
                                mod_name, kernel_ver
                            ),
                            format!("module: {}\nmodinfo filename: <none>", mod_name),
                        )
                        .with_verdict(
                            Verdict::Investigate,
                            format!(
                                "'{}' was loaded from a file outside the module tree (insmod of \
                                 an arbitrary .ko). Check /sys/module/{}/ and dmesg; unload with \
                                 rmmod or reboot.",
                                mod_name, mod_name
                            ),
                        ),
                    );
                    continue;
                }
                if !modinfo.starts_with(&modules_dir) {
                    findings += 1;
                    ctx.emit(
                        Finding::new(
                            Severity::Critical,
                            "rootkit_cross_check",
                            format!("Loaded kernel module '{}' is NOT from /lib/modules/{}/: {}", mod_name, kernel_ver, modinfo),
                            format!("module: {}\nfile: {}\nexpected prefix: {}", mod_name, modinfo, modules_dir),
                        )
                        .with_verdict(
                            Verdict::Investigate,
                            format!(
                                "Module '{}' was loaded from '{}', which is outside the kernel \
                                 module directory for this kernel version. This is a strong indicator \
                                 of a manually inserted rootkit module.",
                                mod_name, modinfo
                            ),
                        ),
                    );
                }
            }
        }
    }
    ctx.log_msg(&format!(
        "[+] out-of-tree module check: {} suspicious module{}",
        findings - oottree_findings_start,
        if findings - oottree_findings_start == 1 {
            ""
        } else {
            "s"
        },
    ));

    ctx.log_msg(&format!(
        "[✓] Rootkit cross-check complete — {} total finding{}",
        findings,
        if findings == 1 { "" } else { "s" },
    ));

    Ok(())
}

// ── Tests ────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    // ── PID set comparison ───────────────────────────────────────────────────

    #[test]
    fn pid_hidden_from_ps_is_detected() {
        let proc_set: HashSet<u32> = [1, 2, 100, 999].iter().copied().collect();
        let ps_set: HashSet<u32> = [1, 2, 100].iter().copied().collect();

        // 999 is in proc but not ps
        let hidden: Vec<u32> = proc_set.difference(&ps_set).copied().collect();
        assert_eq!(hidden, vec![999]);
    }

    #[test]
    fn pid_hidden_from_proc_is_detected() {
        let proc_set: HashSet<u32> = [1, 2, 100].iter().copied().collect();
        let ps_set: HashSet<u32> = [1, 2, 100, 555].iter().copied().collect();

        let ghost: Vec<u32> = ps_set.difference(&proc_set).copied().collect();
        assert_eq!(ghost, vec![555]);
    }

    #[test]
    fn matching_pid_sets_have_no_discrepancy() {
        let proc_set: HashSet<u32> = [1, 2, 100].iter().copied().collect();
        let ps_set: HashSet<u32> = [1, 2, 100].iter().copied().collect();

        assert!(proc_set.difference(&ps_set).next().is_none());
        assert!(ps_set.difference(&proc_set).next().is_none());
    }

    // ── Port hex parsing from /proc/net/tcp ──────────────────────────────────

    #[test]
    fn parse_hex_port_standard() {
        // Port 22 (SSH) = 0x0016
        assert_eq!(parse_hex_port("00000000:0016"), Some(22));
    }

    #[test]
    fn parse_hex_port_high() {
        // Port 31337 = 0x7A69
        assert_eq!(parse_hex_port("7F000001:7A69"), Some(31337));
    }

    #[test]
    fn parse_hex_port_missing_colon() {
        assert_eq!(parse_hex_port("00000000"), None);
    }

    #[test]
    fn parse_hex_port_invalid_hex() {
        assert_eq!(parse_hex_port("XXXXXXXX:ZZZZ"), None);
    }

    // ── /proc/net/tcp LISTEN parsing ─────────────────────────────────────────

    const SAMPLE_TCP: &str = "\
  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 11111 1 0000000000000000 100 0 0 10 0
   1: 00000000:01BB 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 22222 1 0000000000000000 100 0 0 10 0
   2: 0101A8C0:C3A0 0202A8C0:1194 01 00000000:00000000 00:00000000 00000000    33        0 33333 1 0000000000000000 100 0 0 10 0
";

    #[test]
    fn proc_net_listen_parses_two_ports() {
        let ports = ports_from_proc_net(SAMPLE_TCP);
        assert_eq!(ports.len(), 2, "should find exactly two LISTEN entries");
        assert!(ports.contains(&22), "port 22 should be found (0x0016)");
        assert!(ports.contains(&443), "port 443 should be found (0x01BB)");
    }

    #[test]
    fn proc_net_skips_non_listen() {
        let ports = ports_from_proc_net(SAMPLE_TCP);
        // Entry 2 has state 01 (ESTABLISHED), not 0A — must be absent
        // Port 0xC3A0 = 50080
        assert!(!ports.contains(&50080), "ESTABLISHED entry must not appear");
    }

    #[test]
    fn proc_net_empty_file_returns_empty_set() {
        assert!(ports_from_proc_net("").is_empty());
    }

    #[test]
    fn proc_net_header_only_returns_empty_set() {
        let header = "  sl  local_address rem_address   st\n";
        assert!(ports_from_proc_net(header).is_empty());
    }

    // ── ss output parsing ────────────────────────────────────────────────────

    const SAMPLE_SS: &str = "\
Netid  State   Recv-Q  Send-Q  Local Address:Port  Peer Address:Port
LISTEN 0       128     0.0.0.0:22               0.0.0.0:*
LISTEN 0       5       127.0.0.1:53             0.0.0.0:*
";

    #[test]
    fn ss_output_parses_ports() {
        let ports = parse_ss_ports(SAMPLE_SS);
        assert!(ports.contains(&22), "port 22 must be present");
        assert!(ports.contains(&53), "port 53 must be present");
    }

    const SAMPLE_NETSTAT: &str = "\
Active Internet connections (only servers)
Proto Recv-Q Send-Q Local Address  Foreign Address  State
tcp        0      0 0.0.0.0:22     0.0.0.0:*        LISTEN
tcp6       0      0 :::80          :::*             LISTEN
";

    #[test]
    fn netstat_output_parses_ports() {
        let ports = parse_ss_ports(SAMPLE_NETSTAT);
        assert!(ports.contains(&22), "port 22 must be present");
        assert!(ports.contains(&80), "port 80 must be present");
    }

    // ── Port discrepancy detection ────────────────────────────────────────────

    #[test]
    fn hidden_port_detected() {
        let proc_ports: HashSet<u16> = [22, 80, 31337].iter().copied().collect();
        let ss_ports: HashSet<u16> = [22, 80].iter().copied().collect();

        let hidden: Vec<u16> = proc_ports.difference(&ss_ports).copied().collect();
        assert_eq!(hidden, vec![31337]);
    }

    #[test]
    fn no_hidden_ports_when_sets_match() {
        let a: HashSet<u16> = [22, 443].iter().copied().collect();
        let b: HashSet<u16> = [22, 443].iter().copied().collect();
        assert!(a.difference(&b).next().is_none());
        assert!(b.difference(&a).next().is_none());
    }

    #[test]
    fn ghost_port_in_ss_but_not_proc() {
        let proc_ports: HashSet<u16> = [22, 80].iter().copied().collect();
        let ss_ports: HashSet<u16> = [22, 80, 9999].iter().copied().collect();
        let ghost: HashSet<u16> = ss_ports.difference(&proc_ports).copied().collect();
        assert!(ghost.contains(&9999));
    }

    #[test]
    fn pid1_filtered_from_hidden_list() {
        let proc_set: HashSet<u32> = [1, 2, 999].iter().copied().collect();
        let ps_set: HashSet<u32> = [2].iter().copied().collect();
        // Filter out PID 1, same as the run() logic
        let hidden: Vec<u32> = proc_set
            .difference(&ps_set)
            .copied()
            .filter(|&p| p != 1)
            .collect();
        assert!(hidden.contains(&999));
        assert!(!hidden.contains(&1));
    }

    #[test]
    fn ss_udp_local_address_is_field_three() {
        let ss = "State  Recv-Q Send-Q Local Address:Port Peer Address:Port Process\n\
UNCONN 0      0            0.0.0.0:37020      0.0.0.0:*    users:((\"firefox\",pid=1,fd=50))\n\
UNCONN 0      0        224.0.0.251:5353       0.0.0.0:*\n\
UNCONN 0      0               [::]:123           [::]:*\n";
        let ports = parse_ss_udp_ports(ss);
        assert!(ports.contains(&37020));
        assert!(ports.contains(&5353));
        assert!(ports.contains(&123));
    }

    #[test]
    fn ss_output_with_ipv6_port() {
        let sample = "LISTEN 0 128 [::]:443 [::]:*\n";
        let ports = parse_ss_ports(sample);
        assert!(ports.contains(&443));
    }

    #[test]
    fn ss_output_non_listen_line_ignored() {
        let sample = "ESTAB  0  0  127.0.0.1:12345  127.0.0.1:54321\n";
        let ports = parse_ss_ports(sample);
        assert!(ports.is_empty());
    }

    #[test]
    fn parse_hex_port_zero() {
        assert_eq!(parse_hex_port("00000000:0000"), Some(0));
    }

    #[test]
    fn parse_hex_port_max() {
        // 0xFFFF = 65535
        assert_eq!(parse_hex_port("00000000:FFFF"), Some(65535));
    }

    #[test]
    fn app_local_preload_requires_bare_names_next_to_the_exe() {
        let dir = tempfile::TempDir::new().unwrap();
        std::fs::write(dir.path().join("libsandbox.so"), "").unwrap();
        let exe = dir.path().join("app");
        let exe = exe.to_str().unwrap();
        assert!(preload_is_app_local("libsandbox.so", exe));
        assert!(!preload_is_app_local("/tmp/libsandbox.so", exe));
        assert!(!preload_is_app_local("libevil.so", exe));
    }
}
