//! Outbound TCP connections from service accounts.
//!
//! Lists established connections this host *initiated* (local port is not a
//! listening port, peer is not loopback; see [`crate::core::procnet`]), maps
//! each to its process, and flags ones owned by a service account
//! (www-data, postfix, nopcommerce, ...) going to a port that account has no
//! business dialling. A web worker connecting out on :4444 is a beacon.
//!
//! Inbound clients are never reported: a browser talking to nginx shows up
//! as an established socket owned by www-data too, with the client's
//! ephemeral port as the remote port. Treating those as outbound turned the
//! scoring engine into a "C2 beacon" on every poll.

use std::collections::HashSet;

use crate::core::procnet::{self, Socket};
use crate::core::{DefenderContext, Finding, Result, Severity, Verdict};

/// UIDs below this that are not root are considered service accounts.
const SERVICE_UID_MAX: u32 = 1000;

/// Destination ports considered legitimate for a service account.
/// Port 53 is NOT here — DNS is allowed per process (see `KNOWN_DNS_PROCS`)
/// so DNS tunnelling stays visible.
const EXPECTED_OUTBOUND_PORTS: &[u16] = &[
    22,   // SSH (git fetch)
    25,   // SMTP relay out
    80,   // HTTP (package downloads)
    88,   // Kerberos to the AD server
    123,  // NTP
    389,  // LDAP to the AD server
    443,  // HTTPS (package downloads, APIs, nopCommerce self-calls)
    464,  // Kerberos password change
    587,  // SMTP submission
    636,  // LDAPS
    1433, // MSSQL (nopCommerce database on the Windows box)
    3268, // AD global catalog
    3269, // AD global catalog over TLS
    3306, // MySQL / MariaDB
    5432, // PostgreSQL
    8089, // Splunk management
    9997, // Splunk forwarder
];

/// Processes allowed to make port-53 connections. Resolvers and the
/// directory/auth daemons that do their own SRV lookups.
const KNOWN_DNS_PROCS: &[&str] = &[
    "named",
    "dnsmasq",
    "systemd-resolve",
    "systemd-resolved",
    "unbound",
    "bind",
    "sssd",
    "sssd_be",
    "winbindd",
    "chronyd",
];

/// Get UID and process name for a PID from `/proc/<pid>/status`.
fn proc_uid_name(pid: u32) -> (u32, String) {
    let path = format!("/proc/{}/status", pid);
    let Ok(contents) = std::fs::read_to_string(&path) else {
        return (u32::MAX, "unknown".into());
    };

    let mut uid = u32::MAX;
    let mut name = String::from("unknown");

    for line in contents.lines() {
        if let Some(v) = line.strip_prefix("Uid:\t") {
            uid = v
                .split_whitespace()
                .next()
                .and_then(|s| s.parse().ok())
                .unwrap_or(u32::MAX);
        } else if let Some(v) = line.strip_prefix("Name:\t") {
            name = v.trim().to_string();
        }
    }
    (uid, name)
}

/// Map UID to username via /etc/passwd.
fn uid_to_username(uid: u32) -> Option<String> {
    let contents = std::fs::read_to_string("/etc/passwd").ok()?;
    for line in contents.lines() {
        let fields: Vec<&str> = line.split(':').collect();
        if fields.len() >= 3 && fields[2].parse::<u32>().ok() == Some(uid) {
            return Some(fields[0].to_string());
        }
    }
    None
}

/// Whether an outbound connection by `proc_name` (owned by `uid`) to
/// `remote_port` deserves a finding.
fn is_unexpected(uid: u32, proc_name: &str, remote_port: u16) -> bool {
    if uid == 0 || uid >= SERVICE_UID_MAX || uid == u32::MAX {
        return false;
    }
    if EXPECTED_OUTBOUND_PORTS.contains(&remote_port) {
        return false;
    }
    if remote_port == 53 && KNOWN_DNS_PROCS.iter().any(|d| proc_name.starts_with(d)) {
        return false;
    }
    true
}

/// Established connections this host started, from service accounts, to
/// ports outside the expected set.
fn suspicious(sockets: &[Socket]) -> Vec<(Socket, u32)> {
    let out = procnet::outbound(sockets);
    let inodes: HashSet<u64> = out.iter().map(|s| s.inode).filter(|i| *i != 0).collect();
    let owners = procnet::inode_owners(&inodes);
    out.into_iter()
        .filter_map(|s| owners.get(&s.inode).map(|pid| (s, *pid)))
        .filter(|(s, pid)| {
            let (uid, name) = proc_uid_name(*pid);
            is_unexpected(uid, &name, s.remote_port)
        })
        .collect()
}

/// Scan for outbound network connections initiated by service accounts.
pub fn run(ctx: &DefenderContext) -> Result {
    ctx.log_msg("[+] Scanning for outbound connections from service accounts...");

    let sockets = procnet::all_sockets();
    let hits = suspicious(&sockets);

    for (conn, pid) in &hits {
        let (uid, proc_name) = proc_uid_name(*pid);
        let username = uid_to_username(uid).unwrap_or_else(|| format!("uid:{}", uid));
        ctx.emit(
            Finding::new(
                Severity::High,
                "outbound_connections",
                format!(
                    "{} ({}) connected out to {}:{} — possible beacon",
                    proc_name, username, conn.remote, conn.remote_port
                ),
                format!(
                    "process: {}\npid: {}\nuid: {} ({})\nlocal_port: {}\nremote: {}:{}",
                    proc_name, pid, uid, username, conn.local_port, conn.remote, conn.remote_port
                ),
            )
            .with_context("process", proc_name.clone())
            .with_context("pid", pid.to_string())
            .with_context("uid", format!("{} ({})", uid, username))
            .with_context("remote", format!("{}:{}", conn.remote, conn.remote_port))
            .with_verdict(
                Verdict::Investigate,
                format!(
                    "Service account '{}' opened a connection to {}:{}, which is not a port \
                     it normally needs. Check `ls -l /proc/{}/exe` and its parent. Kill the \
                     process if it is not legitimate; block that destination outbound, not \
                     a source IP (the scoring engine must stay reachable).",
                    username, conn.remote, conn.remote_port, pid,
                ),
            ),
        );
    }

    ctx.log_msg(&format!(
        "[✓] Outbound connection scan complete — {} suspicious connection{}",
        hits.len(),
        if hits.len() == 1 { "" } else { "s" },
    ));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn service_account_rules() {
        assert!(is_unexpected(33, "apache2", 4444));
        assert!(!is_unexpected(33, "apache2", 443));
        assert!(!is_unexpected(990, "dotnet", 1433), "nopCommerce to MSSQL");
        assert!(!is_unexpected(0, "bash", 4444), "root is out of scope here");
        assert!(
            !is_unexpected(1000, "bash", 4444),
            "human users are out of scope"
        );
        assert!(
            is_unexpected(33, "apache2", 53),
            "DNS from a web worker is tunnelling"
        );
        assert!(!is_unexpected(992, "sssd_be", 53));
    }

    #[test]
    fn inbound_clients_are_never_candidates() {
        let tcp = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000:01BB 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 100 1
   1: 0A00000A:01BB 0500000A:D431 01 00000000:00000000 00:00000000 00000000    33        0 101 1
";
        let s = procnet::parse_table(tcp, procnet::Proto::Tcp, false);
        assert!(procnet::outbound(&s).is_empty());
    }
}
