/// Wrapper around the `nftbuild` binary.
///
/// **Warning**: nftbuild immediately writes AND applies a nftables ruleset —
/// it starts the `nftables` systemd service on exit. Never run it automatically;
/// always ask the operator for an explicit confirmation first.
use std::path::Path;
use std::process::Command;

use crate::core::{BoxType, DefenderError, Result};

/// Path where nftbuild writes (and immediately loads) its generated config.
pub const NFT_CONFIG_PATH: &str = "/etc/nftables.conf";

/// Maps our `BoxType` to the value nftbuild expects for `-sys`.
pub fn sys_arg(box_type: BoxType) -> &'static str {
    match box_type {
        BoxType::Web => "webserver",
        BoxType::Mail => "mail",
        BoxType::Splunk => "splunk",
        BoxType::General | BoxType::Router => "wrkstn",
    }
}

/// Options for running nftbuild.
#[derive(Default)]
pub struct RunOptions {
    /// Also allow outbound SSH. Inbound SSH is always enabled via `-ssh i`.
    /// Set this to true to pass `-ssh ie` instead (ingress + egress).
    pub allow_outbound_ssh: bool,
    /// Pass `-z` for Zero Trust mode (blocks outbound HTTP/HTTPS/DNS).
    pub zero_trust: bool,
    /// Pass `-ntp` to add NTP rules.
    pub ntp: bool,
}

/// Result of running nftbuild.
pub struct NftbuildResult {
    /// Contents of the generated (and applied) config file.
    pub config: String,
    /// Path the config was written to.
    pub config_path: &'static str,
}

/// Modification time of [`NFT_CONFIG_PATH`], if it exists.
fn config_mtime() -> Option<std::time::SystemTime> {
    std::fs::metadata(NFT_CONFIG_PATH)
        .and_then(|m| m.modified())
        .ok()
}

/// Whether the config was (re)written between two mtime samples.
fn config_was_written(
    before: Option<std::time::SystemTime>,
    after: Option<std::time::SystemTime>,
) -> bool {
    match (before, after) {
        (_, None) => false,
        (None, Some(_)) => true,
        (Some(b), Some(a)) => a != b,
    }
}

/// Run nftbuild for `box_type`, applying the ruleset immediately.
///
/// **This modifies the active firewall.** Only call after explicit operator
/// confirmation. Requires root and nftbuild installed at `/usr/local/bin/nftbuild`.
pub fn run(box_type: BoxType, opts: &RunOptions) -> Result<NftbuildResult> {
    let binary = Path::new("/usr/local/bin/nftbuild");
    if !binary.exists() {
        return Err(DefenderError::Command(
            "nftbuild not installed — use [7] Tools to download it first".into(),
        ));
    }

    let mut cmd = Command::new(binary);
    cmd.arg("-sys").arg(sys_arg(box_type));

    // Always allow inbound SSH; optionally also allow outbound.
    cmd.arg("-ssh")
        .arg(if opts.allow_outbound_ssh { "ie" } else { "i" });
    if opts.zero_trust {
        cmd.arg("-z");
    }
    if opts.ntp {
        cmd.arg("-ntp");
    }

    let before = config_mtime();
    let output = cmd
        .output()
        .map_err(|e| DefenderError::Command(format!("nftbuild exec: {}", e)))?;

    let stderr = String::from_utf8_lossy(&output.stderr);
    if !output.status.success() {
        return Err(DefenderError::Command(format!(
            "nftbuild exited with {}: {}",
            output.status,
            stderr.trim()
        )));
    }
    // An unchanged file is a config from an earlier run, not this one.
    if !config_was_written(before, config_mtime()) {
        return Err(DefenderError::Command(format!(
            "nftbuild exited 0 but did not write {}: {}",
            NFT_CONFIG_PATH,
            stderr.trim()
        )));
    }

    let config = std::fs::read_to_string(NFT_CONFIG_PATH).map_err(|e| {
        DefenderError::Command(format!(
            "nftbuild ran but config not found at {}: {}",
            NFT_CONFIG_PATH, e
        ))
    })?;

    Ok(NftbuildResult {
        config,
        config_path: NFT_CONFIG_PATH,
    })
}

/// Marker that opens the block of dependency rules appended to the config.
const DEPS_MARKER: &str = "# --- linux-defender: dependency allow-list ---";

/// A peer the box itself depends on (database, AD, DNS), learnt from the
/// connections it had open before the firewall changed.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Dependency {
    /// Remote address.
    pub addr: std::net::IpAddr,
    /// Remote TCP port.
    pub port: u16,
}

/// Ports a scored service may legitimately depend on: databases, the AD
/// server (Kerberos, LDAP, global catalog), DNS and NTP. Only connections to
/// these ports are carried over automatically.
pub const DEPENDENCY_PORTS: &[u16] = &[53, 88, 123, 389, 464, 636, 1433, 3268, 3269, 3306, 5432];

/// Processes whose connections are never carried over, whatever the port:
/// shells, interpreters and network tools are what a reverse shell runs as.
/// PHP's FastCGI workers are listed by name (`php-fpm8.2` is not a version
/// of `php`): a webshell runs inside them, so their connections prove
/// nothing. A web app's real database belongs in the dependencies file.
const NEVER_ALLOW_PROCS: &[&str] = &[
    "sh", "bash", "dash", "zsh", "ksh", "busybox", "python", "python3", "perl", "ruby", "php",
    "php-fpm", "php-cgi", "nc", "ncat", "netcat", "socat", "curl", "wget", "telnet", "openssl",
    "ssh",
];

/// Operator-maintained list of peers the box needs (`ip:port` per line,
/// `#` comments). Covers idle connections that happen to be closed when the
/// firewall is applied (a DB pool that has not reconnected yet).
pub const DEPENDENCIES_FILE: &str = "/etc/linux-defender/dependencies.conf";

/// Parse [`DEPENDENCIES_FILE`] content.
pub fn parse_dependencies_file(text: &str) -> Vec<Dependency> {
    text.lines()
        .map(|l| l.split('#').next().unwrap_or("").trim())
        .filter(|l| !l.is_empty())
        .filter_map(|l| {
            let (ip, port) = l.rsplit_once(':')?;
            Some(Dependency {
                addr: ip.trim_matches(|c| c == '[' || c == ']').parse().ok()?,
                port: port.parse().ok()?,
            })
        })
        .collect()
}

/// Whether a live outbound connection may be carried over: dependency port,
/// and owned by a known process that is not a shell or network tool.
fn may_carry_over(port: u16, proc_name: Option<&str>) -> bool {
    DEPENDENCY_PORTS.contains(&port)
        && proc_name.is_some_and(|n| !crate::core::program_name_matches(n, NEVER_ALLOW_PROCS))
}

/// Peers to keep reachable after nftbuild applies its output-drop policy.
///
/// On the Nov 14 Ecom box nftbuild cut the MSSQL server (:1433) and the AD
/// server (:88/:389) and took the storefront down. But keeping *every*
/// connection that happens to be open would also keep a red team reverse
/// shell open, permanently, in /etc/nftables.conf. So only live connections
/// to [`DEPENDENCY_PORTS`] from non-shell processes are carried over, plus
/// whatever the operator lists in [`DEPENDENCIES_FILE`].
pub fn live_dependencies() -> Vec<Dependency> {
    use std::collections::HashSet;
    let sockets = crate::core::procnet::all_sockets();
    let out = crate::core::procnet::outbound(&sockets);
    let inodes: HashSet<u64> = out.iter().map(|s| s.inode).collect();
    let owners = crate::core::procnet::inode_owners(&inodes);
    let mut deps: Vec<Dependency> = out
        .into_iter()
        .filter(|s| {
            let name = owners.get(&s.inode).and_then(|pid| {
                std::fs::read_to_string(format!("/proc/{pid}/comm"))
                    .ok()
                    .map(|c| c.trim().to_string())
            });
            may_carry_over(s.remote_port, name.as_deref())
        })
        .map(|s| Dependency {
            addr: s.remote,
            port: s.remote_port,
        })
        .collect();
    if let Ok(text) = std::fs::read_to_string(DEPENDENCIES_FILE) {
        deps.extend(parse_dependencies_file(&text));
    }
    deps.sort();
    deps.dedup();
    deps
}

/// nft statements that keep `deps` reachable and stop their traffic from
/// landing the peer in nftbuild's dynamic blacklist. They are `insert`ed, so
/// they sit ahead of the catch-all drops.
pub fn dependency_rules(deps: &[Dependency]) -> String {
    let mut out = String::new();
    out.push('\n');
    out.push_str(DEPS_MARKER);
    out.push('\n');
    let mut peers: Vec<String> = Vec::new();
    for d in deps {
        let family = if d.addr.is_ipv4() { "ip" } else { "ip6" };
        out.push_str(&format!(
            "insert rule inet filter output {family} daddr {} tcp dport {} ct state new accept comment \"linux-defender dependency\"\n",
            d.addr, d.port
        ));
        let p = format!("{family} saddr {}", d.addr);
        if !peers.contains(&p) {
            peers.push(p);
        }
    }
    // Peers we depend on must never be blacklisted (their NetBIOS/LDAP chatter
    // trips the UDP scan rule): drop that chatter quietly instead.
    for p in &peers {
        out.push_str(&format!(
            "insert rule inet filter input {p} udp dport {{ 137, 138 }} drop comment \"linux-defender: no blacklist for dependency\"\n"
        ));
        out.push_str(&format!(
            "insert rule inet filter input {p} ct state established,related accept comment \"linux-defender dependency\"\n"
        ));
    }
    out
}

/// Remove a previously appended dependency block from `config`.
fn strip_dependency_block(config: &str) -> String {
    match config.find(DEPS_MARKER) {
        Some(i) => config[..i].trim_end().to_string() + "\n",
        None => config.to_string(),
    }
}

/// What [`apply_with_rollback`] did.
pub struct ApplyOutcome {
    /// The config that is active afterwards.
    pub config: String,
    /// Dependencies kept open.
    pub dependencies: Vec<Dependency>,
    /// Service checks that went down after the apply, if any (and so were
    /// rolled back).
    pub regressions: Vec<&'static str>,
    /// Whether the previous ruleset was restored.
    pub rolled_back: bool,
}

/// Run nftbuild, keep the box's own dependencies open, then verify the
/// scored services. If a check that was up before is down afterwards, the
/// previous ruleset is restored.
pub fn apply_with_rollback(
    box_type: BoxType,
    opts: &RunOptions,
    checks: &[crate::score_check::ServiceCheck],
) -> Result<ApplyOutcome> {
    use crate::score_check::{build_histories, poll_all};

    let snapshot = Command::new("nft")
        .args(["list", "ruleset"])
        .output()
        .map_err(|e| DefenderError::Command(format!("nft list ruleset: {e}")))?;
    let snapshot_text = String::from_utf8_lossy(&snapshot.stdout).into_owned();
    let snap_path = crate::core::log_path(&format!(
        "nft-rollback-{}.nft",
        chrono::Local::now().format("%Y%m%dT%H%M%S")
    ));
    std::fs::write(&snap_path, format!("flush ruleset\n{snapshot_text}"))?;

    let mut before = build_histories(checks);
    poll_all(&mut before);
    let deps = live_dependencies();

    let result = run(box_type, opts)?;
    let mut config = strip_dependency_block(&result.config);
    if !deps.is_empty() {
        config.push_str(&dependency_rules(&deps));
        std::fs::write(NFT_CONFIG_PATH, &config)?;
        let load = Command::new("nft").args(["-f", NFT_CONFIG_PATH]).output()?;
        if !load.status.success() {
            return Err(DefenderError::Command(format!(
                "dependency rules did not load ({}); previous ruleset saved at {}",
                String::from_utf8_lossy(&load.stderr).trim(),
                snap_path.display()
            )));
        }
    }

    // Give services a moment to notice (DB pools reconnect, nginx retries).
    std::thread::sleep(std::time::Duration::from_secs(10));
    let mut after = build_histories(checks);
    poll_all(&mut after);
    let regressions: Vec<&'static str> = before
        .iter()
        .zip(&after)
        .filter(|(b, a)| b.is_up() && !a.is_up())
        .map(|(b, _)| b.check.name)
        .collect();

    let rolled_back = if regressions.is_empty() {
        false
    } else {
        let restore = Command::new("nft")
            .args(["-f", &snap_path.to_string_lossy()])
            .output()?;
        restore.status.success()
    };

    Ok(ApplyOutcome {
        config,
        dependencies: deps,
        regressions,
        rolled_back,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dependency_rules_keep_db_and_ad_open_and_off_the_blacklist() {
        let deps = vec![
            Dependency {
                addr: "172.20.240.120".parse().unwrap(),
                port: 1433,
            },
            Dependency {
                addr: "172.20.240.100".parse().unwrap(),
                port: 88,
            },
        ];
        let rules = dependency_rules(&deps);
        assert!(rules.contains("ip daddr 172.20.240.120 tcp dport 1433"));
        assert!(
            !may_carry_over(4444, Some("dotnet")),
            "not a dependency port"
        );
        assert!(
            !may_carry_over(443, Some("bash")),
            "443 is not carried over at all"
        );
        assert!(
            !may_carry_over(53, Some("bash")),
            "a shell on 53 is a tunnel, not a resolver"
        );
        assert!(!may_carry_over(1433, None), "unknown owner");
        assert!(may_carry_over(1433, Some("dotnet")));
        // A webshell runs inside the PHP workers: none of their connections
        // become rules, whatever the distro names the binary.
        for php in ["php-fpm", "php-fpm8.2", "php8.2-fpm", "php-cgi", "php"] {
            assert!(!may_carry_over(3306, Some(php)), "{php}");
            assert!(!may_carry_over(53, Some(php)), "{php}");
        }
        assert_eq!(
            parse_dependencies_file("# db\n172.20.240.120:1433\n[fd00::1]:88 # ad\n\nbad\n"),
            vec![
                Dependency {
                    addr: "172.20.240.120".parse().unwrap(),
                    port: 1433
                },
                Dependency {
                    addr: "fd00::1".parse().unwrap(),
                    port: 88
                },
            ]
        );
        assert!(rules.contains("ip daddr 172.20.240.100 tcp dport 88"));
        assert!(rules.contains("ip saddr 172.20.240.100 udp dport { 137, 138 } drop"));
        let cfg = format!("flush ruleset\n{rules}");
        assert_eq!(strip_dependency_block(&cfg), "flush ruleset\n");
    }

    #[test]
    fn stale_or_missing_config_is_not_success() {
        use std::time::{Duration, UNIX_EPOCH};
        let t0 = UNIX_EPOCH + Duration::from_secs(100);
        let t1 = UNIX_EPOCH + Duration::from_secs(200);
        assert!(config_was_written(None, Some(t1)));
        assert!(config_was_written(Some(t0), Some(t1)));
        assert!(!config_was_written(Some(t0), Some(t0)));
        assert!(!config_was_written(Some(t0), None));
        assert!(!config_was_written(None, None));
    }
}
