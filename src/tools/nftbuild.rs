/// Wrapper around the `nftbuild` binary.
///
/// **Warning**: nftbuild immediately writes AND applies a nftables ruleset —
/// it starts the `nftables` systemd service on exit. Never run it automatically;
/// always ask the operator for an explicit confirmation first.
use std::net::IpAddr;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::core::{BoxType, DefenderError, Result};

/// Path where nftbuild writes (and immediately loads) its generated config.
pub const NFT_CONFIG_PATH: &str = "/etc/nftables.conf";

/// Where the Tools tab installs nftbuild.
const NFTBUILD_BIN: &str = "/usr/local/bin/nftbuild";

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

/// Fail unless nftbuild is installed where the Tools tab puts it.
fn ensure_installed() -> Result<()> {
    if Path::new(NFTBUILD_BIN).exists() {
        Ok(())
    } else {
        Err(DefenderError::Command(
            "nftbuild not installed — use [7] Tools to download it first".into(),
        ))
    }
}

/// Run nftbuild for `box_type`, applying the ruleset immediately.
///
/// **This modifies the active firewall.** Only call after explicit operator
/// confirmation. Requires root and nftbuild installed at `/usr/local/bin/nftbuild`.
pub fn run(box_type: BoxType, opts: &RunOptions) -> Result<NftbuildResult> {
    ensure_installed()?;
    let mut cmd = Command::new(NFTBUILD_BIN);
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
    pub addr: IpAddr,
    /// Remote TCP port.
    pub port: u16,
}

/// Ports a scored service may legitimately depend on: databases, the AD
/// server (Kerberos, LDAP, global catalog), DNS and NTP. Only connections to
/// these ports are carried over automatically.
pub const DEPENDENCY_PORTS: &[u16] = &[53, 88, 123, 389, 464, 636, 1433, 3268, 3269, 3306, 5432];

/// Operator-maintained list of peers the box needs (`ip:port` per line,
/// `#` comments). Covers idle connections that happen to be closed when the
/// firewall is applied (a DB pool that has not reconnected yet), and peers
/// off the box's own subnets, which are never carried over on their own.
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

/// A network the box is directly attached to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Subnet {
    /// Network address.
    pub addr: IpAddr,
    /// Prefix length, never 0.
    pub prefix: u8,
}

impl Subnet {
    /// Whether `ip` lies inside this network.
    pub fn contains(&self, ip: IpAddr) -> bool {
        match (self.addr, ip) {
            (IpAddr::V4(net), IpAddr::V4(ip)) => {
                let mask = u32::MAX
                    .checked_shl(32 - u32::from(self.prefix.min(32)))
                    .unwrap_or(0);
                u32::from(net) & mask == u32::from(ip) & mask
            }
            (IpAddr::V6(net), IpAddr::V6(ip)) => {
                let mask = u128::MAX
                    .checked_shl(128 - u32::from(self.prefix.min(128)))
                    .unwrap_or(0);
                u128::from(net) & mask == u128::from(ip) & mask
            }
            _ => false,
        }
    }
}

/// Route is usable (`RTF_UP` in `<linux/route.h>`).
const RTF_UP: u32 = 0x0001;
/// Route goes through a gateway (`RTF_GATEWAY`).
const RTF_GATEWAY: u32 = 0x0002;
/// Route rejects traffic (`RTF_REJECT`).
const RTF_REJECT: u32 = 0x0200;

/// Whether a route with `flags` on `iface` reaches its network directly.
fn is_on_link_route(iface: &str, flags: u32) -> bool {
    iface != "lo" && flags & RTF_UP != 0 && flags & (RTF_GATEWAY | RTF_REJECT) == 0
}

/// Directly connected IPv4 networks from `/proc/net/route` content: routes
/// with no gateway, off loopback, excluding a gatewayless default route
/// (which would make every address "on-link").
fn parse_route_v4(text: &str) -> Vec<Subnet> {
    text.lines()
        .skip(1)
        .filter_map(|line| {
            let f: Vec<&str> = line.split_whitespace().collect();
            let (iface, dest, flags, mask) = (*f.first()?, *f.get(1)?, *f.get(3)?, *f.get(7)?);
            if !is_on_link_route(iface, u32::from_str_radix(flags, 16).ok()?) {
                return None;
            }
            // Little-endian hex, as in /proc/net/tcp.
            let dest = u32::from_be(u32::from_str_radix(dest, 16).ok()?);
            let mask = u32::from_be(u32::from_str_radix(mask, 16).ok()?);
            let prefix = mask.count_ones() as u8;
            (prefix > 0).then(|| Subnet {
                addr: IpAddr::V4(std::net::Ipv4Addr::from(dest)),
                prefix,
            })
        })
        .collect()
}

/// Directly connected IPv6 networks from `/proc/net/ipv6_route` content.
/// That file lists every table, so multicast and loopback entries are
/// dropped along with gateway routes.
fn parse_route_v6(text: &str) -> Vec<Subnet> {
    text.lines()
        .filter_map(|line| {
            let f: Vec<&str> = line.split_whitespace().collect();
            let (dest, plen, flags, iface) = (*f.first()?, *f.get(1)?, *f.get(8)?, *f.get(9)?);
            if !is_on_link_route(iface, u32::from_str_radix(flags, 16).ok()?) {
                return None;
            }
            // Plain big-endian hex, unlike /proc/net/tcp6.
            let addr = std::net::Ipv6Addr::from(u128::from_str_radix(dest, 16).ok()?);
            let prefix = u8::from_str_radix(plen, 16).ok()?;
            (prefix > 0 && !addr.is_multicast()).then_some(Subnet {
                addr: IpAddr::V6(addr),
                prefix,
            })
        })
        .collect()
}

/// The networks this box is directly attached to. Empty if the route tables
/// cannot be read, in which case nothing is carried over automatically.
pub fn on_link_subnets() -> Vec<Subnet> {
    let read = |p| std::fs::read_to_string(p).unwrap_or_default();
    let mut nets = parse_route_v4(&read("/proc/net/route"));
    nets.extend(parse_route_v6(&read("/proc/net/ipv6_route")));
    nets
}

/// Whether a live outbound connection may be carried over: a dependency port
/// on a peer inside one of the box's own subnets.
///
/// The decision is made on the destination because the destination is all
/// the generated rule opens (`daddr X tcp dport Y`, for every process). The
/// owning process's name used to gate it, but a reverse shell picks its own
/// name (a copy at /tmp/dotnet, or `prctl(PR_SET_NAME)`), and a webshell
/// inside php-fpm talks to the same database the shop does. What a red team
/// cannot choose is to have its C2 sit on the team's LAN next to the AD and
/// database servers. Peers off-link go in [`DEPENDENCIES_FILE`].
fn may_carry_over(dep: &Dependency, on_link: &[Subnet]) -> bool {
    DEPENDENCY_PORTS.contains(&dep.port) && on_link.iter().any(|n| n.contains(dep.addr))
}

/// Which peers stay reachable after nftbuild applies its output-drop policy.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Carryover {
    /// Peers given an allow rule: carried-over live connections plus
    /// everything in [`DEPENDENCIES_FILE`].
    pub kept: Vec<Dependency>,
    /// Live outbound connections that were not carried over (off-link peer
    /// or not a dependency port). nftbuild's own rules decide whether they
    /// survive; a reverse shell shows up here.
    pub not_carried: Vec<Dependency>,
}

/// Split `live` connections by [`may_carry_over`] and add the `listed` peers.
fn carry_over(live: Vec<Dependency>, on_link: &[Subnet], listed: Vec<Dependency>) -> Carryover {
    let (mut kept, mut not_carried): (Vec<_>, Vec<_>) =
        live.into_iter().partition(|d| may_carry_over(d, on_link));
    kept.extend(listed);
    kept.sort();
    kept.dedup();
    not_carried.sort();
    not_carried.dedup();
    not_carried.retain(|d| !kept.contains(d));
    Carryover { kept, not_carried }
}

/// Peers to keep reachable after nftbuild applies its output-drop policy.
///
/// On the Nov 14 Ecom box nftbuild cut the MSSQL server (:1433) and the AD
/// server (:88/:389) and took the storefront down. But keeping *every*
/// connection that happens to be open would also keep a red team reverse
/// shell open, permanently, in /etc/nftables.conf. So only live connections
/// to [`DEPENDENCY_PORTS`] on a peer inside one of the box's own subnets
/// ([`on_link_subnets`]) are carried over, plus whatever the operator lists
/// in [`DEPENDENCIES_FILE`]. Whose connection it is does not matter: the
/// rule opens the destination for every process on the box.
pub fn live_dependencies() -> Carryover {
    let sockets = crate::core::procnet::all_sockets();
    let live = crate::core::procnet::outbound(&sockets)
        .into_iter()
        .map(|s| Dependency {
            addr: s.remote,
            port: s.remote_port,
        })
        .collect();
    let listed = std::fs::read_to_string(DEPENDENCIES_FILE)
        .map(|t| parse_dependencies_file(&t))
        .unwrap_or_default();
    carry_over(live, &on_link_subnets(), listed)
}

/// Where the dependency rules go: the base chains hooked on output and
/// input in nftbuild's ruleset.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FilterHooks {
    /// Table family (`inet`, `ip` or `ip6`).
    pub family: String,
    /// Table name.
    pub table: String,
    /// Chain hooked on output.
    pub output: String,
    /// Chain hooked on input.
    pub input: String,
}

impl Default for FilterHooks {
    /// nftbuild's usual layout: `table inet filter` with chains `input`
    /// and `output`.
    fn default() -> Self {
        Self {
            family: "inet".into(),
            table: "filter".into(),
            output: "output".into(),
            input: "input".into(),
        }
    }
}

impl FilterHooks {
    /// Whether rules matching `addr` can live in this table: an `ip` table
    /// cannot hold an `ip6` match, nor the reverse.
    fn carries(&self, addr: IpAddr) -> bool {
        match self.family.as_str() {
            "ip" => addr.is_ipv4(),
            "ip6" => addr.is_ipv6(),
            _ => true,
        }
    }
}

/// Find the filter chains hooked on output and input in `config` (nft
/// syntax). Chains are found by their `type filter hook <hook>` line, not
/// their name, and the table holding the output hook wins. Falls back to
/// [`FilterHooks::default`] when nothing matches.
pub fn filter_hooks(config: &str) -> FilterHooks {
    // (family, table, chain, hook) for every filter base chain.
    let mut found: Vec<(String, String, String, String)> = Vec::new();
    let mut table: Option<(String, String)> = None;
    let mut chain: Option<String> = None;
    for line in config.lines() {
        let words: Vec<&str> = line
            .split('#')
            .next()
            .unwrap_or("")
            .split_whitespace()
            .collect();
        match words.as_slice() {
            ["table", family, name, ..] if *name != "{" => {
                table = Some((family.to_string(), name.trim_end_matches('{').to_string()));
                chain = None;
            }
            ["table", name, ..] => {
                // A table with no family is `ip`.
                table = Some(("ip".into(), name.trim_end_matches('{').to_string()));
                chain = None;
            }
            ["chain", name, ..] => chain = Some(name.trim_end_matches('{').to_string()),
            _ => {}
        }
        // The hook may share the line with `chain <name> {`.
        let hook = words
            .windows(4)
            .find(|w| w[0] == "type" && w[1] == "filter" && w[2] == "hook")
            .map(|w| w[3].trim_end_matches(';').to_string());
        if let (Some(hook), Some((family, name)), Some(c)) = (hook, &table, &chain) {
            found.push((family.clone(), name.clone(), c.clone(), hook));
        }
    }
    let Some((family, table, output, _)) = found.iter().find(|f| f.3 == "output").cloned() else {
        return FilterHooks::default();
    };
    let input = found
        .iter()
        .find(|f| f.0 == family && f.1 == table && f.3 == "input")
        .map(|f| f.2.clone())
        .unwrap_or_else(|| "input".into());
    FilterHooks {
        family,
        table,
        output,
        input,
    }
}

/// nft statements that keep `deps` reachable and stop their traffic from
/// landing the peer in nftbuild's dynamic blacklist. They are `insert`ed
/// into the chains in `hooks`, so they sit ahead of the catch-all drops. A
/// peer whose address family the table cannot hold is skipped.
pub fn dependency_rules(deps: &[Dependency], hooks: &FilterHooks) -> String {
    let FilterHooks {
        family: tf,
        table,
        output,
        input,
    } = hooks;
    let mut out = String::new();
    out.push('\n');
    out.push_str(DEPS_MARKER);
    out.push('\n');
    let mut peers: Vec<String> = Vec::new();
    for d in deps.iter().filter(|d| hooks.carries(d.addr)) {
        let family = if d.addr.is_ipv4() { "ip" } else { "ip6" };
        out.push_str(&format!(
            "insert rule {tf} {table} {output} {family} daddr {} tcp dport {} ct state new accept comment \"linux-defender dependency\"\n",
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
            "insert rule {tf} {table} {input} {p} udp dport {{ 137, 138 }} drop comment \"linux-defender: no blacklist for dependency\"\n"
        ));
        out.push_str(&format!(
            "insert rule {tf} {table} {input} {p} ct state established,related accept comment \"linux-defender dependency\"\n"
        ));
    }
    out
}

/// Dry-run `config` with `nft -c -f` from a private temp file next to
/// [`NFT_CONFIG_PATH`], so a config the kernel would reject is never
/// persisted (the nftables service would then load nothing at boot).
fn check_config(config: &str) -> Result<()> {
    use std::io::Write;
    let dir = Path::new(NFT_CONFIG_PATH)
        .parent()
        .unwrap_or_else(|| Path::new("/etc"));
    let mut tmp = tempfile::Builder::new()
        .prefix(".linux-defender-nft.")
        .tempfile_in(dir)?;
    tmp.write_all(config.as_bytes())?;
    tmp.as_file().sync_all()?;
    let check = Command::new("nft")
        .arg("-c")
        .arg("-f")
        .arg(tmp.path())
        .output()?;
    if check.status.success() {
        Ok(())
    } else {
        Err(DefenderError::Command(format!(
            "nftbuild's config with the dependency rules does not pass nft -c ({})",
            String::from_utf8_lossy(&check.stderr).trim()
        )))
    }
}

/// Remove a previously appended dependency block from `config`.
fn strip_dependency_block(config: &str) -> String {
    match config.find(DEPS_MARKER) {
        Some(i) => config[..i].trim_end().to_string() + "\n",
        None => config.to_string(),
    }
}

/// What the config file held before nftbuild ran.
#[derive(Debug, PartialEq, Eq)]
enum SavedConfig {
    /// The file did not exist.
    Absent,
    /// Its bytes and permission bits (Debian ships it 0755, as an
    /// `#!/usr/sbin/nft -f` script).
    Present {
        /// File content.
        bytes: Vec<u8>,
        /// Permission bits.
        mode: u32,
    },
}

impl SavedConfig {
    /// Read `path`. A missing file is [`SavedConfig::Absent`]; any other
    /// read error is returned, since the config could not be put back.
    fn capture(path: &Path) -> std::io::Result<Self> {
        match std::fs::read(path) {
            Ok(bytes) => Ok(Self::Present {
                bytes,
                mode: std::fs::metadata(path)?.permissions().mode() & 0o7777,
            }),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Self::Absent),
            Err(e) => Err(e),
        }
    }

    /// Put `path` back the way it was: same bytes and mode, written through
    /// a symlink if there is one, or removed if it did not exist.
    fn restore(&self, path: &Path) -> std::io::Result<()> {
        match self {
            Self::Absent => match std::fs::remove_file(path) {
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e),
                _ => Ok(()),
            },
            Self::Present { bytes, mode } => {
                if path.exists() {
                    crate::core::context::write_replacing(path, bytes)?;
                } else {
                    std::fs::write(path, bytes)?;
                }
                std::fs::set_permissions(path, std::fs::Permissions::from_mode(*mode))
            }
        }
    }
}

/// The firewall as it was before nftbuild ran: the live ruleset and the
/// config file the nftables service loads at boot or on restart.
pub struct Snapshot {
    /// The config file this snapshot restores.
    config_path: PathBuf,
    /// `flush ruleset` plus `nft list ruleset`, loadable with `nft -f`.
    ruleset_path: PathBuf,
    /// The config file's previous state.
    config: SavedConfig,
    /// A copy of the previous config next to the ruleset, for restoring by
    /// hand if the automatic restore fails.
    config_copy: Option<PathBuf>,
}

impl Snapshot {
    /// A snapshot that points nowhere, for exercising callers in tests.
    #[cfg(test)]
    pub(crate) fn for_test() -> Self {
        Self {
            config_path: PathBuf::from("/nonexistent/nftables.conf"),
            ruleset_path: PathBuf::from("/nonexistent/nft-rollback.nft"),
            config: SavedConfig::Absent,
            config_copy: None,
        }
    }

    /// The shell commands that put this snapshot back by hand, for after
    /// the TUI is closed.
    pub fn manual_revert(&self) -> String {
        match &self.config_copy {
            Some(copy) => format!(
                "nft -f {} && cp {} {}",
                self.ruleset_path.display(),
                copy.display(),
                self.config_path.display()
            ),
            None => format!(
                "nft -f {} && rm {}",
                self.ruleset_path.display(),
                self.config_path.display()
            ),
        }
    }

    /// Save the live ruleset and [`NFT_CONFIG_PATH`] under the log
    /// directory. Fails, before anything is changed, if either cannot be
    /// saved: an apply with no way back is not attempted.
    pub fn take() -> Result<Self> {
        let config_path = Path::new(NFT_CONFIG_PATH);
        let refuse = |what: String| {
            DefenderError::Command(format!(
                "could not save {what}, so a failed apply could not be rolled back; \
                 nothing was changed"
            ))
        };
        let listed = Command::new("nft")
            .args(["list", "ruleset"])
            .output()
            .map_err(|e| refuse(format!("the current ruleset (nft: {e})")))?;
        if !listed.status.success() {
            return Err(refuse(format!(
                "the current ruleset (nft list ruleset: {})",
                String::from_utf8_lossy(&listed.stderr).trim()
            )));
        }
        let config = SavedConfig::capture(config_path)
            .map_err(|e| refuse(format!("{} ({e})", config_path.display())))?;

        let stamp = chrono::Local::now().format("%Y%m%dT%H%M%S");
        let ruleset_path = crate::core::log_path(&format!("nft-rollback-{stamp}.nft"));
        let mut text = b"flush ruleset\n".to_vec();
        text.extend_from_slice(&listed.stdout);
        std::fs::write(&ruleset_path, text)
            .map_err(|e| refuse(format!("{} ({e})", ruleset_path.display())))?;
        let config_copy = match &config {
            SavedConfig::Present { bytes, .. } => {
                let p = crate::core::log_path(&format!("nft-rollback-{stamp}.conf"));
                std::fs::write(&p, bytes).map_err(|e| refuse(format!("{} ({e})", p.display())))?;
                Some(p)
            }
            SavedConfig::Absent => None,
        };
        Ok(Self {
            config_path: config_path.to_path_buf(),
            ruleset_path,
            config,
            config_copy,
        })
    }

    /// Reload the saved ruleset and put the config file back. Both are
    /// attempted whatever happens to the other.
    pub fn restore(&self) -> Rollback {
        let ruleset = match Command::new("nft")
            .arg("-f")
            .arg(&self.ruleset_path)
            .output()
        {
            Ok(o) if o.status.success() => Ok(()),
            Ok(o) => Err(String::from_utf8_lossy(&o.stderr).trim().to_string()),
            Err(e) => Err(format!("nft: {e}")),
        };
        let config = self
            .config
            .restore(&self.config_path)
            .map_err(|e| e.to_string());
        Rollback {
            ruleset,
            config,
            config_path: self.config_path.clone(),
            ruleset_snapshot: self.ruleset_path.clone(),
            config_copy: self.config_copy.clone(),
        }
    }
}

/// What a rollback put back.
#[derive(Debug)]
pub struct Rollback {
    /// Reloading the previous live ruleset.
    pub ruleset: std::result::Result<(), String>,
    /// Restoring the previous config file (or removing it if there was none).
    pub config: std::result::Result<(), String>,
    /// The config file that was restored.
    pub config_path: PathBuf,
    /// The saved ruleset, loadable with `nft -f`.
    pub ruleset_snapshot: PathBuf,
    /// The saved copy of the previous config, if there was one.
    pub config_copy: Option<PathBuf>,
}

impl Rollback {
    /// Whether both the live ruleset and the config file were restored.
    pub fn complete(&self) -> bool {
        self.ruleset.is_ok() && self.config.is_ok()
    }

    /// One line for the operator.
    pub fn summary(&self) -> String {
        if self.complete() {
            return format!(
                "previous ruleset and {} restored",
                self.config_path.display()
            );
        }
        let part = |r: &std::result::Result<(), String>| match r {
            Ok(()) => "restored".to_string(),
            Err(e) => format!("NOT restored ({e})"),
        };
        let mut s = format!(
            "rollback INCOMPLETE: live ruleset {}, {} {}; restore by hand with nft -f {}",
            part(&self.ruleset),
            self.config_path.display(),
            part(&self.config),
            self.ruleset_snapshot.display()
        );
        if let Some(copy) = &self.config_copy {
            s.push_str(&format!(
                " and cp {} {}",
                copy.display(),
                self.config_path.display()
            ));
        }
        s
    }
}

/// What [`apply_with_rollback`] did.
pub struct ApplyOutcome {
    /// The config nftbuild produced, with the dependency rules appended.
    /// Not active if a rollback ran.
    pub config: String,
    /// Peers kept reachable.
    pub dependencies: Vec<Dependency>,
    /// Live outbound connections that were not carried over.
    pub not_carried: Vec<Dependency>,
    /// Service checks that went down after the apply, if any (and so were
    /// rolled back).
    pub regressions: Vec<&'static str>,
    /// The rollback, if a regression triggered one.
    pub rollback: Option<Rollback>,
}

/// Run nftbuild and append the rules that keep `deps` reachable. An error
/// here can leave a half-applied firewall, so the caller rolls back.
fn apply(box_type: BoxType, opts: &RunOptions, deps: &[Dependency]) -> Result<String> {
    let result = run(box_type, opts)?;
    let mut config = strip_dependency_block(&result.config);
    if !deps.is_empty() {
        config.push_str(&dependency_rules(deps, &filter_hooks(&config)));
        check_config(&config)?;
        crate::core::context::write_replacing(Path::new(NFT_CONFIG_PATH), &config)?;
        let load = Command::new("nft").args(["-f", NFT_CONFIG_PATH]).output()?;
        if !load.status.success() {
            return Err(DefenderError::Command(format!(
                "dependency rules did not load ({})",
                String::from_utf8_lossy(&load.stderr).trim()
            )));
        }
    }
    Ok(config)
}

/// A ruleset nftbuild applied on top of a [`Snapshot`] that can still be
/// reverted.
pub struct Applied {
    /// The firewall as it was before.
    pub snapshot: Snapshot,
    /// The config nftbuild produced, with the dependency rules appended.
    pub config: String,
    /// Which peers were kept reachable.
    pub carry: Carryover,
}

/// Snapshot the firewall, then run nftbuild and keep the box's own
/// dependencies open. If the apply fails part way, the snapshot is restored
/// (live ruleset and [`NFT_CONFIG_PATH`]) before the error is returned; on
/// success the caller holds the snapshot and decides whether to revert.
pub fn apply_reversibly(box_type: BoxType, opts: &RunOptions) -> Result<Applied> {
    ensure_installed()?;
    let snapshot = Snapshot::take()?;
    let carry = live_dependencies();
    match apply(box_type, opts, &carry.kept) {
        Ok(config) => Ok(Applied {
            snapshot,
            config,
            carry,
        }),
        Err(e) => Err(DefenderError::Command(format!(
            "{e}; rolled back: {}",
            snapshot.restore().summary()
        ))),
    }
}

/// Run nftbuild via [`apply_reversibly`], then verify the scored services.
/// If a check that was up before is down afterwards, both the live ruleset
/// and [`NFT_CONFIG_PATH`] are put back, so a later `systemctl restart
/// nftables` or reboot does not bring the bad ruleset back.
pub fn apply_with_rollback(
    box_type: BoxType,
    opts: &RunOptions,
    checks: &[crate::score_check::ServiceCheck],
) -> Result<ApplyOutcome> {
    use crate::score_check::{build_histories, poll_all};

    let mut before = build_histories(checks);
    poll_all(&mut before);

    let applied = apply_reversibly(box_type, opts)?;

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

    let rollback = (!regressions.is_empty()).then(|| applied.snapshot.restore());

    Ok(ApplyOutcome {
        config: applied.config,
        dependencies: applied.carry.kept,
        not_carried: applied.carry.not_carried,
        regressions,
        rollback,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dep(addr: &str, port: u16) -> Dependency {
        Dependency {
            addr: addr.parse().unwrap(),
            port,
        }
    }

    /// The Ecom box: one /24 on ens18, default route via the router.
    const ROUTE_V4: &str = "\
Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT
ens18\t00000000\t01F014AC\t0003\t0\t0\t100\t00000000\t0\t0\t0
ens18\t00F014AC\t00000000\t0001\t0\t0\t100\t00FFFFFF\t0\t0\t0
ens19\t0000A8C0\t00000000\t0201\t0\t0\t0\t00FFFFFF\t0\t0\t0
tun0\t00000000\t00000000\t0001\t0\t0\t0\t00000000\t0\t0\t0
";

    const ROUTE_V6: &str = "\
fd000000000000000000000000000000 40 00000000000000000000000000000000 00 00000000000000000000000000000000 00000100 00000001 00000000 00000001 ens18
00000000000000000000000000000000 00 00000000000000000000000000000000 00 fd000000000000000000000000000001 00000400 00000001 00000000 00000003 ens18
00000000000000000000000000000001 80 00000000000000000000000000000000 00 00000000000000000000000000000000 00000000 00000002 00000000 80200001 lo
ff000000000000000000000000000000 08 00000000000000000000000000000000 00 00000000000000000000000000000000 00000100 00000004 00000000 00000001 ens18
";

    #[test]
    fn on_link_networks_come_from_gatewayless_routes() {
        assert_eq!(
            parse_route_v4(ROUTE_V4),
            vec![Subnet {
                addr: "172.20.240.0".parse().unwrap(),
                prefix: 24
            }],
            "default via gateway, reject route and gatewayless default are not on-link"
        );
        assert_eq!(
            parse_route_v6(ROUTE_V6),
            vec![Subnet {
                addr: "fd00::".parse().unwrap(),
                prefix: 64
            }],
            "default via gateway, loopback and multicast are not on-link"
        );
        let lan = parse_route_v4(ROUTE_V4)[0];
        assert!(lan.contains("172.20.240.120".parse().unwrap()));
        assert!(!lan.contains("172.20.241.1".parse().unwrap()));
        assert!(!lan.contains("fd00::1".parse().unwrap()), "other family");
    }

    #[test]
    fn carry_over_is_decided_by_destination_not_process() {
        let mut on_link = parse_route_v4(ROUTE_V4);
        on_link.extend(parse_route_v6(ROUTE_V6));
        let live = vec![
            // nopCommerce to MSSQL, and Kerberos/LDAP to AD: the Nov 14 outage.
            dep("172.20.240.120", 1433),
            dep("172.20.240.100", 88),
            dep("172.20.240.100", 389),
            dep("fd00::100", 389),
            // A reverse shell on a dependency port, whatever it calls itself.
            dep("172.25.21.66", 1433),
            dep("203.0.113.9", 53),
            // On the LAN but not a dependency port.
            dep("172.20.240.15", 4444),
        ];
        let listed = vec![dep("10.9.9.9", 5432), dep("172.20.240.120", 1433)];
        let c = carry_over(live, &on_link, listed);
        assert_eq!(
            c.kept,
            vec![
                dep("10.9.9.9", 5432),
                dep("172.20.240.100", 88),
                dep("172.20.240.100", 389),
                dep("172.20.240.120", 1433),
                dep("fd00::100", 389),
            ],
            "on-link dependency peers plus the operator's list, deduplicated"
        );
        assert_eq!(
            c.not_carried,
            vec![
                dep("172.20.240.15", 4444),
                dep("172.25.21.66", 1433),
                dep("203.0.113.9", 53),
            ]
        );
        assert!(
            carry_over(vec![dep("172.20.240.120", 1433)], &[], vec![])
                .kept
                .is_empty(),
            "unreadable route tables carry nothing over"
        );
    }

    #[test]
    fn dependency_rules_keep_db_and_ad_open_and_off_the_blacklist() {
        let rules = dependency_rules(
            &[dep("172.20.240.120", 1433), dep("172.20.240.100", 88)],
            &FilterHooks::default(),
        );
        assert!(rules.contains("insert rule inet filter output ip daddr 172.20.240.120"));
        assert!(rules.contains("ip daddr 172.20.240.120 tcp dport 1433"));
        assert!(rules.contains("ip daddr 172.20.240.100 tcp dport 88"));
        assert!(rules.contains("ip saddr 172.20.240.100 udp dport { 137, 138 } drop"));
        let cfg = format!("flush ruleset\n{rules}");
        assert_eq!(strip_dependency_block(&cfg), "flush ruleset\n");
        assert_eq!(
            parse_dependencies_file("# db\n172.20.240.120:1433\n[fd00::1]:88 # ad\n\nbad\n"),
            vec![dep("172.20.240.120", 1433), dep("fd00::1", 88)]
        );
    }

    #[test]
    fn dependency_rules_go_where_nftbuild_hooked_its_chains() {
        let cfg = "\
flush ruleset
table ip nat {
    chain postrouting { type nat hook postrouting priority 100; }
}
table inet fw { # nftbuild
    chain IN {
        type filter hook input priority 0; policy drop;
    }
    chain OUT {
        type filter hook output priority 0; policy drop;
    }
}
";
        let hooks = filter_hooks(cfg);
        assert_eq!(
            hooks,
            FilterHooks {
                family: "inet".into(),
                table: "fw".into(),
                output: "OUT".into(),
                input: "IN".into(),
            }
        );
        let rules = dependency_rules(&[dep("172.20.240.120", 1433)], &hooks);
        assert!(rules.contains("insert rule inet fw OUT ip daddr 172.20.240.120"));
        assert!(rules.contains("insert rule inet fw IN ip saddr 172.20.240.120"));

        assert_eq!(filter_hooks("flush ruleset\n"), FilterHooks::default());
        let one_line = filter_hooks(
            "table inet f {\n chain o { type filter hook output priority 0; }\n}\ntable fam {\n}\n",
        );
        assert_eq!(
            (one_line.table.as_str(), one_line.output.as_str()),
            ("f", "o")
        );

        // An ip-family table cannot hold ip6 matches: skip those peers.
        let v4_only = filter_hooks(
            "table ip filter {\n chain output {\n  type filter hook output priority 0;\n }\n}\n",
        );
        assert_eq!(v4_only.family, "ip");
        let rules = dependency_rules(
            &[dep("fd00::100", 389), dep("172.20.240.100", 389)],
            &v4_only,
        );
        assert!(!rules.contains("fd00::100"));
        assert!(rules.contains("insert rule ip filter output ip daddr 172.20.240.100"));
    }

    #[test]
    fn a_rolled_back_config_has_its_old_bytes_and_mode() {
        let dir = tempfile::TempDir::new().unwrap();
        let conf = dir.path().join("nftables.conf");
        std::fs::write(&conf, b"#!/usr/sbin/nft -f\nflush ruleset\n").unwrap();
        std::fs::set_permissions(&conf, std::fs::Permissions::from_mode(0o755)).unwrap();
        let saved = SavedConfig::capture(&conf).unwrap();

        // What nftbuild leaves behind.
        std::fs::write(&conf, b"table inet filter { }\n").unwrap();
        std::fs::set_permissions(&conf, std::fs::Permissions::from_mode(0o600)).unwrap();

        saved.restore(&conf).unwrap();
        assert_eq!(
            std::fs::read(&conf).unwrap(),
            b"#!/usr/sbin/nft -f\nflush ruleset\n"
        );
        let mode = std::fs::metadata(&conf).unwrap().permissions().mode() & 0o7777;
        assert_eq!(mode, 0o755);
    }

    #[test]
    fn a_config_that_did_not_exist_is_removed_on_rollback() {
        let dir = tempfile::TempDir::new().unwrap();
        let conf = dir.path().join("nftables.conf");
        let saved = SavedConfig::capture(&conf).unwrap();
        assert_eq!(saved, SavedConfig::Absent);
        std::fs::write(&conf, b"table inet filter { }\n").unwrap();
        saved.restore(&conf).unwrap();
        assert!(!conf.exists());
        saved.restore(&conf).unwrap();
    }

    #[test]
    fn a_symlinked_config_is_restored_through_the_link() {
        let dir = tempfile::TempDir::new().unwrap();
        let real = dir.path().join("real.conf");
        let link = dir.path().join("nftables.conf");
        std::fs::write(&real, b"old\n").unwrap();
        std::os::unix::fs::symlink(&real, &link).unwrap();
        let saved = SavedConfig::capture(&link).unwrap();
        std::fs::write(&link, b"new\n").unwrap();
        saved.restore(&link).unwrap();
        assert!(link.is_symlink(), "link kept");
        assert_eq!(std::fs::read(&real).unwrap(), b"old\n");
    }

    #[test]
    fn an_incomplete_rollback_says_how_to_finish_it() {
        let rb = Rollback {
            ruleset: Ok(()),
            config: Err("read-only file system".into()),
            config_path: PathBuf::from("/etc/nftables.conf"),
            ruleset_snapshot: PathBuf::from("/x/nft-rollback-1.nft"),
            config_copy: Some(PathBuf::from("/x/nft-rollback-1.conf")),
        };
        assert!(!rb.complete());
        let s = rb.summary();
        assert!(s.contains("INCOMPLETE"), "{s}");
        assert!(
            s.contains("/etc/nftables.conf NOT restored (read-only file system)"),
            "{s}"
        );
        assert!(
            s.contains("cp /x/nft-rollback-1.conf /etc/nftables.conf"),
            "{s}"
        );
        let ok = Rollback {
            config: Ok(()),
            ..rb
        };
        assert!(ok.complete());
        assert_eq!(
            ok.summary(),
            "previous ruleset and /etc/nftables.conf restored"
        );
    }

    #[test]
    fn the_manual_revert_puts_back_or_removes_the_config() {
        let snap = |config, config_copy| Snapshot {
            config_path: PathBuf::from("/etc/nftables.conf"),
            ruleset_path: PathBuf::from("/x/nft-rollback-1.nft"),
            config,
            config_copy,
        };
        let had = snap(
            SavedConfig::Present {
                bytes: b"old\n".to_vec(),
                mode: 0o755,
            },
            Some(PathBuf::from("/x/nft-rollback-1.conf")),
        );
        assert_eq!(
            had.manual_revert(),
            "nft -f /x/nft-rollback-1.nft && cp /x/nft-rollback-1.conf /etc/nftables.conf"
        );
        assert_eq!(
            snap(SavedConfig::Absent, None).manual_revert(),
            "nft -f /x/nft-rollback-1.nft && rm /etc/nftables.conf"
        );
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
