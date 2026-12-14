//! The competition network as this season's team pack lays it out
//! (MWCCDC 2026 Invitational, pages 12-13), overridable per box in
//! [`TOPOLOGY_FILE`](crate::core::topology::TOPOLOGY_FILE) because the pack
//! itself says the topology may change.
//!
//! The domain name is not stored here: it is discovered on the box.

use std::net::{IpAddr, Ipv4Addr};

use super::BoxType;
use super::netconfig::{IfaceAddr, Subnet};

/// Operator overrides, `key = value` per line with `#` comments. Keys:
/// `team`, `lan`, `gateway`, `dns`, one per [`Role::key`] for host
/// addresses, and `dns.<role>` for a per-host DNS server.
pub const TOPOLOGY_FILE: &str = "/etc/linux-defender/topology.conf";

/// Highest team number in the pack. The practice lab runs as team 0.
pub const MAX_TEAM: u8 = 20;

/// A host in the team's LAN.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Role {
    /// Rocky Ecom (nopCommerce).
    Ecom,
    /// Ubuntu Email (Postfix, Dovecot, Roundcube).
    Email,
    /// Debian Splunk.
    Splunk,
    /// Windows Server 2022 AD and DNS.
    Ad,
    /// Windows Server 2019 MSSQL.
    Mssql,
}

impl Role {
    /// Every role, in the pack's order.
    pub const ALL: [Role; 5] = [Role::Ecom, Role::Email, Role::Splunk, Role::Ad, Role::Mssql];

    /// The key naming this host in [`TOPOLOGY_FILE`].
    pub fn key(self) -> &'static str {
        match self {
            Role::Ecom => "ecom",
            Role::Email => "email",
            Role::Splunk => "splunk",
            Role::Ad => "ad",
            Role::Mssql => "mssql",
        }
    }

    /// The role a Linux box of `box_type` plays, if any.
    pub fn for_box(box_type: BoxType) -> Option<Role> {
        match box_type {
            BoxType::Web => Some(Role::Ecom),
            BoxType::Mail => Some(Role::Email),
            BoxType::Splunk => Some(Role::Splunk),
            BoxType::General | BoxType::Router => None,
        }
    }
}

/// The team's network.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Topology {
    /// Team number (0 for the practice lab), when known. Only the router
    /// can tell it from its own addresses; elsewhere it comes from
    /// [`TOPOLOGY_FILE`].
    pub team: Option<u8>,
    /// The LAN every scored host sits on.
    pub lan: Subnet,
    /// The LAN default gateway (the Palo Alto's inside address).
    pub gateway: Ipv4Addr,
    /// The DNS server every host uses unless overridden (AD).
    pub dns: Ipv4Addr,
    /// LAN address of each host.
    pub hosts: Vec<(Role, Ipv4Addr)>,
    /// Per-host DNS servers that differ from `dns`.
    pub dns_overrides: Vec<(Role, Ipv4Addr)>,
}

impl Default for Topology {
    /// The team pack: LAN 172.20.240.0/24 behind the Palo Alto at .254, AD
    /// at .100 serving DNS to every host (Ecom included, by team decision;
    /// it ships with 9.9.9.9).
    fn default() -> Self {
        let lan = |last| Ipv4Addr::new(172, 20, 240, last);
        Self {
            team: None,
            lan: Subnet {
                addr: IpAddr::V4(lan(0)),
                prefix: 24,
            },
            gateway: lan(254),
            dns: lan(100),
            hosts: vec![
                (Role::Ecom, lan(10)),
                (Role::Email, lan(15)),
                (Role::Splunk, lan(20)),
                (Role::Ad, lan(100)),
                (Role::Mssql, lan(120)),
            ],
            dns_overrides: Vec::new(),
        }
    }
}

/// A team's "public" address for the host whose LAN address ends in
/// `last_octet`: `172.25.(20+team).<last_octet>`.
pub fn public_ip(team: u8, last_octet: u8) -> Ipv4Addr {
    Ipv4Addr::new(172, 25, 20 + team, last_octet)
}

/// The router's outbound address and prefix for `team`:
/// `172.31.(20+team).2/29` (the core side is `.1`).
pub fn router_external(team: u8) -> (Ipv4Addr, u8) {
    (Ipv4Addr::new(172, 31, 20 + team, 2), 29)
}

/// The team number implied by a router external address
/// (`172.31.(20+team).x`), if any of `addrs` is one.
pub fn team_from_addrs(addrs: &[IfaceAddr]) -> Option<u8> {
    addrs.iter().find_map(|a| match a.addr {
        IpAddr::V4(v4) => {
            let [o1, o2, o3, _] = v4.octets();
            (o1 == 172 && o2 == 31 && (20..=20 + MAX_TEAM).contains(&o3)).then(|| o3 - 20)
        }
        IpAddr::V6(_) => None,
    })
}

impl Topology {
    /// LAN address of `role`.
    pub fn host(&self, role: Role) -> Ipv4Addr {
        self.hosts
            .iter()
            .find(|(r, _)| *r == role)
            .map(|(_, a)| *a)
            .unwrap_or(Ipv4Addr::UNSPECIFIED)
    }

    /// The DNS server `role` should use.
    pub fn dns_for(&self, role: Role) -> Ipv4Addr {
        self.dns_overrides
            .iter()
            .find(|(r, _)| *r == role)
            .map(|(_, a)| *a)
            .unwrap_or(self.dns)
    }

    /// The public address of `role`, when the team number is known.
    pub fn public_ip(&self, role: Role) -> Option<Ipv4Addr> {
        Some(public_ip(self.team?, self.host(role).octets()[3]))
    }

    /// Whether any of `addrs` is on the LAN.
    pub fn on_lan(&self, addrs: &[IfaceAddr]) -> bool {
        addrs.iter().any(|a| self.lan.contains(a.addr))
    }

    /// Which host this is: the role whose LAN address the box holds, else
    /// the role its box type plays.
    pub fn this_host(&self, addrs: &[IfaceAddr], box_type: BoxType) -> Option<Role> {
        self.hosts
            .iter()
            .find(|(_, ip)| addrs.iter().any(|a| a.addr == IpAddr::V4(*ip)))
            .map(|(r, _)| *r)
            .or_else(|| Role::for_box(box_type))
    }

    /// Apply [`TOPOLOGY_FILE`]-style overrides. Bad lines are skipped and
    /// described in the returned warnings, so one typo cannot throw away
    /// the rest of the file.
    pub fn with_overrides(mut self, text: &str) -> (Self, Vec<String>) {
        let mut warnings = Vec::new();
        for (n, raw) in text.lines().enumerate() {
            let line = raw.split('#').next().unwrap_or("").trim();
            if line.is_empty() {
                continue;
            }
            let Some((key, value)) = line.split_once('=') else {
                warnings.push(format!("line {}: expected key = value", n + 1));
                continue;
            };
            let (key, value) = (key.trim(), value.trim());
            let ip = || value.parse::<Ipv4Addr>().map_err(|e| e.to_string());
            let applied: Result<(), String> = match key {
                "team" => value
                    .parse::<u8>()
                    .ok()
                    .filter(|t| *t <= MAX_TEAM)
                    .map(|t| self.team = Some(t))
                    .ok_or_else(|| format!("team must be 0-{MAX_TEAM}")),
                "lan" => value.parse::<Subnet>().map(|s| self.lan = s),
                "gateway" => ip().map(|a| self.gateway = a),
                "dns" => ip().map(|a| self.dns = a),
                _ => {
                    let dns_role = key.strip_prefix("dns.");
                    let role = Role::ALL
                        .into_iter()
                        .find(|r| r.key() == dns_role.unwrap_or(key));
                    match (role, dns_role) {
                        (Some(r), Some(_)) => ip().map(|a| {
                            self.dns_overrides.retain(|(x, _)| *x != r);
                            self.dns_overrides.push((r, a));
                        }),
                        (Some(r), None) => ip().map(|a| {
                            self.hosts.retain(|(x, _)| *x != r);
                            self.hosts.push((r, a));
                        }),
                        (None, _) => Err("unknown key".to_string()),
                    }
                }
            };
            if let Err(e) = applied {
                warnings.push(format!("line {} ({key}): {e}", n + 1));
            }
        }
        (self, warnings)
    }

    /// The pack defaults with [`TOPOLOGY_FILE`] applied, and the team read
    /// from the router's own address when the file does not set it.
    pub fn load() -> (Self, Vec<String>) {
        let text = std::fs::read_to_string(TOPOLOGY_FILE).unwrap_or_default();
        let (mut topo, warnings) = Self::default().with_overrides(&text);
        if topo.team.is_none() {
            topo.team = team_from_addrs(&super::netconfig::live_addrs());
        }
        (topo, warnings)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An interface address for tests.
    fn ifa(addr: &str) -> IfaceAddr {
        IfaceAddr {
            iface: "ens33".into(),
            addr: addr.parse().unwrap(),
            prefix: 24,
        }
    }

    #[test]
    fn the_defaults_are_the_team_pack() {
        let t = Topology::default();
        assert_eq!(t.lan.to_string(), "172.20.240.0/24");
        assert_eq!(t.gateway, Ipv4Addr::new(172, 20, 240, 254));
        assert_eq!(t.dns, Ipv4Addr::new(172, 20, 240, 100));
        let hosts: Vec<(Role, u8)> = Role::ALL
            .iter()
            .map(|r| (*r, t.host(*r).octets()[3]))
            .collect();
        assert_eq!(
            hosts,
            vec![
                (Role::Ecom, 10),
                (Role::Email, 15),
                (Role::Splunk, 20),
                (Role::Ad, 100),
                (Role::Mssql, 120)
            ]
        );
        assert_eq!(t.dns_for(Role::Ecom), t.dns, "Ecom uses AD too");
        assert_eq!(t.public_ip(Role::Ecom), None, "team unknown");
    }

    #[test]
    fn public_and_router_addresses_follow_the_team_number() {
        assert_eq!(public_ip(0, 10), Ipv4Addr::new(172, 25, 20, 10));
        assert_eq!(public_ip(7, 10), Ipv4Addr::new(172, 25, 27, 10));
        assert_eq!(router_external(1), (Ipv4Addr::new(172, 31, 21, 2), 29));
        assert_eq!(router_external(20), (Ipv4Addr::new(172, 31, 40, 2), 29));
        let t = Topology {
            team: Some(0),
            ..Topology::default()
        };
        assert_eq!(
            t.public_ip(Role::Ecom),
            Some(Ipv4Addr::new(172, 25, 20, 10))
        );
        assert_eq!(team_from_addrs(&[ifa("172.31.27.2")]), Some(7));
        assert_eq!(
            team_from_addrs(&[ifa("172.31.20.2")]),
            Some(0),
            "practice lab"
        );
        assert_eq!(team_from_addrs(&[ifa("172.31.41.2")]), None);
        assert_eq!(team_from_addrs(&[ifa("172.20.240.10")]), None);
    }

    #[test]
    fn overrides_replace_single_values_and_report_bad_lines() {
        let text = "\
# moved by the CCDC director
team = 7
mssql = 172.20.240.121
dns.ecom = 9.9.9.9   # what Ecom ships with
lan = 172.20.240.0/24
team = 99
bogus = 1
gateway 172.20.240.1
";
        let (t, warnings) = Topology::default().with_overrides(text);
        assert_eq!(t.team, Some(7), "out-of-range team ignored");
        assert_eq!(t.host(Role::Mssql), Ipv4Addr::new(172, 20, 240, 121));
        assert_eq!(t.dns_for(Role::Ecom), Ipv4Addr::new(9, 9, 9, 9));
        assert_eq!(t.dns_for(Role::Email), Ipv4Addr::new(172, 20, 240, 100));
        assert_eq!(
            t.gateway,
            Ipv4Addr::new(172, 20, 240, 254),
            "bad line skipped"
        );
        assert_eq!(warnings.len(), 3, "{warnings:?}");
    }

    #[test]
    fn this_host_prefers_the_address_over_the_box_type() {
        let t = Topology::default();
        assert_eq!(
            t.this_host(&[ifa("172.20.240.15")], BoxType::Web),
            Some(Role::Email)
        );
        assert_eq!(
            t.this_host(&[ifa("10.0.0.5")], BoxType::Web),
            Some(Role::Ecom)
        );
        assert_eq!(t.this_host(&[], BoxType::General), None);
        assert!(t.on_lan(&[ifa("172.20.240.77")]));
        assert!(!t.on_lan(&[ifa("10.0.0.5")]));
    }
}
