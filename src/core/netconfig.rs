//! Network facts read from the live box: directly attached subnets (from
//! the kernel route tables) and interface addresses (from `ip -o addr`).

use std::net::IpAddr;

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
pub fn parse_route_v4(text: &str) -> Vec<Subnet> {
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
pub fn parse_route_v6(text: &str) -> Vec<Subnet> {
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

impl std::str::FromStr for Subnet {
    type Err = String;

    /// Parse `a.b.c.d/n` or `v6::/n`; the address is masked to the network.
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let (addr, prefix) = s
            .trim()
            .split_once('/')
            .ok_or_else(|| format!("{s}: expected address/prefix"))?;
        let addr: IpAddr = addr.parse().map_err(|e| format!("{s}: {e}"))?;
        let max = if addr.is_ipv4() { 32 } else { 128 };
        let prefix: u8 = prefix
            .parse()
            .ok()
            .filter(|p| (1..=max).contains(p))
            .ok_or_else(|| format!("{s}: prefix must be 1-{max}"))?;
        let addr = match addr {
            IpAddr::V4(a) => {
                let mask = u32::MAX << (32 - u32::from(prefix));
                IpAddr::V4((u32::from(a) & mask).into())
            }
            IpAddr::V6(a) => {
                let mask = u128::MAX << (128 - u32::from(prefix));
                IpAddr::V6((u128::from(a) & mask).into())
            }
        };
        Ok(Subnet { addr, prefix })
    }
}

impl std::fmt::Display for Subnet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.addr, self.prefix)
    }
}

/// An address configured on an interface.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IfaceAddr {
    /// Interface name.
    pub iface: String,
    /// The address.
    pub addr: IpAddr,
    /// Its prefix length.
    pub prefix: u8,
}

/// Parse `ip -o addr show` output. Loopback is skipped.
pub fn parse_ip_addr(text: &str) -> Vec<IfaceAddr> {
    text.lines()
        .filter_map(|line| {
            let words: Vec<&str> = line.split_whitespace().collect();
            let iface = words.get(1)?.trim_end_matches(':');
            let at = words.iter().position(|w| *w == "inet" || *w == "inet6")?;
            let (addr, prefix) = words.get(at + 1)?.split_once('/')?;
            let addr: IpAddr = addr.parse().ok()?;
            let prefix: u8 = prefix.parse().ok()?;
            (iface != "lo" && !addr.is_loopback()).then(|| IfaceAddr {
                iface: iface.to_string(),
                addr,
                prefix,
            })
        })
        .collect()
}

/// The box's own interface addresses (not loopback). Empty if `ip` fails.
pub fn live_addrs() -> Vec<IfaceAddr> {
    std::process::Command::new("ip")
        .args(["-o", "addr", "show"])
        .output()
        .map(|o| parse_ip_addr(&String::from_utf8_lossy(&o.stdout)))
        .unwrap_or_default()
}

/// `/proc/net/route` from the Ecom box: one /24 on ens18, a default route
/// via the router, a reject route and a gatewayless default.
#[cfg(test)]
pub(crate) const SAMPLE_ROUTE_V4: &str = "\
Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT
ens18\t00000000\t01F014AC\t0003\t0\t0\t100\t00000000\t0\t0\t0
ens18\t00F014AC\t00000000\t0001\t0\t0\t100\t00FFFFFF\t0\t0\t0
ens19\t0000A8C0\t00000000\t0201\t0\t0\t0\t00FFFFFF\t0\t0\t0
tun0\t00000000\t00000000\t0001\t0\t0\t0\t00000000\t0\t0\t0
";

/// IPv6 routes: an on-link /64, a default via a gateway, loopback and multicast.
#[cfg(test)]
pub(crate) const SAMPLE_ROUTE_V6: &str = "\
fd000000000000000000000000000000 40 00000000000000000000000000000000 00 00000000000000000000000000000000 00000100 00000001 00000000 00000001 ens18
00000000000000000000000000000000 00 00000000000000000000000000000000 00 fd000000000000000000000000000001 00000400 00000001 00000000 00000003 ens18
00000000000000000000000000000001 80 00000000000000000000000000000000 00 00000000000000000000000000000000 00000000 00000002 00000000 80200001 lo
ff000000000000000000000000000000 08 00000000000000000000000000000000 00 00000000000000000000000000000000 00000100 00000004 00000000 00000001 ens18
";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn on_link_networks_come_from_gatewayless_routes() {
        assert_eq!(
            parse_route_v4(SAMPLE_ROUTE_V4),
            vec![Subnet {
                addr: "172.20.240.0".parse().unwrap(),
                prefix: 24
            }],
            "default via gateway, reject route and gatewayless default are not on-link"
        );
        assert_eq!(
            parse_route_v6(SAMPLE_ROUTE_V6),
            vec![Subnet {
                addr: "fd00::".parse().unwrap(),
                prefix: 64
            }],
            "default via gateway, loopback and multicast are not on-link"
        );
        let lan = parse_route_v4(SAMPLE_ROUTE_V4)[0];
        assert!(lan.contains("172.20.240.120".parse().unwrap()));
        assert!(!lan.contains("172.20.241.1".parse().unwrap()));
        assert!(!lan.contains("fd00::1".parse().unwrap()), "other family");
    }

    #[test]
    fn subnets_parse_and_mask_to_the_network() {
        let s: Subnet = "172.20.240.10/24".parse().unwrap();
        assert_eq!(s.to_string(), "172.20.240.0/24");
        assert!(s.contains("172.20.240.254".parse().unwrap()));
        assert_eq!(
            "fd00::1/64".parse::<Subnet>().unwrap().to_string(),
            "fd00::/64"
        );
        assert!("172.20.240.0".parse::<Subnet>().is_err());
        assert!("172.20.240.0/0".parse::<Subnet>().is_err());
        assert!("172.20.240.0/33".parse::<Subnet>().is_err());
    }

    #[test]
    fn interface_addresses_come_from_ip_o_addr() {
        let text = "\
1: lo    inet 127.0.0.1/8 scope host lo\\       valid_lft forever preferred_lft forever
2: ens33    inet 172.20.240.10/24 brd 172.20.240.255 scope global noprefixroute ens33\\       valid_lft forever preferred_lft forever
2: ens33    inet6 fe80::20c:29ff:fe12:3456/64 scope link noprefixroute \\       valid_lft forever preferred_lft forever
3: eth1:    inet 172.31.27.2/29 scope global eth1
";
        let addrs = parse_ip_addr(text);
        assert_eq!(addrs.len(), 3);
        assert_eq!(
            addrs[0],
            IfaceAddr {
                iface: "ens33".into(),
                addr: "172.20.240.10".parse().unwrap(),
                prefix: 24
            }
        );
        assert_eq!(addrs[2].iface, "eth1");
    }
}
