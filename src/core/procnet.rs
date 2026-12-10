//! One parser for `/proc/net/{tcp,tcp6,udp,udp6}`.
//!
//! Several checks need the same facts: which sockets exist, which are
//! listening, which process owns each one, and which direction a connection
//! goes. Getting direction wrong turns every client of a web server into a
//! "C2 beacon", so it is decided here once: a connection is outbound when its
//! local port is not one this host listens on.

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Transport protocol of a socket.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Proto {
    /// TCP.
    Tcp,
    /// UDP.
    Udp,
}

/// One socket row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Socket {
    /// TCP or UDP.
    pub proto: Proto,
    /// Local address.
    pub local: IpAddr,
    /// Local port.
    pub local_port: u16,
    /// Remote address.
    pub remote: IpAddr,
    /// Remote port.
    pub remote_port: u16,
    /// Kernel state code (`01` established, `0A` listen, `07` UDP unconnected).
    pub state: u8,
    /// Owning UID.
    pub uid: u32,
    /// Socket inode, maps to a pid through `/proc/<pid>/fd`.
    pub inode: u64,
}

/// TCP ESTABLISHED.
pub const TCP_ESTABLISHED: u8 = 0x01;
/// TCP LISTEN.
pub const TCP_LISTEN: u8 = 0x0A;

impl Socket {
    /// True for a TCP socket in LISTEN.
    pub fn is_listen(&self) -> bool {
        self.proto == Proto::Tcp && self.state == TCP_LISTEN
    }

    /// True for an established TCP connection.
    pub fn is_established(&self) -> bool {
        self.proto == Proto::Tcp && self.state == TCP_ESTABLISHED
    }
}

/// Decode `0100007F:1F90`-style IPv4 fields.
pub fn parse_v4(field: &str) -> Option<(IpAddr, u16)> {
    let (ip, port) = field.split_once(':')?;
    let raw = u32::from_str_radix(ip, 16).ok()?;
    let port = u16::from_str_radix(port, 16).ok()?;
    Some((IpAddr::V4(Ipv4Addr::from(u32::from_be(raw))), port))
}

/// Decode 32-hex-digit IPv6 fields (four little-endian 32-bit words).
pub fn parse_v6(field: &str) -> Option<(IpAddr, u16)> {
    let (ip, port) = field.split_once(':')?;
    if ip.len() != 32 {
        return None;
    }
    let port = u16::from_str_radix(port, 16).ok()?;
    let mut octets = [0u8; 16];
    for (i, chunk) in ip.as_bytes().chunks(8).enumerate() {
        let word = u32::from_str_radix(std::str::from_utf8(chunk).ok()?, 16).ok()?;
        octets[i * 4..i * 4 + 4].copy_from_slice(&u32::from_be(word).to_be_bytes());
    }
    let v6 = Ipv6Addr::from(octets);
    // Report v4-mapped peers (`::ffff:a.b.c.d`) as the IPv4 address they are.
    Some((
        v6.to_ipv4_mapped()
            .map(IpAddr::V4)
            .unwrap_or(IpAddr::V6(v6)),
        port,
    ))
}

/// Parse the contents of one `/proc/net/*` table.
pub fn parse_table(contents: &str, proto: Proto, v6: bool) -> Vec<Socket> {
    contents
        .lines()
        .skip(1)
        .filter_map(|line| {
            let f: Vec<&str> = line.split_whitespace().collect();
            if f.len() < 10 {
                return None;
            }
            let parse = if v6 { parse_v6 } else { parse_v4 };
            let (local, local_port) = parse(f[1])?;
            let (remote, remote_port) = parse(f[2])?;
            Some(Socket {
                proto,
                local,
                local_port,
                remote,
                remote_port,
                state: u8::from_str_radix(f[3], 16).ok()?,
                uid: f[7].parse().ok()?,
                inode: f[9].parse().ok()?,
            })
        })
        .collect()
}

/// Every TCP and UDP socket on the host.
pub fn all_sockets() -> Vec<Socket> {
    let mut out = Vec::new();
    for (path, proto, v6) in [
        ("/proc/net/tcp", Proto::Tcp, false),
        ("/proc/net/tcp6", Proto::Tcp, true),
        ("/proc/net/udp", Proto::Udp, false),
        ("/proc/net/udp6", Proto::Udp, true),
    ] {
        if let Ok(c) = std::fs::read_to_string(path) {
            out.extend(parse_table(&c, proto, v6));
        }
    }
    out
}

/// Local TCP ports in LISTEN.
pub fn listen_ports(sockets: &[Socket]) -> HashSet<u16> {
    sockets
        .iter()
        .filter(|s| s.is_listen())
        .map(|s| s.local_port)
        .collect()
}

/// Established TCP connections this host initiated: the local port is not a
/// listening port and the peer is not loopback.
pub fn outbound(sockets: &[Socket]) -> Vec<Socket> {
    let listening = listen_ports(sockets);
    sockets
        .iter()
        .filter(|s| s.is_established())
        .filter(|s| !listening.contains(&s.local_port))
        .filter(|s| !s.remote.is_loopback())
        .cloned()
        .collect()
}

/// Map socket inodes in `wanted` to the pid holding them.
pub fn inode_owners(wanted: &HashSet<u64>) -> HashMap<u64, u32> {
    let mut out = HashMap::new();
    let Ok(procs) = std::fs::read_dir("/proc") else {
        return out;
    };
    for entry in procs.flatten() {
        let Ok(pid) = entry.file_name().to_string_lossy().parse::<u32>() else {
            continue;
        };
        let Ok(fds) = std::fs::read_dir(entry.path().join("fd")) else {
            continue;
        };
        for fd in fds.flatten() {
            let Ok(link) = std::fs::read_link(fd.path()) else {
                continue;
            };
            let link = link.to_string_lossy();
            if let Some(inode) = link
                .strip_prefix("socket:[")
                .and_then(|s| s.strip_suffix(']'))
                .and_then(|s| s.parse::<u64>().ok())
                && wanted.contains(&inode)
            {
                out.insert(inode, pid);
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const TCP: &str = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000:01BB 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 100 1
   1: 0A00000A:01BB 0500000A:D431 01 00000000:00000000 00:00000000 00000000   995        0 101 1
   2: 0A00000A:8A2C 7800000A:0599 01 00000000:00000000 00:00000000 00000000   990        0 102 1
   3: 0100007F:8A2D 0100007F:1388 01 00000000:00000000 00:00000000 00000000   990        0 103 1
";

    #[test]
    fn inbound_client_is_not_outbound() {
        let s = parse_table(TCP, Proto::Tcp, false);
        assert_eq!(s.len(), 4);
        let out = outbound(&s);
        // Row 1 is a client talking to our :443; row 3 is loopback.
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].remote_port, 1433);
        assert_eq!(out[0].remote, "10.0.0.120".parse::<IpAddr>().unwrap());
    }

    #[test]
    fn v4_mapped_v6_peer_is_reported_as_v4() {
        let (ip, port) = parse_v6("0000000000000000FFFF00000A00000A:01BB").unwrap();
        assert_eq!(ip, "10.0.0.10".parse::<IpAddr>().unwrap());
        assert_eq!(port, 443);
    }
}
