//! Choosing addresses for new devices.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use ipnet::{IpNet, Ipv4Net, Ipv6Net};

use crate::error::{Error, Result};

/// How many addresses to try in an IPv6 network, which can't be walked whole.
const IPV6_TRIES: u128 = 65_536;

/// Network the devices live in. A server whose own address is a `/32` or `/128` doesn't say it;
/// the usual sizes are assumed.
fn subnet(address: &IpNet) -> IpNet {
    let widened = match address {
        IpNet::V4(n) if n.prefix_len() == 32 => Ipv4Net::new(n.addr(), 24).map(IpNet::V4),
        IpNet::V6(n) if n.prefix_len() == 128 => Ipv6Net::new(n.addr(), 64).map(IpNet::V6),
        _ => Ok(*address),
    };
    widened.expect("valid prefix length").trunc()
}

fn is_taken(ip: IpAddr, server: &[IpNet], taken: &[IpNet]) -> bool {
    // A device that routes everything (`0.0.0.0/0`) doesn't own every address.
    server.iter().any(|n| n.addr() == ip) || taken.iter().any(|n| n.prefix_len() > 0 && n.contains(&ip))
}

/// One free address in the server's first IPv4 network and one in its first IPv6 network.
pub(crate) fn free(server: &[IpNet], taken: &[IpNet]) -> Result<Vec<IpNet>> {
    let v4 = server.iter().find(|n| matches!(n, IpNet::V4(_))).map(subnet);
    let v6 = server.iter().find(|n| matches!(n, IpNet::V6(_))).map(subnet);
    let full = |net: IpNet| Error::refused(format!("there are no free addresses left in {net}"));
    let mut found = Vec::new();
    // The same last number in both networks, if it is free: 10.8.0.7 and fd00::7.
    let mut number = None;
    if let Some(IpNet::V4(net)) = v4 {
        let ip = net
            .hosts()
            .find(|ip| !is_taken(IpAddr::V4(*ip), server, taken))
            .ok_or_else(|| full(net.into()))?;
        number = Some(u128::from(u32::from(ip) - u32::from(net.network())));
        found.push(IpNet::from(IpAddr::V4(ip)));
    }
    if let Some(IpNet::V6(net)) = v6 {
        let ip = number
            .into_iter()
            .chain(1..IPV6_TRIES)
            .map(|n| Ipv6Addr::from(u128::from(net.network()).saturating_add(n)))
            .find(|ip| net.contains(ip) && !is_taken(IpAddr::V6(*ip), server, taken))
            .ok_or_else(|| full(net.into()))?;
        found.push(IpNet::from(IpAddr::V6(ip)));
    }
    if found.is_empty() {
        return Err(Error::refused(
            "the server has no Address in its [Interface], so there is no network to take addresses from",
        ));
    }
    Ok(found)
}

/// Checks addresses chosen by hand.
pub(crate) fn chosen(ips: &[IpAddr], server: &[IpNet], taken: &[IpNet]) -> Result<Vec<IpNet>> {
    for &ip in ips {
        let Some(net) = server.iter().map(subnet).find(|n| n.contains(&ip)) else {
            return Err(Error::refused(format!("{ip} is not in the server's network")));
        };
        let edge = match (net, ip) {
            (IpNet::V4(n), IpAddr::V4(ip)) => is_edge(n, ip),
            _ => false,
        };
        if edge || is_taken(ip, server, taken) {
            return Err(Error::refused(format!("{ip} is already taken")));
        }
    }
    Ok(ips.iter().copied().map(IpNet::from).collect())
}

/// Network and broadcast addresses.
fn is_edge(net: Ipv4Net, ip: Ipv4Addr) -> bool {
    net.prefix_len() < 31 && (ip == net.network() || ip == net.broadcast())
}

/// The device's own addresses among what the server routes to it, without networks behind it.
pub(crate) fn own(server: &[IpNet], allowed: &[IpNet]) -> Vec<IpNet> {
    let single = |n: &&IpNet| n.prefix_len() == n.max_prefix_len();
    let inside: Vec<IpNet> = allowed
        .iter()
        .filter(single)
        .filter(|n| server.iter().any(|s| subnet(s).contains(*n)))
        .copied()
        .collect();
    if inside.is_empty() {
        allowed.iter().filter(single).copied().collect()
    } else {
        inside
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn nets(list: &[&str]) -> Vec<IpNet> {
        list.iter().map(|s| s.parse().unwrap()).collect()
    }

    #[test]
    fn takes_the_first_gap() {
        let server = nets(&["10.8.0.1/24", "fd00:8::1/64"]);
        let taken = nets(&["10.8.0.2/32", "10.8.0.4/32", "0.0.0.0/0", "fd00:8::2/128"]);
        assert_eq!(
            free(&server, &taken).unwrap(),
            nets(&["10.8.0.3/32", "fd00:8::3/128"])
        );
        // The matching IPv6 number is taken.
        let taken = nets(&["10.8.0.2/32", "fd00:8::3/128"]);
        assert_eq!(
            free(&server, &taken).unwrap(),
            nets(&["10.8.0.3/32", "fd00:8::2/128"])
        );
        // A server that isn't the first address, and one with only its own address.
        assert_eq!(
            free(&nets(&["10.8.0.254/24"]), &[]).unwrap(),
            nets(&["10.8.0.1/32"])
        );
        assert_eq!(
            free(&nets(&["10.8.0.1/32"]), &[]).unwrap(),
            nets(&["10.8.0.2/32"])
        );
    }

    #[test]
    fn says_when_it_is_full() {
        let taken = nets(&["10.8.0.2/32"]);
        assert!(free(&nets(&["10.8.0.1/30"]), &taken).is_err());
        assert!(free(&[], &[]).is_err());
    }

    #[test]
    fn checks_chosen_addresses() {
        let server = nets(&["10.8.0.1/24"]);
        let pick = |s: &str| chosen(&[s.parse().unwrap()], &server, &nets(&["10.8.0.2/32"]));
        assert_eq!(pick("10.8.0.9").unwrap(), nets(&["10.8.0.9/32"]));
        for bad in ["10.8.0.1", "10.8.0.2", "10.8.0.0", "10.8.0.255", "10.9.0.4"] {
            assert!(pick(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn tells_the_device_from_the_networks_behind_it() {
        let server = nets(&["10.8.0.1/24"]);
        let allowed = nets(&["10.8.0.3/32", "192.168.7.0/24", "192.168.9.1/32"]);
        assert_eq!(own(&server, &allowed), nets(&["10.8.0.3/32"]));
        assert_eq!(own(&server, &nets(&["172.16.0.3/32"])), nets(&["172.16.0.3/32"]));
    }
}
