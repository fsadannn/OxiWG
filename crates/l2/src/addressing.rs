//! Choosing the virtual gateway and the adapter's addresses.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use ipnet::{IpNet, Ipv4Net};
use oxiwg_platform::EthernetLink;

/// The IPv6 gateway: link-local, so it is on-link whatever the tunnel's IPv6 prefix.
pub const GATEWAY_V6: Ipv6Addr = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1);

/// Prefix an IPv4 `/31` or `/32` is widened to, so a gateway fits next to it.
const WIDE_V4: u8 = 24;

/// The gateway for an IPv4 address: the first host of its subnet, or the last one if the
/// first is the address itself (e.g. `10.0.0.2/24` → `10.0.0.1`; `10.0.0.1/24` → `10.0.0.254`).
fn gateway_v4(net: Ipv4Net) -> Ipv4Addr {
    let first = u32::from(net.network()) + 1;
    if first == u32::from(net.addr()) {
        Ipv4Addr::from(u32::from(net.broadcast()) - 1)
    } else {
        Ipv4Addr::from(first)
    }
}

/// Addressing for a TAP adapter from the `.conf` addresses. The first IPv4 address decides the
/// IPv4 gateway; there is an IPv6 gateway only if the tunnel has an IPv6 address.
pub fn ethernet_link(addresses: &[IpNet]) -> EthernetLink {
    let mut out = Vec::with_capacity(addresses.len());
    let mut gateway_v4_addr = None;
    let mut has_v6 = false;
    for net in addresses {
        match net {
            IpNet::V4(n) => {
                let n = if n.prefix_len() > 30 {
                    Ipv4Net::new(n.addr(), WIDE_V4).expect("valid prefix")
                } else {
                    *n
                };
                gateway_v4_addr.get_or_insert_with(|| gateway_v4(n));
                out.push(IpNet::V4(n));
            }
            IpNet::V6(_) => {
                has_v6 = true;
                out.push(*net);
            }
        }
    }
    EthernetLink {
        addresses: out,
        gateway_v4: gateway_v4_addr.map(IpAddr::V4),
        gateway_v6: has_v6.then_some(IpAddr::V6(GATEWAY_V6)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn link(addrs: &[&str]) -> EthernetLink {
        let nets: Vec<IpNet> = addrs.iter().map(|a| a.parse().unwrap()).collect();
        ethernet_link(&nets)
    }

    #[test]
    fn subnet_keeps_its_prefix_and_uses_the_first_host() {
        let l = link(&["10.0.0.2/24"]);
        assert_eq!(l.addresses, ["10.0.0.2/24".parse::<IpNet>().unwrap()]);
        assert_eq!(l.gateway_v4, Some("10.0.0.1".parse().unwrap()));
        assert_eq!(l.gateway_v6, None);
    }

    #[test]
    fn first_host_taken_uses_the_last_one() {
        assert_eq!(
            link(&["10.0.0.1/24"]).gateway_v4,
            Some("10.0.0.254".parse().unwrap())
        );
    }

    #[test]
    fn host_address_is_widened() {
        let l = link(&["10.9.0.7/32", "fd00::7/128"]);
        assert_eq!(
            l.addresses,
            [
                "10.9.0.7/24".parse::<IpNet>().unwrap(),
                "fd00::7/128".parse().unwrap()
            ]
        );
        assert_eq!(l.gateway_v4, Some("10.9.0.1".parse().unwrap()));
        assert_eq!(l.gateway_v6, Some("fe80::1".parse().unwrap()));
    }

    #[test]
    fn ipv6_only() {
        let l = link(&["fd00::2/64"]);
        assert_eq!(l.gateway_v4, None);
        assert_eq!(l.gateway_v6, Some(IpAddr::V6(GATEWAY_V6)));
    }
}
