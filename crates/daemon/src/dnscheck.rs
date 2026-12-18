//! Local half of the DNS leak test: for each of the system's DNS servers, whether queries
//! to it go through the tunnel, are dropped by the firewall, or leave outside it.
//!
//! The path is the one the kernel picks: a UDP socket connected to the server (no packet is
//! sent) gets the source address the routing table chooses, and a tunnel address means the
//! tunnel.

use std::net::{IpAddr, SocketAddr, UdpSocket};

use oxiwg_ipc::{DnsCheck, ResolverCheck, ResolverPath};
use oxiwg_manager::DnsView;
use oxiwg_platform::{NetInterface, SystemResolver};

/// Source address the system would use to reach `server`; `None` if there is no route.
pub fn source_address(server: IpAddr) -> Option<IpAddr> {
    let bind: SocketAddr = if server.is_ipv4() {
        "0.0.0.0:0".parse().ok()?
    } else {
        "[::]:0".parse().ok()?
    };
    let socket = UdpSocket::bind(bind).ok()?;
    socket.connect(SocketAddr::new(server, 53)).ok()?;
    socket.local_addr().ok().map(|a| a.ip())
}

/// RFC 1918, unique-local and link-local: what "allow LAN" lets through the kill switch.
fn is_lan(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_private() || v4.is_link_local(),
        IpAddr::V6(v6) => (v6.segments()[0] & 0xfe00) == 0xfc00 || (v6.segments()[0] & 0xffc0) == 0xfe80,
    }
}

/// Where queries to `server` go, given the tunnel (if one is up) and the source address the
/// system picks for it.
pub fn classify(
    server: &SystemResolver,
    source: Option<IpAddr>,
    tunnel: Option<&DnsView>,
    allowed_names: &[String],
) -> ResolverPath {
    if server.address.is_loopback() {
        return ResolverPath::Local;
    }
    let Some(source) = source else {
        return ResolverPath::Unreachable;
    };
    let Some(t) = tunnel else {
        return ResolverPath::Outside;
    };
    if t.addresses.contains(&source) {
        return ResolverPath::Tunnel;
    }
    if server
        .interface
        .as_ref()
        .is_some_and(|i| allowed_names.contains(i))
    {
        return ResolverPath::Allowed;
    }
    let lan_open = t.allow_lan && is_lan(server.address);
    if t.dns_protected || (t.kill_switch && !lan_open) {
        ResolverPath::Blocked
    } else {
        ResolverPath::Outside
    }
}

/// The whole check. `tunnel` is the active tunnel's name and view.
pub fn check(
    resolvers: &[SystemResolver],
    interfaces: &[NetInterface],
    tunnel: Option<(&str, &DnsView)>,
    source: impl Fn(IpAddr) -> Option<IpAddr>,
) -> DnsCheck {
    let name_of = |index: u64| {
        interfaces
            .iter()
            .find(|i| i.index == index)
            .map(|i| i.name.clone())
    };
    let view = tunnel.map(|(_, v)| v);
    let allowed: Vec<String> = view
        .map(|v| v.allowed_interfaces.iter().filter_map(|&i| name_of(i)).collect())
        .unwrap_or_default();
    DnsCheck {
        tunnel: tunnel.map(|(n, _)| n.to_owned()),
        tunnel_interface: view.and_then(|v| v.interface_index).and_then(name_of),
        tunnel_dns: view
            .map(|v| v.dns_servers.iter().map(ToString::to_string).collect())
            .unwrap_or_default(),
        dns_protected: view.is_some_and(|v| v.dns_protected),
        kill_switch: view.is_some_and(|v| v.kill_switch),
        resolvers: resolvers
            .iter()
            .map(|r| ResolverCheck {
                address: r.address.to_string(),
                interface: r.interface.clone(),
                path: classify(r, source(r.address), view, &allowed),
            })
            .collect(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn server(ip: &str, interface: Option<&str>) -> SystemResolver {
        SystemResolver {
            address: ip.parse().unwrap(),
            interface: interface.map(str::to_owned),
        }
    }

    fn view() -> DnsView {
        DnsView {
            interface_index: Some(5),
            addresses: vec!["10.0.0.2".parse().unwrap()],
            dns_servers: vec!["10.0.0.1".parse().unwrap()],
            dns_protected: false,
            kill_switch: false,
            allow_lan: false,
            allowed_interfaces: vec![9],
        }
    }

    const TUNNEL_SRC: Option<IpAddr> = Some(IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 2)));
    const LAN_SRC: Option<IpAddr> = Some(IpAddr::V4(std::net::Ipv4Addr::new(192, 168, 1, 20)));

    #[test]
    fn paths() {
        let lan = server("192.168.1.1", Some("eth0"));
        let v = view();
        assert_eq!(
            classify(&server("127.0.0.53", None), None, Some(&v), &[]),
            ResolverPath::Local
        );
        assert_eq!(
            classify(&server("10.0.0.1", Some("oxiwg0")), TUNNEL_SRC, Some(&v), &[]),
            ResolverPath::Tunnel
        );
        // Configured on the LAN adapter but routed into a full tunnel: still the tunnel.
        assert_eq!(classify(&lan, TUNNEL_SRC, Some(&v), &[]), ResolverPath::Tunnel);
        assert_eq!(classify(&lan, LAN_SRC, Some(&v), &[]), ResolverPath::Outside);
        assert_eq!(classify(&lan, LAN_SRC, None, &[]), ResolverPath::Outside);
        assert_eq!(classify(&lan, None, Some(&v), &[]), ResolverPath::Unreachable);
        assert_eq!(
            classify(&lan, LAN_SRC, Some(&v), &["eth0".into()]),
            ResolverPath::Allowed
        );

        let protected = DnsView {
            dns_protected: true,
            ..view()
        };
        assert_eq!(
            classify(&lan, LAN_SRC, Some(&protected), &[]),
            ResolverPath::Blocked
        );
        let ks = DnsView {
            kill_switch: true,
            ..view()
        };
        assert_eq!(classify(&lan, LAN_SRC, Some(&ks), &[]), ResolverPath::Blocked);
        // "Allow LAN" opens the kill switch for the LAN's own resolver.
        let ks_lan = DnsView {
            allow_lan: true,
            ..ks
        };
        assert_eq!(classify(&lan, LAN_SRC, Some(&ks_lan), &[]), ResolverPath::Outside);
        assert_eq!(
            classify(&server("8.8.8.8", Some("eth0")), LAN_SRC, Some(&ks_lan), &[]),
            ResolverPath::Blocked
        );
    }

    #[test]
    fn whole_check_names_interfaces() {
        let interfaces = vec![
            NetInterface {
                index: 5,
                name: "oxiwg0".into(),
                description: String::new(),
            },
            NetInterface {
                index: 9,
                name: "Ethernet 3".into(),
                description: "Corporate VPN Virtual Adapter".into(),
            },
        ];
        let resolvers = vec![server("10.0.0.1", None), server("172.16.0.1", Some("Ethernet 3"))];
        let v = DnsView {
            dns_protected: true,
            ..view()
        };
        let c = check(&resolvers, &interfaces, Some(("office", &v)), |ip| {
            if ip.to_string() == "10.0.0.1" {
                TUNNEL_SRC
            } else {
                LAN_SRC
            }
        });
        assert_eq!(c.tunnel.as_deref(), Some("office"));
        assert_eq!(c.tunnel_interface.as_deref(), Some("oxiwg0"));
        assert_eq!(c.tunnel_dns, ["10.0.0.1"]);
        assert_eq!(c.resolvers[0].path, ResolverPath::Tunnel);
        assert_eq!(c.resolvers[1].path, ResolverPath::Allowed);
    }

    #[test]
    fn source_of_loopback() {
        assert_eq!(
            source_address("127.0.0.1".parse().unwrap()),
            Some("127.0.0.1".parse().unwrap())
        );
    }
}
