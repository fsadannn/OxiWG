use std::net::{IpAddr, SocketAddr, ToSocketAddrs};

use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use oxiwg_config::{DnsSetting, TunnelConfig};
use oxiwg_platform::{EthernetLink, Result, Route};
use tracing::warn;

/// What must be applied to the system for a tunnel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetPlan {
    pub addresses: Vec<IpNet>,
    /// Endpoint routes over the physical network, so encrypted traffic doesn't enter the tunnel.
    pub pinned: Vec<Route>,
    /// AllowedIPs routes over the tunnel interface.
    pub routes: Vec<Route>,
    pub dns: DnsSetting,
    /// Resolved peer endpoints (for the firewall).
    pub endpoints: Vec<SocketAddr>,
}

/// `0.0.0.0/0` is split into `0.0.0.0/1` + `128.0.0.0/1` (and likewise for IPv6): they are more
/// specific than the system default route, which then doesn't need touching.
fn split_default(net: IpNet) -> Vec<IpNet> {
    match net {
        IpNet::V4(n) if n.prefix_len() == 0 => vec![
            Ipv4Net::new([0, 0, 0, 0].into(), 1).unwrap().into(),
            Ipv4Net::new([128, 0, 0, 0].into(), 1).unwrap().into(),
        ],
        IpNet::V6(n) if n.prefix_len() == 0 => vec![
            Ipv6Net::new(0u128.into(), 1).unwrap().into(),
            Ipv6Net::new((1u128 << 127).into(), 1).unwrap().into(),
        ],
        other => vec![other.trunc()],
    }
}

fn resolve(host: &str, port: u16) -> Vec<SocketAddr> {
    match (host, port).to_socket_addrs() {
        Ok(addrs) => addrs.collect(),
        Err(e) => {
            warn!(%host, error = %e, "could not resolve the endpoint to pin its route");
            Vec::new()
        }
    }
}

/// Computes the plan. `physical_route_to` gives the current route to an IP over the physical
/// network (queried before bringing the tunnel up, while none of our routes exist yet).
///
/// With an Ethernet (TAP) `link`, routes go through its virtual gateway instead of being
/// on-link, and the adapter gets the link's addresses.
pub fn plan(
    config: &TunnelConfig,
    interface_index: u64,
    link: Option<&EthernetLink>,
    mut physical_route_to: impl FnMut(IpAddr) -> Result<Route>,
) -> Result<NetPlan> {
    let mut routes: Vec<Route> = Vec::new();
    for net in config.peers.iter().flat_map(|p| &p.allowed_ips) {
        for dest in split_default(*net) {
            let gateway = link.and_then(|l| match dest {
                IpNet::V4(_) => l.gateway_v4,
                IpNet::V6(_) => l.gateway_v6,
            });
            // Inside the adapter's own subnet the connected route already leads to the
            // adapter, and the gateway answers ARP for every address there.
            let connected = link.is_some_and(|l| {
                l.addresses
                    .iter()
                    .any(|a| a.prefix_len() <= dest.prefix_len() && a.trunc().contains(&dest.network()))
            });
            if !connected && !routes.iter().any(|r| r.destination == dest) {
                routes.push(Route {
                    destination: dest,
                    gateway,
                    interface_index,
                    metric: None,
                });
            }
        }
    }

    let mut pinned: Vec<Route> = Vec::new();
    let mut endpoints: Vec<SocketAddr> = Vec::new();
    for ep in config.peers.iter().filter_map(|p| p.endpoint.as_ref()) {
        let addrs = ep
            .ip()
            .map(|ip| vec![SocketAddr::new(ip, ep.port)])
            .unwrap_or_else(|| resolve(&ep.host, ep.port));
        for addr in addrs {
            if !endpoints.contains(&addr) {
                endpoints.push(addr);
            }
            let ip = addr.ip();
            // The route only needs pinning if some tunnel route would capture the endpoint.
            if !routes.iter().any(|r| r.destination.contains(&ip)) {
                continue;
            }
            let via = physical_route_to(ip)?;
            let dest = IpNet::from(ip);
            if !pinned.iter().any(|r| r.destination == dest) {
                pinned.push(Route {
                    destination: dest,
                    ..via
                });
            }
        }
    }

    Ok(NetPlan {
        addresses: link.map_or_else(|| config.interface.addresses.clone(), |l| l.addresses.clone()),
        pinned,
        routes,
        dns: config.interface.dns.clone(),
        endpoints,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";

    fn physical(ip: IpAddr) -> Result<Route> {
        Ok(Route {
            destination: IpNet::from(ip),
            gateway: Some("192.168.1.1".parse().unwrap()),
            interface_index: 2,
            metric: None,
        })
    }

    #[test]
    fn full_tunnel_splits_default_and_pins_endpoint() {
        let cfg: TunnelConfig = format!(
            "[Interface]\nPrivateKey={KEY}\nAddress=10.0.0.2/24\nDNS=1.1.1.1\n\
             [Peer]\nPublicKey={KEY}\nAllowedIPs=0.0.0.0/0, ::/0\nEndpoint=203.0.113.10:51820\n"
        )
        .parse()
        .unwrap();
        let p = plan(&cfg, 9, None, physical).unwrap();
        let dests: Vec<String> = p.routes.iter().map(|r| r.destination.to_string()).collect();
        assert_eq!(dests, ["0.0.0.0/1", "128.0.0.0/1", "::/1", "8000::/1"]);
        assert!(
            p.routes
                .iter()
                .all(|r| r.interface_index == 9 && r.gateway.is_none())
        );
        assert_eq!(p.pinned.len(), 1);
        assert_eq!(p.pinned[0].destination.to_string(), "203.0.113.10/32");
        assert_eq!(p.pinned[0].interface_index, 2);
        assert_eq!(p.dns.servers.len(), 1);
    }

    #[test]
    fn split_tunnel_does_not_pin_endpoint_outside_allowed_ips() {
        let cfg: TunnelConfig = format!(
            "[Interface]\nPrivateKey={KEY}\n\
             [Peer]\nPublicKey={KEY}\nAllowedIPs=10.1.0.0/16, 10.1.3.0/24\nEndpoint=203.0.113.10:51820\n"
        )
        .parse()
        .unwrap();
        let p = plan(&cfg, 9, None, |_| panic!("should not query the physical network")).unwrap();
        assert_eq!(p.routes.len(), 2);
        assert!(p.pinned.is_empty());
    }

    #[test]
    fn host_bits_are_dropped_and_duplicates_merged() {
        let cfg: TunnelConfig = format!(
            "[Interface]\nPrivateKey={KEY}\n[Peer]\nPublicKey={KEY}\nAllowedIPs=10.1.2.3/16\n\
             [Peer]\nPublicKey={KEY}\nAllowedIPs=10.1.0.0/16\n"
        )
        .parse()
        .unwrap();
        let p = plan(&cfg, 1, None, physical).unwrap();
        assert_eq!(p.routes.len(), 1);
        assert_eq!(p.routes[0].destination.to_string(), "10.1.0.0/16");
    }

    #[test]
    fn ethernet_link_routes_through_the_gateway() {
        let cfg: TunnelConfig = format!(
            "[Interface]\nPrivateKey={KEY}\nAddress=10.0.0.2/32\n\
             [Peer]\nPublicKey={KEY}\nAllowedIPs=0.0.0.0/0, 10.0.0.0/24, ::/0\nEndpoint=203.0.113.10:51820\n"
        )
        .parse()
        .unwrap();
        let link = EthernetLink {
            addresses: vec!["10.0.0.2/24".parse().unwrap()],
            gateway_v4: Some("10.0.0.1".parse().unwrap()),
            gateway_v6: None,
        };
        let p = plan(&cfg, 9, Some(&link), physical).unwrap();
        assert_eq!(p.addresses, link.addresses);
        let routes: Vec<(String, Option<IpAddr>)> = p
            .routes
            .iter()
            .map(|r| (r.destination.to_string(), r.gateway))
            .collect();
        let gw = Some("10.0.0.1".parse().unwrap());
        // 10.0.0.0/24 is the adapter's own subnet: no route. No IPv6 gateway: on-link.
        assert_eq!(
            routes,
            [
                ("0.0.0.0/1".into(), gw),
                ("128.0.0.0/1".into(), gw),
                ("::/1".into(), None),
                ("8000::/1".into(), None)
            ]
        );
        assert_eq!(
            p.pinned[0].interface_index, 2,
            "the endpoint stays on the physical network"
        );
    }
}
