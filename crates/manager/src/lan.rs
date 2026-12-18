//! "Allow LAN": reach local devices (printers, NAS, the router) while the tunnel is up.
//!
//! The private ranges get routes over the physical network's default gateway, unless the
//! tunnel itself uses them: an `AllowedIPs` entry other than `0.0.0.0/0` that covers the whole
//! range, or a range holding the tunnel's own address or one of its DNS servers (e.g. a full
//! tunnel with `Address = 10.0.0.2/32` keeps `10.0.0.0/8`). The VPN's own networks win. More specific `AllowedIPs` inside a range (e.g.
//! `10.1.0.0/16` inside `10.0.0.0/8`) still go through the tunnel, by longest prefix. The
//! directly connected LAN needs no route: its own is already more specific than the tunnel's.
//!
//! The kill switch lets the same ranges through, plus link-local and multicast (discovery
//! protocols such as mDNS and SSDP).

use std::net::IpAddr;

use ipnet::IpNet;
use oxiwg_config::TunnelConfig;
use oxiwg_platform::Route;
use tracing::{debug, warn};

/// Ranges routed over the physical network.
pub const ROUTED: [&str; 4] = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7"];

/// Ranges the kill switch lets through.
pub const ALLOWED: [&str; 9] = [
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "169.254.0.0/16",
    "224.0.0.0/4",
    "255.255.255.255/32",
    "fc00::/7",
    "fe80::/10",
    "ff00::/8",
];

fn nets(list: &[&str]) -> Vec<IpNet> {
    list.iter().map(|n| n.parse().expect("valid constant")).collect()
}

/// Networks for [`oxiwg_platform::FirewallPolicy::allowed_networks`].
pub fn allowed_networks() -> Vec<IpNet> {
    nets(&ALLOWED)
}

/// Public addresses used only to look up the physical default route (no traffic is sent).
const PROBE_V4: IpAddr = IpAddr::V4(std::net::Ipv4Addr::new(1, 1, 1, 1));
const PROBE_V6: IpAddr = IpAddr::V6(std::net::Ipv6Addr::new(
    0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111,
));

/// Routes that send the private ranges over the physical network. `physical_route_to` must be
/// queried before the tunnel's routes exist. A family with no physical default route is skipped.
pub fn bypass_routes(
    config: &TunnelConfig,
    mut physical_route_to: impl FnMut(IpAddr) -> oxiwg_platform::Result<Route>,
) -> Vec<Route> {
    let tunnel: Vec<IpNet> = config
        .peers
        .iter()
        .flat_map(|p| &p.allowed_ips)
        .filter(|n| n.prefix_len() > 0)
        .map(IpNet::trunc)
        .collect();
    // Addresses the tunnel itself needs: its own and its DNS servers.
    let own: Vec<IpAddr> = config
        .interface
        .addresses
        .iter()
        .map(IpNet::addr)
        .chain(config.interface.dns.servers.iter().copied())
        .collect();
    let mut gateways: [Option<Option<Route>>; 2] = [None, None];
    let mut out = Vec::new();
    for range in nets(&ROUTED) {
        if tunnel.iter().any(|t| t.contains(&range)) || own.iter().any(|ip| range.contains(ip)) {
            debug!(%range, "routed by the tunnel; not bypassed");
            continue;
        }
        let (slot, probe) = if range.addr().is_ipv4() {
            (0, PROBE_V4)
        } else {
            (1, PROBE_V6)
        };
        let via = gateways[slot].get_or_insert_with(|| match physical_route_to(probe) {
            Ok(r) => Some(r),
            Err(e) => {
                if slot == 0 {
                    warn!(error = %e, "no physical IPv4 route; local network not bypassed");
                }
                None
            }
        });
        if let Some(via) = via {
            out.push(Route {
                destination: range,
                ..via.clone()
            });
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";

    fn cfg(allowed: &str) -> TunnelConfig {
        cfg_with(allowed, "")
    }

    fn cfg_with(allowed: &str, interface: &str) -> TunnelConfig {
        format!("[Interface]\nPrivateKey={KEY}\n{interface}[Peer]\nPublicKey={KEY}\nAllowedIPs={allowed}\n")
            .parse()
            .unwrap()
    }

    fn physical(ip: IpAddr) -> oxiwg_platform::Result<Route> {
        if ip.is_ipv6() {
            return Err(oxiwg_platform::PlatformError::Other("no IPv6".into()));
        }
        Ok(Route {
            destination: IpNet::from(ip),
            gateway: Some("192.168.1.1".parse().unwrap()),
            interface_index: 2,
            metric: None,
        })
    }

    fn dests(routes: &[Route]) -> Vec<String> {
        routes.iter().map(|r| r.destination.to_string()).collect()
    }

    #[test]
    fn full_tunnel_bypasses_every_private_range() {
        let r = bypass_routes(&cfg("0.0.0.0/0, ::/0"), physical);
        // No IPv6 default route here: fc00::/7 is skipped.
        assert_eq!(dests(&r), ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"]);
        assert!(
            r.iter()
                .all(|r| r.interface_index == 2 && r.gateway == Some("192.168.1.1".parse().unwrap()))
        );
    }

    #[test]
    fn the_vpn_keeps_ranges_it_routes() {
        // 10.0.0.0/8 is the VPN's: not bypassed. 172.16.5.0/24 is more specific than the
        // bypass, so it still goes through the tunnel by longest prefix.
        let r = bypass_routes(&cfg("0.0.0.0/0, 10.0.0.0/8, 172.16.5.0/24"), physical);
        assert_eq!(dests(&r), ["172.16.0.0/12", "192.168.0.0/16"]);
    }

    #[test]
    fn the_tunnels_own_address_and_dns_stay_in_the_tunnel() {
        let r = bypass_routes(
            &cfg_with("0.0.0.0/0", "Address=10.0.0.2/32\nDNS=172.16.0.53\n"),
            physical,
        );
        assert_eq!(dests(&r), ["192.168.0.0/16"]);
    }
}
