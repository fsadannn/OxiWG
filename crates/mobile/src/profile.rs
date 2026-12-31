use oxiwg_config::{PeerConfig, TunnelConfig};
use serde::Serialize;

/// MTU without one in the `.conf`: the least IPv6 allows, and what WireGuard's Android app
/// uses. Mobile networks often carry less than 1500 bytes, and the network changes under a
/// running tunnel, so the desktop's 1420 isn't safe here.
pub const DEFAULT_MTU: u16 = 1280;

/// What the app needs from a `.conf`: to set the system's VPN up, and to show the tunnel. The
/// only keys in it are the peers' public ones.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Profile {
    /// `10.0.0.2/32`.
    pub addresses: Vec<String>,
    /// Every peer's `AllowedIPs`, with the host bits cleared, as the system wants them.
    pub routes: Vec<String>,
    pub dns: Vec<String>,
    pub search_domains: Vec<String>,
    pub mtu: u16,
    /// Whether the `.conf` doesn't say which MTU to use.
    pub default_mtu: bool,
    /// Whether an address family the tunnel doesn't carry has to be blocked (IPv6, when it
    /// carries all of IPv4) instead of going around it.
    pub block_other_family: bool,
    /// Whether all the phone's traffic goes through the tunnel.
    pub all_traffic: bool,
    pub peers: Vec<Peer>,
}

/// A peer, as the app shows it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Peer {
    pub public_key: String,
    pub endpoint: Option<String>,
    pub allowed_ips: Vec<String>,
    /// Seconds.
    pub keepalive: Option<u16>,
    pub has_preshared_key: bool,
}

impl From<&PeerConfig> for Peer {
    fn from(p: &PeerConfig) -> Self {
        Peer {
            public_key: p.public_key.to_string(),
            endpoint: p.endpoint.as_ref().map(ToString::to_string),
            allowed_ips: p.allowed_ips.iter().map(ToString::to_string).collect(),
            keepalive: p.persistent_keepalive,
            has_preshared_key: p.preshared_key.is_some(),
        }
    }
}

impl From<&TunnelConfig> for Profile {
    fn from(c: &TunnelConfig) -> Self {
        let mut routes: Vec<String> = Vec::new();
        for net in c.peers.iter().flat_map(|p| &p.allowed_ips) {
            let route = net.trunc().to_string();
            if !routes.contains(&route) {
                routes.push(route);
            }
        }
        Profile {
            addresses: c.interface.addresses.iter().map(ToString::to_string).collect(),
            routes,
            dns: c.interface.dns.servers.iter().map(ToString::to_string).collect(),
            search_domains: c.interface.dns.search_domains.clone(),
            mtu: c.interface.mtu.unwrap_or(DEFAULT_MTU),
            default_mtu: c.interface.mtu.is_none(),
            block_other_family: c.is_full_tunnel() || c.leaves_ipv6_out(),
            all_traffic: c.is_full_tunnel() || c.leaves_ipv6_out(),
            peers: c.peers.iter().map(Peer::from).collect(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn routes_lose_their_host_bits_and_repeats() {
        let key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
        let config: TunnelConfig = format!(
            "[Interface]\nPrivateKey = {key}\nAddress = 10.0.0.2/24\nDNS = 1.1.1.1, home.lan\n\
             [Peer]\nPublicKey = {key}\nAllowedIPs = 10.0.0.1/24, 10.0.0.0/24\nEndpoint = vpn.example.com:51820\n"
        )
        .parse()
        .unwrap();
        let p = Profile::from(&config);
        assert_eq!(p.addresses, ["10.0.0.2/24"]);
        assert_eq!(p.routes, ["10.0.0.0/24"]);
        assert_eq!(p.dns, ["1.1.1.1"]);
        assert_eq!(p.search_domains, ["home.lan"]);
        assert_eq!(p.mtu, DEFAULT_MTU);
        assert!(p.default_mtu);
        assert!(!p.block_other_family);
        assert!(!p.all_traffic);
        assert_eq!(p.peers.len(), 1);
        assert_eq!(p.peers[0].endpoint.as_deref(), Some("vpn.example.com:51820"));
        assert_eq!(p.peers[0].allowed_ips, ["10.0.0.1/24", "10.0.0.0/24"]);
        assert!(!p.peers[0].has_preshared_key);
    }
}
