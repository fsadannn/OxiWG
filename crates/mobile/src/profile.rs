use oxiwg_config::TunnelConfig;
use serde::Serialize;

/// MTU without one in the `.conf`: the least IPv6 allows, and what WireGuard's Android app
/// uses. Mobile networks often carry less than 1500 bytes, and the network changes under a
/// running tunnel, so the desktop's 1420 isn't safe here.
pub const DEFAULT_MTU: u16 = 1280;

/// What the app needs from a `.conf` to set the system's VPN up. Has no keys.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Profile {
    /// `10.0.0.2/32`.
    pub addresses: Vec<String>,
    /// Every peer's `AllowedIPs`, with the host bits cleared, as the system wants them.
    pub routes: Vec<String>,
    pub dns: Vec<String>,
    pub search_domains: Vec<String>,
    pub endpoints: Vec<String>,
    pub mtu: u16,
    /// Whether an address family the tunnel doesn't carry has to be blocked (IPv6, when it
    /// carries all of IPv4) instead of going around it.
    pub block_other_family: bool,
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
            endpoints: c
                .peers
                .iter()
                .filter_map(|p| p.endpoint.as_ref())
                .map(ToString::to_string)
                .collect(),
            mtu: c.interface.mtu.unwrap_or(DEFAULT_MTU),
            block_other_family: c.is_full_tunnel() || c.leaves_ipv6_out(),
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
        assert_eq!(p.endpoints, ["vpn.example.com:51820"]);
        assert_eq!(p.mtu, DEFAULT_MTU);
        assert!(!p.block_other_family);
    }
}
