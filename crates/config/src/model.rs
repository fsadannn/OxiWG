use std::fmt;
use std::net::IpAddr;
use std::str::FromStr;

use ipnet::IpNet;

use crate::{Key, PrivateKey};

/// A complete tunnel: an interface and its peers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TunnelConfig {
    pub interface: InterfaceConfig,
    pub peers: Vec<PeerConfig>,
}

impl TunnelConfig {
    /// `true` if some peer routes all traffic (`0.0.0.0/0` or `::/0`).
    pub fn is_full_tunnel(&self) -> bool {
        self.peers
            .iter()
            .flat_map(|p| &p.allowed_ips)
            .any(|net| net.prefix_len() == 0)
    }

    /// `true` if the tunnel carries all of IPv4 but not all of IPv6, so IPv6 traffic would go
    /// around it. Halves (`0.0.0.0/1` and `128.0.0.0/1`) count as the whole.
    pub fn leaves_ipv6_out(&self) -> bool {
        let covers = |all: &str, halves: [&str; 2]| {
            let has = |net: &str| {
                let net: IpNet = net.parse().expect("valid constant");
                self.peers
                    .iter()
                    .flat_map(|p| &p.allowed_ips)
                    .any(|n| n.contains(&net))
            };
            has(all) || halves.into_iter().all(has)
        };
        covers("0.0.0.0/0", ["0.0.0.0/1", "128.0.0.0/1"]) && !covers("::/0", ["::/1", "8000::/1"])
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct InterfaceConfig {
    pub private_key: PrivateKey,
    pub addresses: Vec<IpNet>,
    pub dns: DnsSetting,
    pub listen_port: Option<u16>,
    pub mtu: Option<u16>,
    /// Keys OxiWG doesn't interpret (`PostUp`, `Table`, …), in order of appearance.
    pub extra: Vec<(String, String)>,
}

/// DNS servers and search domains from the `DNS =` line.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DnsSetting {
    pub servers: Vec<IpAddr>,
    pub search_domains: Vec<String>,
}

impl DnsSetting {
    pub fn is_empty(&self) -> bool {
        self.servers.is_empty() && self.search_domains.is_empty()
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct PeerConfig {
    pub public_key: Key,
    pub preshared_key: Option<Key>,
    pub allowed_ips: Vec<IpNet>,
    pub endpoint: Option<Endpoint>,
    pub persistent_keepalive: Option<u16>,
    pub extra: Vec<(String, String)>,
}

/// The names of keys OxiWG doesn't know. Not their values: a misspelled `PrivateKey` is one.
struct Names<'a>(&'a [(String, String)]);

impl fmt::Debug for Names<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_list()
            .entries(self.0.iter().map(|(name, _)| name))
            .finish()
    }
}

/// Without secrets, like [`PeerConfig`]'s: it may end up in a log.
impl fmt::Debug for InterfaceConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InterfaceConfig")
            .field("private_key", &self.private_key)
            .field("addresses", &self.addresses)
            .field("dns", &self.dns)
            .field("listen_port", &self.listen_port)
            .field("mtu", &self.mtu)
            .field("extra", &Names(&self.extra))
            .finish()
    }
}

impl fmt::Debug for PeerConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PeerConfig")
            .field("public_key", &self.public_key)
            .field("preshared_key", &self.preshared_key.map(|_| "<hidden>"))
            .field("allowed_ips", &self.allowed_ips)
            .field("endpoint", &self.endpoint)
            .field("persistent_keepalive", &self.persistent_keepalive)
            .field("extra", &Names(&self.extra))
            .finish()
    }
}

/// `host:port`. The host can be an IP or a name resolved when connecting.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Endpoint {
    pub host: String,
    pub port: u16,
}

impl Endpoint {
    /// The host's IP, if it isn't a DNS name.
    pub fn ip(&self) -> Option<IpAddr> {
        self.host.parse().ok()
    }
}

impl FromStr for Endpoint {
    type Err = ();
    fn from_str(s: &str) -> Result<Self, ()> {
        let s = s.trim();
        let (host, port) = if let Some(rest) = s.strip_prefix('[') {
            // IPv6: [::1]:51820
            let (host, rest) = rest.split_once(']').ok_or(())?;
            let port = rest.strip_prefix(':').ok_or(())?;
            host.parse::<std::net::Ipv6Addr>().map_err(|_| ())?;
            (host, port)
        } else {
            let (host, port) = s.rsplit_once(':').ok_or(())?;
            if host.contains(':') {
                return Err(()); // IPv6 without brackets
            }
            (host, port)
        };
        if host.is_empty() {
            return Err(());
        }
        let port = port.parse().map_err(|_| ())?;
        Ok(Endpoint {
            host: host.to_owned(),
            port,
        })
    }
}

impl fmt::Display for Endpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.host.contains(':') {
            write!(f, "[{}]:{}", self.host, self.port)
        } else {
            write!(f, "{}:{}", self.host, self.port)
        }
    }
}
