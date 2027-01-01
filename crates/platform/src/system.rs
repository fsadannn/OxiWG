use std::net::{IpAddr, SocketAddr};

use ipnet::IpNet;
use oxiwg_config::DnsSetting;

use crate::{Engine, Result, TunnelBackend};

/// A route. `gateway = None` is on-link (Kernel and Userspace); TAP needs a real next hop.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Route {
    pub destination: IpNet,
    pub gateway: Option<IpAddr>,
    pub interface_index: u64,
    pub metric: Option<u32>,
}

/// Addresses and routes of an interface.
pub trait Routes: Send {
    /// Sets exactly these addresses on the tunnel interface.
    fn set_addresses(&mut self, interface_index: u64, addresses: &[IpNet]) -> Result<()>;
    /// Removes the addresses `set_addresses` put on the interface, when the tunnel goes down.
    /// Needed for adapters that outlive the tunnel (TAP-Windows): an address left there
    /// clashes with the next tunnel that uses it on another adapter. Default: nothing, for
    /// interfaces that go away with the tunnel.
    fn clear_addresses(&mut self, _interface_index: u64) -> Result<()> {
        Ok(())
    }
    fn add(&mut self, route: &Route) -> Result<()>;
    fn remove(&mut self, route: &Route) -> Result<()>;
    /// Current route to `dest` over the physical network, used to pin the WireGuard server's route.
    fn physical_route_to(&self, dest: IpAddr) -> Result<Route>;
}

pub trait Dns: Send {
    fn apply(&mut self, interface_index: u64, dns: &DnsSetting) -> Result<()>;
    fn restore(&mut self) -> Result<()>;
}

/// A tunnel's firewall rules: kill switch and DNS protection.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FirewallPolicy {
    /// Kill switch: blocks all traffic that doesn't go through the tunnel or what is allowed below.
    pub kill_switch: bool,
    /// Tunnel interface.
    pub tunnel_interface: u64,
    /// Other adapters where everything is allowed (e.g. another VPN client's).
    pub allowed_interfaces: Vec<u64>,
    /// UDP endpoints of the WireGuard server, always allowed over the physical network.
    pub allowed_endpoints: Vec<SocketAddr>,
    /// DNS protection: DNS (port 53) may only go to these servers.
    pub dns_servers: Option<Vec<IpAddr>>,
    /// Kill switch: remote networks allowed outside the tunnel too (the local network, when
    /// the tunnel's "allow LAN" option is on).
    pub allowed_networks: Vec<IpNet>,
    /// The tunnel carries all of IPv4 but not IPv6: block IPv6 outside it, or programs would
    /// quietly use it instead of the tunnel. The local network ([`LOCAL_IPV6`]), the allowed
    /// adapters and the endpoints stay reachable. The kill switch already covers this.
    pub block_ipv6: bool,
}

/// IPv6 ranges that never leave the local network: unique local, link-local (which neighbor
/// discovery and DHCPv6 also need) and multicast.
pub const LOCAL_IPV6: [&str; 3] = ["fc00::/7", "fe80::/10", "ff00::/8"];

impl FirewallPolicy {
    /// `true` if the policy blocks nothing and no rules need installing.
    pub fn is_noop(&self) -> bool {
        !self.kill_switch && self.dns_servers.is_none() && !self.block_ipv6
    }

    /// Whether DNS to `server`, one of [`dns_servers`](Self::dns_servers), may only leave through
    /// the tunnel. Without this, the kill switch would let it out by the physical network while
    /// the tunnel is being rebuilt. The local network's own server stays reachable if it is allowed.
    pub fn only_through_tunnel(&self, server: IpAddr) -> bool {
        self.kill_switch && !self.allowed_networks.iter().any(|n| n.contains(&server))
    }

    /// WireGuard servers that listen on the DNS port: DNS protection has to let them through first,
    /// or it blocks the tunnel itself.
    pub fn endpoints_on_dns_port(&self) -> impl Iterator<Item = &SocketAddr> {
        self.allowed_endpoints.iter().filter(|e| e.port() == 53)
    }
}

pub trait Firewall: Send {
    fn enable(&mut self, policy: &FirewallPolicy) -> Result<()>;
    fn disable(&mut self) -> Result<()>;
    fn is_enabled(&self) -> bool;
}

/// A network adapter, for choosing the ones the kill switch lets through.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct NetInterface {
    /// Index (LUID on Windows), as used in `FirewallPolicy::allowed_interfaces`.
    pub index: u64,
    /// Name the user knows: "Ethernet 3", "en0", "wlp2s0".
    pub name: String,
    /// Driver description where the system has one ("Ethernet Adapter", "… Virtual Adapter").
    pub description: String,
}

/// Words in the driver description of the virtual adapters that common corporate VPN clients
/// (IPsec and SSL VPNs) create, lowercase. Only used to label adapters in the "let through"
/// list; it doesn't change what the firewall does. OpenVPN's TAP-Windows and Wintun are left
/// out because OxiWG uses them itself.
pub const VPN_CLIENT_ADAPTERS: &[&str] = &[
    "anyconnect",
    "check point",
    "cisco",
    "fortinet",
    "globalprotect",
    "juniper",
    "pangp",
    "pulse secure",
    "sonicwall",
    "watchguard",
];

impl NetInterface {
    /// `true` if the adapter looks like another VPN client's virtual adapter.
    pub fn is_vpn_client(&self) -> bool {
        let d = self.description.to_ascii_lowercase();
        VPN_CLIENT_ADAPTERS.iter().any(|w| d.contains(w))
    }
}

/// One row of the system's routing table, for display.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct RouteEntry {
    /// `10.0.0.0/24`, `0.0.0.0/0`, `::/0`.
    pub destination: String,
    /// Next hop; `None` when on-link.
    pub gateway: Option<String>,
    /// Interface name ("Ethernet", "en0", "oxiwg0").
    pub interface: String,
    pub metric: Option<u32>,
    /// Routing table, where the system has several (Linux).
    pub table: Option<String>,
}

/// A DNS server the system is configured to use.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SystemResolver {
    pub address: IpAddr,
    /// Adapter the server is configured on, when the system says ("Ethernet", "en0");
    /// `None` for global settings such as `/etc/resolv.conf`.
    pub interface: Option<String>,
}

/// Measures how big a packet fits on the way to a host, to choose the tunnel's MTU.
pub trait PathProbe: Send + Sync {
    /// The adapter's MTU for IPv4 or IPv6.
    fn link_mtu(&self, interface: u64, v6: bool) -> Option<u32>;
    /// One ICMP echo in an IP packet of exactly `size` bytes that nobody may fragment. An
    /// error means it got no answer: too big, lost, or the host doesn't answer pings.
    fn echo(&self, target: IpAddr, size: u16, timeout: std::time::Duration) -> Result<std::time::Duration>;
}

/// Entry point for each operating system.
pub trait Platform: Send + Sync {
    /// Engines this system offers. The UI only shows these.
    fn engines(&self) -> &'static [Engine];
    fn backend(&self, engine: Engine) -> Result<Box<dyn TunnelBackend>>;
    fn routes(&self) -> Box<dyn Routes>;
    fn dns(&self) -> Box<dyn Dns>;
    fn firewall(&self) -> Box<dyn Firewall>;
    /// Removes what a service that crashed may have left behind (firewall rules, the tunnel
    /// interface), so a stale kill switch can't keep the machine offline. Called once when
    /// the service starts, before any tunnel is up.
    fn cleanup_stale(&self) -> Result<()> {
        Ok(())
    }
    /// The system's network adapters.
    fn interfaces(&self) -> Result<Vec<NetInterface>> {
        Err(crate::PlatformError::NotImplemented("listing network adapters"))
    }
    /// Read-only system commands whose output goes into a diagnostics report: addresses,
    /// routes, neighbours, DNS and OxiWG's firewall rules. Each entry is a program and its
    /// arguments.
    fn diagnostic_commands(&self) -> &'static [&'static [&'static str]] {
        &[]
    }
    /// The system's routing table (IPv4 and IPv6), for the routes view.
    fn route_table(&self) -> Result<Vec<RouteEntry>> {
        Err(crate::PlatformError::NotImplemented("reading the routing table"))
    }
    /// The DNS servers the system's resolver may send queries to, for the DNS leak test.
    fn system_resolvers(&self) -> Result<Vec<SystemResolver>> {
        Err(crate::PlatformError::NotImplemented(
            "listing the system's DNS servers",
        ))
    }
    /// One ICMP echo to `target`; the round-trip time. Used for the latency shown in the UI.
    fn ping(&self, target: IpAddr, timeout: std::time::Duration) -> Result<std::time::Duration> {
        let _ = (target, timeout);
        Err(crate::PlatformError::NotImplemented("ping"))
    }
    /// Measures the way to the VPN server; the default can't tell anything.
    fn path_probe(&self) -> Box<dyn PathProbe> {
        Box::new(crate::stub::Unimplemented)
    }
    /// Time to open a TCP connection to `target`; the latency probe for what doesn't answer
    /// [`ping`](Self::ping). A refused connection is an error of kind `ConnectionRefused`.
    fn tcp_connect(&self, target: SocketAddr, timeout: std::time::Duration) -> std::io::Result<()> {
        std::net::TcpStream::connect_timeout(&target, timeout).map(drop)
    }
}

/// Unix: every interface from `if_nameindex`, without a description.
#[cfg(unix)]
#[allow(unsafe_code)]
pub fn unix_interfaces() -> Result<Vec<NetInterface>> {
    let mut out = Vec::new();
    // SAFETY: the array is terminated by a zero entry and freed with if_freenameindex.
    unsafe {
        let list = libc::if_nameindex();
        if list.is_null() {
            return Err(std::io::Error::last_os_error().into());
        }
        let mut p = list;
        while (*p).if_index != 0 {
            out.push(NetInterface {
                index: u64::from((*p).if_index),
                name: std::ffi::CStr::from_ptr((*p).if_name)
                    .to_string_lossy()
                    .into_owned(),
                description: String::new(),
            });
            p = p.add(1);
        }
        libc::if_freenameindex(list);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::NetInterface;

    fn adapter(description: &str) -> NetInterface {
        NetInterface {
            index: 1,
            name: "Ethernet 3".into(),
            description: description.into(),
        }
    }

    #[test]
    fn vpn_client_adapters() {
        assert!(adapter("Fortinet SSL VPN Virtual Ethernet Adapter").is_vpn_client());
        assert!(adapter("Cisco AnyConnect Secure Mobility Client Virtual Miniport Adapter").is_vpn_client());
        assert!(adapter("PANGP Virtual Ethernet Adapter").is_vpn_client());
        assert!(!adapter("Intel(R) Wi-Fi 6 AX201 160MHz").is_vpn_client());
        assert!(!adapter("TAP-Windows Adapter V9").is_vpn_client());
        assert!(!adapter("Wintun Userspace Tunnel").is_vpn_client());
        assert!(!adapter("").is_vpn_client());
    }
}
