use std::fmt;
use std::net::IpAddr;
use std::time::{Duration, SystemTime};

use ipnet::IpNet;
use oxiwg_config::{Key, TunnelConfig};
use serde::{Deserialize, Serialize};

use crate::Result;

/// Engine a tunnel runs on. Chosen per tunnel.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Engine {
    /// The OS's WireGuard: WireGuardNT on Windows, kernel module on Linux.
    Kernel,
    /// WireGuard in Rust over an L3 device (Wintun, utun, `/dev/net/tun`).
    Userspace,
    /// WireGuard in Rust over an Ethernet adapter (TAP). Windows only, later phase.
    Tap,
}

impl fmt::Display for Engine {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Engine::Kernel => "Kernel",
            Engine::Userspace => "Userspace",
            Engine::Tap => "TAP",
        })
    }
}

impl std::str::FromStr for Engine {
    type Err = String;

    /// Case-insensitive: `kernel`, `userspace` or `tap`.
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_ascii_lowercase().as_str() {
            "kernel" => Ok(Engine::Kernel),
            "userspace" => Ok(Engine::Userspace),
            "tap" => Ok(Engine::Tap),
            _ => Err(format!("unknown engine: {s}")),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerStats {
    pub public_key: String,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub last_handshake: Option<SystemTime>,
}

impl PeerStats {
    pub fn new(key: &Key) -> Self {
        Self {
            public_key: key.to_string(),
            rx_bytes: 0,
            tx_bytes: 0,
            last_handshake: None,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TunnelStats {
    pub peers: Vec<PeerStats>,
}

impl TunnelStats {
    /// The most recent handshake of any peer. Used by automatic reconnect.
    pub fn last_handshake(&self) -> Option<SystemTime> {
        self.peers.iter().filter_map(|p| p.last_handshake).max()
    }
}

/// The MTU a tunnel runs with.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct TunnelMtu {
    pub value: u16,
    pub source: MtuSource,
}

/// `1420 (measured)`.
impl fmt::Display for TunnelMtu {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let source = match self.source {
            MtuSource::Config => "from the .conf",
            MtuSource::Measured => "measured",
            MtuSource::Adapter => "from the network adapter",
            MtuSource::Default => "default",
        };
        write!(f, "{} ({source})", self.value)
    }
}

/// Where a [`TunnelMtu`] comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MtuSource {
    /// `MTU =` in the `.conf`.
    Config,
    /// Measured on the way to the server.
    Measured,
    /// The server didn't answer the measurement: from the network adapter's own MTU.
    Adapter,
    /// Nothing to go by.
    Default,
}

/// What the service sees the same way for all three engines.
pub trait TunnelBackend: Send {
    fn engine(&self) -> Engine;
    /// Creates the adapter and applies the configuration. Routes and DNS are set by the service.
    fn up(&mut self, config: &TunnelConfig) -> Result<()>;
    fn down(&mut self) -> Result<()>;
    /// Changes peers or keys without tearing the adapter down.
    fn set_config(&mut self, config: &TunnelConfig) -> Result<()>;
    fn stats(&self) -> Result<TunnelStats>;
    /// Adapter index (LUID on Windows, ifindex on Unix), for routes and firewall.
    fn interface_index(&self) -> Option<u64>;
    /// `Some` for an Ethernet (TAP) adapter: routes must go through a virtual gateway instead
    /// of being on-link, and the adapter's addresses may differ from the `.conf`.
    fn ethernet_link(&self) -> Option<EthernetLink> {
        None
    }
    /// Longest [`up`](Self::up) may take before the engine counts as stuck.
    fn up_limit(&self) -> Duration {
        Duration::from_secs(60)
    }
}

/// Addressing of an Ethernet (TAP) tunnel adapter. The TAP engine answers ARP and Neighbor
/// Discovery for the gateways, so the system sees an ordinary router on an Ethernet link.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EthernetLink {
    /// Addresses to put on the adapter: the `.conf` ones, widened where needed so the IPv4
    /// gateway is on-link (a `/32` becomes a `/24`).
    pub addresses: Vec<IpNet>,
    pub gateway_v4: Option<IpAddr>,
    /// Link-local (`fe80::1`), so it is on-link whatever the IPv6 prefix.
    pub gateway_v6: Option<IpAddr>,
}

/// IP packet device for the Userspace engine (and TAP, which translates internally).
pub trait Device: Send + Sync {
    /// Reads an IP packet into `buf` and returns its length.
    ///
    /// If nothing arrives it returns `Ok(0)` after a while, so the engine can check whether
    /// it has to stop: within a few hundred milliseconds, or up to a couple of seconds for a
    /// device that implements [`interrupt`](Self::interrupt).
    fn read_packet(&self, buf: &mut [u8]) -> Result<usize>;
    fn write_packet(&self, packet: &[u8]) -> Result<()>;
    fn mtu(&self) -> u16;
    /// Makes a `read_packet` that is waiting return `Ok(0)` now; called when the engine stops.
    /// Lets the device wait for packets with a long timeout, so an idle tunnel doesn't wake
    /// the CPU several times a second.
    fn interrupt(&self) {}
    /// Reads one or more packets into `batch` (cleared first); leaves it empty when
    /// [`read_packet`](Self::read_packet) would return `Ok(0)`. A device with segmentation
    /// offload (Linux TUN) hands over a whole TCP burst at once; the default reads one packet.
    fn read_packets(&self, batch: &mut PacketBatch) -> Result<()> {
        batch.clear();
        let room = usize::from(self.mtu()).max(1500) + 256;
        let n = self.read_packet(batch.spare(room))?;
        batch.commit(n);
        Ok(())
    }
}

/// Packets read together from a [`Device`], stored back to back in one reusable buffer.
#[derive(Debug, Default)]
pub struct PacketBatch {
    data: Vec<u8>,
    used: usize,
    ends: Vec<usize>,
}

impl PacketBatch {
    pub fn clear(&mut self) {
        self.used = 0;
        self.ends.clear();
    }

    pub fn len(&self) -> usize {
        self.ends.len()
    }

    pub fn is_empty(&self) -> bool {
        self.ends.is_empty()
    }

    /// Total length of the packets.
    pub fn bytes(&self) -> usize {
        self.used
    }

    /// Room for writing a packet of up to `len` bytes in place; keep it with [`commit`](Self::commit).
    pub fn spare(&mut self, len: usize) -> &mut [u8] {
        if self.data.len() < self.used + len {
            self.data.resize(self.used + len, 0);
        }
        &mut self.data[self.used..self.used + len]
    }

    /// Keeps the first `n` bytes written to [`spare`](Self::spare) as a packet (none if 0).
    pub fn commit(&mut self, n: usize) {
        if n > 0 {
            self.used += n;
            self.ends.push(self.used);
        }
    }

    /// Appends a copy of `packet`.
    pub fn push(&mut self, packet: &[u8]) {
        self.spare(packet.len()).copy_from_slice(packet);
        self.commit(packet.len());
    }

    pub fn iter(&self) -> impl Iterator<Item = &[u8]> {
        let starts = std::iter::once(0).chain(self.ends.iter().copied());
        starts
            .zip(self.ends.iter().copied())
            .map(|(a, b)| &self.data[a..b])
    }
}

#[cfg(test)]
mod tests {
    use super::PacketBatch;

    #[test]
    fn packet_batch_keeps_packets_in_order_and_reuses_its_buffer() {
        let mut b = PacketBatch::default();
        b.push(b"one");
        b.spare(100)[..3].copy_from_slice(b"two");
        b.commit(3);
        b.commit(0); // nothing read: no packet
        b.push(b"three");
        assert_eq!(b.iter().collect::<Vec<_>>(), [&b"one"[..], b"two", b"three"]);
        assert_eq!(b.len(), 3);
        b.clear();
        assert!(b.is_empty());
        b.push(b"x");
        assert_eq!(b.iter().collect::<Vec<_>>(), [&b"x"[..]]);
    }
}
