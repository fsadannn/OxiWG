//! Ethernet layer for the TAP engine.
//!
//! Some software (the IPsec drivers of some corporate VPN clients) only works over an adapter that
//! looks like Ethernet: with a MAC address, ARP and a next hop. WireGuard carries bare IP
//! packets, so the TAP engine puts a virtual router between the two:
//!
//! - Frames from the adapter lose their Ethernet header and go into WireGuard as IP packets.
//! - Packets from WireGuard get a header (from the gateway's MAC to the adapter's MAC).
//! - ARP requests and IPv6 Neighbor Solicitations are answered with the gateway's MAC, for the
//!   gateway and for any other address that isn't the adapter's own (proxy ARP), so whatever
//!   the system routes into the adapter reaches the tunnel.
//!
//! [`EthernetDevice`] wraps a [`FrameDevice`] (TAP-Windows6, a Linux TAP) and is itself an IP
//! [`oxiwg_platform::Device`], so the WireGuard core is the same as for the Userspace engine.
//! Nothing here depends on the operating system.

mod addressing;
mod device;
mod frame;

pub use addressing::ethernet_link;
pub use device::{EthernetDevice, FrameDevice};
pub use frame::{GATEWAY_MAC, Mac};
