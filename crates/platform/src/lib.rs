//! Contracts between the OxiWG service and each operating system.
//!
//! The service only talks to these traits. Each `oxiwg-platform-*` crate
//! implements them with its OS's APIs.

mod engine;
mod error;
#[cfg(unix)]
mod icmp;
mod system;
#[cfg(unix)]
pub mod waker;

pub use engine::{Device, Engine, EthernetLink, PacketBatch, PeerStats, TunnelBackend, TunnelStats};
pub use error::{PlatformError, Result};
#[cfg(unix)]
pub use icmp::ping as unix_ping;
#[cfg(unix)]
pub use system::unix_interfaces;
pub use system::{
    Dns, Firewall, FirewallPolicy, LOCAL_IPV6, NetInterface, Platform, Route, RouteEntry, Routes,
    SystemResolver,
};

pub mod stub;
