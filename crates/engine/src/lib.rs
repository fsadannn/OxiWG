//! Userspace WireGuard engine.
//!
//! Reads IP packets from a [`Device`], encrypts them with `boringtun` and sends them
//! over UDP to the peer chosen by its `AllowedIPs`; and the reverse for what arrives
//! over UDP. It's the same for Wintun, utun, `/dev/net/tun` and, later, TAP: only
//! the device changes.

mod allowed;
mod backend;
#[cfg(any(target_os = "linux", target_os = "android"))]
mod batch;
/// The kernel refuses `UDP_SEGMENT` sends with more segments than this.
const MAX_GSO_SEGMENTS: usize = 64;
mod engine;
#[cfg(feature = "parallel-crypto")]
mod parallel;
#[cfg(target_os = "linux")]
mod sockopt;

pub use allowed::AllowedIps;
pub use backend::{CreatedDevice, DeviceFactory, UserspaceBackend};
pub use engine::{EngineOptions, SocketHook, UserspaceEngine};
