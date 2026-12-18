//! macOS: utun, pf, routing socket, SystemConfiguration and launchd.
//!
//! Only compiled on macOS, except `pf_rules`, `netstat` and `scutil`, which are plain text and are
//! built (and tested) everywhere.
// System calls (control socket, ioctl, poll) need `unsafe`; it stays in `utun.rs` and `net.rs`.
#![cfg_attr(target_os = "macos", allow(unsafe_code))]

pub mod netstat;
pub mod pf_rules;
pub mod scutil;

#[cfg(target_os = "macos")]
mod cmd;
#[cfg(target_os = "macos")]
mod firewall;
#[cfg(target_os = "macos")]
mod net;
#[cfg(target_os = "macos")]
mod platform;
#[cfg(target_os = "macos")]
mod utun;

#[cfg(target_os = "macos")]
pub use firewall::PfFirewall;
#[cfg(target_os = "macos")]
pub use platform::OsPlatform;
#[cfg(target_os = "macos")]
pub use utun::UtunDevice;
