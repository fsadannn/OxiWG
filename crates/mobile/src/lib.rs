//! A tunnel inside a phone app.
//!
//! On a phone there is no service with administrator rights: the system's VPN API creates the
//! TUN, with its addresses, routes and DNS, and hands over a file descriptor. This crate runs
//! the userspace engine on it, watches whether the server answers and rebuilds the engine when
//! the network changes. What only the app can do is behind [`Host`].
//!
//! Nothing here is specific to Android; `oxiwg-android` is its JNI layer. For iOS, the `utun`
//! descriptor would also need its 4-byte packet header handled in [`TunFd`].
#![cfg(unix)]

mod cpu;
mod log;
mod profile;
mod tun;
mod tunnel;

pub use cpu::ThreadCpu;
pub use log::{app_log, init_logging, read_log};
pub use profile::{DEFAULT_MTU, Peer, Profile};
pub use tun::TunFd;
pub use tunnel::{Host, State, Status, Tunnel};
