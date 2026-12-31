//! What the OxiWG service does, independent of how it is started (console, Windows service,
//! launchd, systemd) and of the transport: stored tunnels ([`Store`]), the active session
//! and its health checks, and the answer to each IPC request ([`Daemon`]).

mod daemon;
mod dnscheck;
mod history;
mod latency;
#[cfg(windows)]
mod root;
mod secret;
mod store;
#[cfg(feature = "usage-log")]
mod usage;

pub use daemon::{Daemon, HEALTH_INTERVAL};
#[cfg(windows)]
pub use root::secure as secure_data_dir;
pub use store::{Store, StoreError, validate_name};
#[cfg(feature = "usage-log")]
pub use usage::USAGE_SUMMARY_INTERVAL;
