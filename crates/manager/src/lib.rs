//! Orchestrates a complete tunnel on top of the `oxiwg-platform` traits.
//!
//! Bring-up order: engine → firewall → addresses → pinned server route → routes → DNS.
//! If a step fails, what was already applied is undone. Teardown runs in reverse order.

mod endpoints;
mod guarded;
mod health;
pub mod lan;
mod mtu;
mod plan;
mod session;
pub mod silence;

pub use health::{Health, HealthMonitor, HealthPolicy, backoff};
pub use plan::{NetPlan, plan};
pub use session::{DnsView, SessionOptions, TunnelSession};
