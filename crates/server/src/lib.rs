//! Manages the devices (peers) of a WireGuard server that runs with `wg-quick`.
//!
//! The server's `.conf` stays the only source of truth: this crate edits it in place, touching
//! only the lines of the device being changed, and applies the same change to the running
//! interface with `wg set`, so the other devices don't notice. Without this crate, `wg-quick`
//! keeps working with the same file.
//!
//! [`Admin`] is the entry point. Every change is first a [`Plan`], which can be shown, and then
//! [`Admin::commit`] saves a backup, writes the file and applies it.
//!
//! Only compiled on Linux; elsewhere the crate is empty.
#![cfg(target_os = "linux")]

mod addresses;
mod admin;
mod document;
mod error;
mod firewall;
mod history;
mod live;
mod settings;
mod store;
mod watcher;

pub use admin::{Admin, Applied, ClientConfig, Details, Device, Overview, Plan, Status};
pub use document::redact;
pub use error::{Error, Result};
pub use live::{Live, LivePeer, PeerSpec, Step, WgTools};
pub use settings::{EndpointHost, Isolation, Settings};
pub use store::{Backup, utc_date, utc_time};
