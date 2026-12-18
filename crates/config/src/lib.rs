//! Configuration model of a WireGuard tunnel and its `.conf` format.
//!
//! The format is `wg-quick`'s: `[Interface]` and `[Peer]` sections with
//! `Key = Value` pairs. Keys OxiWG doesn't interpret (for example `PostUp`) are
//! kept in `extra` so they aren't lost on export.

// OxiWG ships curve25519-dalek's `fiat` backend (field arithmetic generated and proven correct
// by fiat-crypto). It is a compiler flag, set in .cargo/config.toml, and Cargo drops that file's
// flags whenever RUSTFLAGS is set; fail the build instead of quietly using another backend.
#[cfg(not(curve25519_dalek_backend = "fiat"))]
compile_error!(
    "curve25519-dalek must use the fiat backend: add --cfg=curve25519_dalek_backend=\"fiat\" \
     to RUSTFLAGS (and RUSTDOCFLAGS for doctests; see .cargo/config.toml)"
);

mod error;
mod key;
mod model;
mod parse;
mod write;

pub use error::{ConfigError, ParseError};
pub use key::{Key, KeyError, PrivateKey};
pub use model::{DnsSetting, Endpoint, InterfaceConfig, PeerConfig, TunnelConfig};
