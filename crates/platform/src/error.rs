use thiserror::Error;

use crate::Engine;

#[derive(Debug, Error)]
pub enum PlatformError {
    #[error("the {0} engine is not available on this system")]
    EngineUnavailable(Engine),
    #[error("missing driver or library: {0}")]
    MissingDriver(String),
    /// Nothing leads to the VPN server: no Wi-Fi or cable yet.
    #[error("there is no network connection")]
    NoNetwork,
    #[error("administrator privileges are required")]
    PermissionDenied,
    #[error("not implemented yet: {0}")]
    NotImplemented(&'static str),
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error("{0}")]
    Other(String),
}

pub type Result<T, E = PlatformError> = std::result::Result<T, E>;
