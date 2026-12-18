//! Official DLLs and the TAP-Windows6 installer, embedded in the executable (see `build.rs`).
//!
//! On first use they are extracted to `%ProgramFiles%\OxiWG\lib`, which inherits Program
//! Files' permissions (only administrators and SYSTEM can write), their SHA-256 is checked
//! and they are loaded by full path. An existing file with the right hash is reused.

use std::path::PathBuf;
use std::sync::OnceLock;
use std::{env, fs};

use oxiwg_platform::{PlatformError, Result};
use sha2::{Digest, Sha256};
use tracing::info;

mod hashes {
    include!(concat!(env!("OUT_DIR"), "/dll_hashes.rs"));
}

const WINTUN: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/wintun.dll"));
const WIREGUARD: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/wireguard.dll"));
const TAP_WINDOWS: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/tap-windows.exe"));

/// Version of the embedded TAP-Windows6 installer.
pub const TAP_WINDOWS_VERSION: &str = hashes::TAP_WINDOWS_VERSION;

fn hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes).iter().map(|b| format!("{b:02x}")).collect()
}

fn lib_dir() -> Result<PathBuf> {
    let base = env::var_os("ProgramFiles")
        .ok_or_else(|| PlatformError::Other("%ProgramFiles% is not set".into()))?;
    let dir = PathBuf::from(base).join("OxiWG").join("lib");
    fs::create_dir_all(&dir).map_err(|e| match e.kind() {
        std::io::ErrorKind::PermissionDenied => PlatformError::PermissionDenied,
        _ => e.into(),
    })?;
    Ok(dir)
}

fn extract(name: &str, bytes: &[u8], expected: &str) -> Result<PathBuf> {
    let path = lib_dir()?.join(name);
    let ok = |p: &PathBuf| fs::read(p).map(|b| hex(&b) == expected).unwrap_or(false);
    if !ok(&path) {
        // Write to a temp file and rename: if the file is in use by another process, the
        // rename fails and the existing one is kept (and rejected below if its hash doesn't match).
        let tmp = path.with_file_name(format!("{name}.new"));
        fs::write(&tmp, bytes)?;
        if fs::rename(&tmp, &path).is_err() {
            let _ = fs::remove_file(&tmp);
        }
    }
    if !ok(&path) {
        return Err(PlatformError::Other(format!(
            "{} does not match the embedded file",
            path.display()
        )));
    }
    info!(path = %path.display(), "embedded file ready");
    Ok(path)
}

/// Path of `wintun.dll`, extracted and verified.
pub fn wintun() -> Result<PathBuf> {
    static PATH: OnceLock<std::result::Result<PathBuf, String>> = OnceLock::new();
    PATH.get_or_init(|| extract("wintun.dll", WINTUN, hashes::WINTUN_SHA256).map_err(|e| e.to_string()))
        .clone()
        .map_err(PlatformError::Other)
}

/// Path of `wireguard.dll` (WireGuardNT), extracted and verified.
pub fn wireguard() -> Result<PathBuf> {
    static PATH: OnceLock<std::result::Result<PathBuf, String>> = OnceLock::new();
    PATH.get_or_init(|| {
        extract("wireguard.dll", WIREGUARD, hashes::WIREGUARD_SHA256).map_err(|e| e.to_string())
    })
    .clone()
    .map_err(PlatformError::Other)
}

/// Path of the TAP-Windows6 installer, extracted and verified. Not cached: it only runs when
/// the driver is missing, and the hash is checked again right before it runs.
pub fn tap_windows_installer() -> Result<PathBuf> {
    extract(
        &format!("tap-windows-{TAP_WINDOWS_VERSION}.exe"),
        TAP_WINDOWS,
        hashes::TAP_WINDOWS_SHA256,
    )
}
