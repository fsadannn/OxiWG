//! Runs system tools (`ip`, `resolvectl`, `nft`) and turns their failures into clear errors.

use std::io::ErrorKind;
use std::process::Command;

use oxiwg_platform::{PlatformError, Result};
use tracing::debug;

pub fn run(program: &str, args: &[&str]) -> Result<String> {
    debug!(%program, ?args, "running");
    let out = Command::new(program)
        .args(args)
        .output()
        .map_err(|e| match e.kind() {
            ErrorKind::NotFound => PlatformError::MissingDriver(format!("`{program}` not found")),
            _ => e.into(),
        })?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        let msg = stderr.trim();
        if msg.contains("Operation not permitted") || msg.contains("Permission denied") {
            return Err(PlatformError::PermissionDenied);
        }
        return Err(PlatformError::Other(format!(
            "{program} {}: {msg}",
            args.join(" ")
        )));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// Like [`run`], passing `input` on standard input.
pub fn run_stdin(program: &str, args: &[&str], input: &str) -> Result<String> {
    use std::io::Write;
    use std::process::Stdio;
    debug!(%program, ?args, "running with input");
    let mut child = Command::new(program)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| match e.kind() {
            ErrorKind::NotFound => PlatformError::MissingDriver(format!("`{program}` not found")),
            _ => e.into(),
        })?;
    child.stdin.take().expect("stdin").write_all(input.as_bytes())?;
    let out = child.wait_with_output()?;
    if !out.status.success() {
        let msg = String::from_utf8_lossy(&out.stderr);
        if msg.contains("Operation not permitted") {
            return Err(PlatformError::PermissionDenied);
        }
        return Err(PlatformError::Other(format!("{program}: {}", msg.trim())));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}
