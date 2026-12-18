//! Runs system tools (`ifconfig`, `route`, `networksetup`, `pfctl`) and turns their failures into clear errors.

use std::io::{ErrorKind, Write};
use std::process::{Command, Output, Stdio};

use oxiwg_platform::{PlatformError, Result};
use tracing::debug;

fn spawn_error(program: &str, e: std::io::Error) -> PlatformError {
    match e.kind() {
        ErrorKind::NotFound => PlatformError::MissingDriver(format!("`{program}` not found")),
        _ => e.into(),
    }
}

/// Returns `(stdout, stderr)` of a successful run.
fn check(program: &str, args: &[&str], out: Output) -> Result<(String, String)> {
    let stderr = String::from_utf8_lossy(&out.stderr);
    if !out.status.success() {
        let msg = stderr.trim();
        if msg.contains("Operation not permitted") || msg.contains("Permission denied") {
            return Err(PlatformError::PermissionDenied);
        }
        return Err(PlatformError::Other(format!(
            "{program} {}: {msg}",
            args.join(" ")
        )));
    }
    Ok((
        String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr.into_owned(),
    ))
}

fn run_output(program: &str, args: &[&str]) -> Result<(String, String)> {
    debug!(%program, ?args, "running");
    let out = Command::new(program)
        .args(args)
        .output()
        .map_err(|e| spawn_error(program, e))?;
    check(program, args, out)
}

/// Like [`run`], returning stdout followed by stderr: `pfctl` prints its results on stderr.
pub fn run_all(program: &str, args: &[&str]) -> Result<String> {
    run_output(program, args).map(|(out, err)| out + &err)
}

pub fn run(program: &str, args: &[&str]) -> Result<String> {
    run_output(program, args).map(|(out, _)| out)
}

/// Like [`run`], passing `input` on standard input.
pub fn run_stdin(program: &str, args: &[&str], input: &str) -> Result<String> {
    debug!(%program, ?args, "running with input");
    let mut child = Command::new(program)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| spawn_error(program, e))?;
    child.stdin.take().expect("stdin").write_all(input.as_bytes())?;
    let out = child.wait_with_output()?;
    check(program, args, out).map(|(out, _)| out)
}
