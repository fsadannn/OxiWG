//! Diagnostics report ([`Request::Diagnostics`](oxiwg_ipc::Request::Diagnostics)): one
//! plain-text file with everything needed to look into a problem, so a test report is a single
//! attachment. It holds the service state and log and the output of read-only system commands;
//! tunnel keys never go into it (the status carries none, and no command prints them).

use std::fmt::Write as _;
use std::io::Read;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use oxiwg_daemon::Daemon;
use oxiwg_ipc::{Request, Response, ServiceMode};

/// A command that takes longer than this is killed; the report notes it.
const COMMAND_TIMEOUT: Duration = Duration::from_secs(20);

/// Last lines of the service log that go into the report.
const LOG_LINES: usize = 600;

/// Newest crash reports copied whole into the report; older ones are only listed.
const CRASHES_IN_FULL: usize = 3;

pub fn report(daemon: &Daemon, mode: ServiceMode, log: &Path) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "OxiWG diagnostics");
    let _ = writeln!(out, "version: {}", env!("CARGO_PKG_VERSION"));
    let _ = writeln!(out, "system: {} {}", std::env::consts::OS, std::env::consts::ARCH);
    let _ = writeln!(out, "service mode: {mode:?}");
    let _ = writeln!(out, "generated: {}", oxiwg_ipc::utc_now());

    section(&mut out, "Engines");
    let _ = writeln!(out, "{}", describe(daemon.handle(Request::Engines)));
    section(&mut out, "Tunnels");
    let _ = writeln!(out, "{}", describe(daemon.handle(Request::Status)));
    section(&mut out, "Network adapters");
    let _ = writeln!(out, "{}", describe(daemon.handle(Request::Interfaces)));

    for cmd in daemon.platform().diagnostic_commands() {
        section(&mut out, &cmd.join(" "));
        out.push_str(&run(cmd));
    }

    section(&mut out, &format!("Service log ({})", log.display()));
    out.push_str(&log_tail(log, LOG_LINES));

    let crashes = oxiwg_reports::crash::list(&crate::crash_dir());
    section(
        &mut out,
        &format!("Crash reports ({})", crate::crash_dir().display()),
    );
    if crashes.is_empty() {
        out.push_str("(none)\n");
    }
    for (i, c) in crashes.iter().enumerate() {
        if i < CRASHES_IN_FULL {
            let text = std::fs::read_to_string(&c.path).unwrap_or_else(|e| format!("{}: {e}\n", c.path));
            let _ = write!(out, "--- {} ---\n{text}\n", c.path);
        } else {
            let _ = writeln!(out, "{}  {}", c.path, c.message);
        }
    }
    out
}

fn section(out: &mut String, title: &str) {
    let _ = write!(out, "\n===== {title} =====\n");
}

fn describe(r: Response) -> String {
    oxiwg_ipc::readable_times(&match r {
        Response::Engines { available } => available
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(", "),
        Response::Interfaces { interfaces } => interfaces
            .iter()
            .map(|i| format!("{:>20}  {}  {}", i.index, i.name, i.description))
            .collect::<Vec<_>>()
            .join("\n"),
        Response::Status { tunnels } if tunnels.is_empty() => "(none)".into(),
        Response::Status { tunnels } => tunnels
            .iter()
            .map(|t| format!("{t:#?}"))
            .collect::<Vec<_>>()
            .join("\n"),
        Response::Error { message } => format!("error: {message}"),
        other => format!("{other:?}"),
    })
}

/// Runs one command and returns what it printed, or why it couldn't run.
fn run(cmd: &[&str]) -> String {
    let Some((program, args)) = cmd.split_first() else {
        return String::new();
    };
    let mut command = Command::new(program);
    command
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        // The service has no console; don't flash one for each command.
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        command.creation_flags(CREATE_NO_WINDOW);
    }
    let mut child = match command.spawn() {
        Ok(c) => c,
        Err(e) => return format!("(could not run: {e})\n"),
    };
    // Read both pipes on their own threads so a full pipe can't stall the command.
    let pipe = |r: Option<Box<dyn Read + Send>>| {
        std::thread::spawn(move || {
            let mut buf = Vec::new();
            if let Some(mut r) = r {
                let _ = r.read_to_end(&mut buf);
            }
            buf
        })
    };
    let stdout = pipe(child.stdout.take().map(|r| Box::new(r) as Box<dyn Read + Send>));
    let stderr = pipe(child.stderr.take().map(|r| Box::new(r) as Box<dyn Read + Send>));

    let start = Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Some(status),
            Ok(None) if start.elapsed() < COMMAND_TIMEOUT => std::thread::sleep(Duration::from_millis(50)),
            Ok(None) | Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                break None;
            }
        }
    };
    let mut out = String::from_utf8_lossy(&stdout.join().unwrap_or_default()).into_owned();
    let err = String::from_utf8_lossy(&stderr.join().unwrap_or_default()).into_owned();
    if !err.trim().is_empty() {
        out.push_str(&err);
    }
    if !out.ends_with('\n') && !out.is_empty() {
        out.push('\n');
    }
    match status {
        None => out.push_str(&format!("(killed after {}s)\n", COMMAND_TIMEOUT.as_secs())),
        Some(s) if !s.success() => out.push_str(&format!("({s})\n")),
        Some(_) => {}
    }
    out
}

/// The last `lines` lines of the log, or why it couldn't be read.
pub fn log_tail(path: &Path, lines: usize) -> String {
    match std::fs::read(path) {
        Ok(bytes) => {
            let text = String::from_utf8_lossy(&bytes);
            let all: Vec<&str> = text.lines().collect();
            let skip = all.len().saturating_sub(lines);
            let mut out = String::new();
            if skip > 0 {
                let _ = writeln!(out, "({skip} earlier lines left out)");
            }
            for l in &all[skip..] {
                out.push_str(l);
                out.push('\n');
            }
            out
        }
        Err(e) => format!(
            "(no log: {e}; the service only writes it when it runs as the helper or the system service)\n"
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn log_tail_keeps_the_last_lines() {
        let dir = std::env::temp_dir().join(format!("oxiwg-diag-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("log");
        std::fs::write(&path, "a\nb\nc\nd\n").unwrap();
        assert_eq!(log_tail(&path, 2), "(2 earlier lines left out)\nc\nd\n");
        assert_eq!(log_tail(&path, 10), "a\nb\nc\nd\n");
        assert!(log_tail(&dir.join("missing"), 2).starts_with("(no log"));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn run_reports_output_and_failures() {
        assert_eq!(run(&["echo", "hi"]), "hi\n");
        assert!(run(&["false"]).contains("exit status: 1"));
        assert!(run(&["/nonexistent-oxiwg"]).starts_with("(could not run"));
    }
}
