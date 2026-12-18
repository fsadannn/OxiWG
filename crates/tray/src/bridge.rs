//! Background thread that talks to the service, so the UI thread never blocks on IPC.
//!
//! It runs the UI's commands and, while the window is open, refreshes the status every
//! couple of seconds (live counters, graph, latency). With the window closed it doesn't poll:
//! a second thread waits on the service ([`Request::WaitChange`]) and asks for a refresh only
//! when something changed, so an idle tray barely wakes up. Results come back to the UI as
//! [`Message`]s through the same channel the tray menu uses.

use std::path::PathBuf;
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::time::Duration;

use oxiwg_ipc::transport::{Connection, connect, default_endpoint};
use oxiwg_ipc::{Request, Response};

use crate::{Message, post};

pub const REFRESH: Duration = Duration::from_secs(2);

/// Commands from the UI.
#[derive(Debug, Clone)]
pub enum Command {
    Send(Request),
    Refresh,
    /// The window opened (`true`: poll every [`REFRESH`]) or closed.
    Window(bool),
}

pub fn spawn() -> Sender<Command> {
    let (tx, rx) = mpsc::channel();
    std::thread::Builder::new()
        .name("oxiwg-ipc".into())
        .spawn(move || run(&rx))
        .expect("spawn the IPC thread");
    let watch_tx = tx.clone();
    std::thread::Builder::new()
        .name("oxiwg-watch".into())
        .spawn(move || watch(&watch_tx))
        .expect("spawn the watch thread");
    tx
}

/// Waits for changes on its own connection (a waiting request blocks it) and turns each
/// into a [`Command::Refresh`]. If the service goes away it asks for a refresh too, so the UI
/// learns it, then retries with a growing pause.
fn watch(tx: &Sender<Command>) {
    let endpoint = default_endpoint();
    let mut pause = Duration::from_secs(1);
    loop {
        if let Ok(mut c) = connect(&endpoint) {
            pause = Duration::from_secs(1);
            let mut seen = 0;
            while let Ok(Response::Changed { generation }) = c.request(&Request::WaitChange { seen }) {
                if generation != seen {
                    seen = generation;
                    if tx.send(Command::Refresh).is_err() {
                        return;
                    }
                }
            }
        }
        if tx.send(Command::Refresh).is_err() {
            return;
        }
        std::thread::sleep(pause);
        pause = (pause * 2).min(Duration::from_secs(30));
    }
}

fn run(rx: &Receiver<Command>) {
    let endpoint = default_endpoint();
    let mut conn: Option<Connection> = None;
    let mut engines_sent = false;
    let mut polling = false;
    loop {
        let cmd = if polling {
            match rx.recv_timeout(REFRESH) {
                Ok(c) => Some(c),
                Err(RecvTimeoutError::Timeout) => None,
                Err(RecvTimeoutError::Disconnected) => return,
            }
        } else {
            match rx.recv() {
                Ok(c) => Some(c),
                Err(_) => return,
            }
        };
        if let Some(Command::Window(open)) = cmd {
            polling = open;
        }
        if conn.is_none() {
            match connect(&endpoint) {
                Ok(c) => conn = Some(c),
                Err(e) => {
                    post(Message::ServiceDown(format!("{endpoint}: {e}")));
                    engines_sent = false;
                    continue;
                }
            }
        }
        let c = conn.as_mut().expect("connected above");
        let result = (|| {
            if !engines_sent {
                if let Response::Engines { available } = c.request(&Request::Engines)? {
                    post(Message::Engines(available));
                }
                if let Response::Info { mode, data_dir } = c.request(&Request::Info)? {
                    post(Message::Mode(mode, PathBuf::from(data_dir)));
                }
                // Crash reports of the service, shown once in the window.
                if let Response::CrashReports { reports } = c.request(&Request::CrashReports)? {
                    post(Message::CrashReports(reports));
                }
                engines_sent = true;
            }
            if let Some(Command::Send(req)) = cmd {
                match c.request(&req)? {
                    Response::Error { message } => post(Message::Failed(message)),
                    Response::Interfaces { interfaces } => post(Message::Interfaces(interfaces)),
                    Response::Log { text } => post(Message::Log(text)),
                    Response::History { entries } => post(Message::History(entries)),
                    Response::Routes { routes } => post(Message::Routes(routes)),
                    Response::DnsCheck { check } => post(Message::DnsCheck(check)),
                    Response::Config { conf } => post(Message::ConfigLoaded(conf)),
                    Response::Diagnostics { report } => post(Message::DiagnosticsSaved(save_report(&report))),
                    #[cfg(feature = "usage-log")]
                    Response::UsageLog { info } => post(Message::UsageLog(info)),
                    #[cfg(feature = "usage-log")]
                    Response::UsageExport { zip, omitted } => post(Message::UsageExported(
                        save_file(
                            &format!("oxiwg-usage-{}.zip", oxiwg_ipc::utc_now().compact()),
                            &zip,
                        )
                        .map(|p| (p, omitted)),
                    )),
                    _ => {}
                }
            }
            if let Response::Status { tunnels } = c.request(&Request::Status)? {
                post(Message::Status(tunnels));
            }
            Ok::<_, oxiwg_ipc::IpcError>(())
        })();
        if let Err(e) = result {
            // The service went away (or restarted): reconnect on the next round.
            conn = None;
            engines_sent = false;
            post(Message::ServiceDown(e.to_string()));
        }
    }
}

/// Writes a diagnostics report to the desktop, named after the current UTC time.
fn save_report(report: &str) -> Result<PathBuf, String> {
    save_file(
        &format!("oxiwg-diagnostics-{}.txt", oxiwg_ipc::utc_now().compact()),
        report.as_bytes(),
    )
}

/// Writes a file to the desktop, or the home folder when there is none.
fn save_file(name: &str, data: &[u8]) -> Result<PathBuf, String> {
    let home = std::env::var_os(if cfg!(windows) { "USERPROFILE" } else { "HOME" })
        .map(PathBuf::from)
        .ok_or("cannot find the home folder")?;
    let desktop = home.join("Desktop");
    let dir = if desktop.is_dir() { desktop } else { home };
    let path = dir.join(name);
    std::fs::write(&path, data).map_err(|e| format!("{}: {e}", path.display()))?;
    Ok(path)
}
