//! `oxiwg-service run`: serves clients (tray, `oxiwg` CLI) over IPC until it is told to stop,
//! then brings the active tunnel down.
//!
//! It runs in one of two modes:
//! - **Service** (installed Windows service, launchd daemon or systemd unit): runs until the
//!   system's service manager stops it.
//! - **Helper** (`run --helper`, started on demand by the tray with administrator rights):
//!   stops when the tray asks it to ([`Request::Shutdown`]) or when no client has been
//!   connected for [`HELPER_IDLE`], e.g. because the tray crashed.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{self, Sender};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use oxiwg_daemon::{Daemon, Store};
use oxiwg_ipc::transport::{Connection, Listener, Owner, default_endpoint};
use oxiwg_ipc::{IpcError, Request, Response, ServiceMode};
use oxiwg_platform::Platform;
use tracing::{debug, info, trace, warn};

/// How often the health check runs; the daemon itself decides when a check is due.
const TICK: Duration = Duration::from_secs(5);

/// A helper with no client for this long stops by itself.
pub const HELPER_IDLE: Duration = Duration::from_secs(60);

#[derive(Debug, Clone)]
pub struct Options {
    pub mode: ServiceMode,
    /// The only user allowed in: who started the helper or, on Windows, installed the service.
    pub owner: Option<Owner>,
}

/// Tracks connected clients, so an idle helper can tell when it was left alone.
#[derive(Debug)]
struct Clients {
    count: AtomicUsize,
    last_seen: Mutex<Instant>,
}

impl Clients {
    fn touch(&self) {
        *self.last_seen.lock().unwrap_or_else(|e| e.into_inner()) = Instant::now();
    }

    fn idle_for(&self) -> Option<Duration> {
        (self.count.load(Ordering::SeqCst) == 0)
            .then(|| self.last_seen.lock().unwrap_or_else(|e| e.into_inner()).elapsed())
    }
}

/// Counts a client out when its thread ends, however it ends.
struct Gone<'a>(&'a Clients);

impl Drop for Gone<'_> {
    fn drop(&mut self) {
        self.0.touch();
        self.0.count.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Runs until a stop request. `on_ready` receives the sender that stops the service, for
/// whatever outside event should do it (a signal, the Windows service manager).
pub fn run(
    platform: Box<dyn Platform>,
    opts: Options,
    on_ready: impl FnOnce(Sender<()>),
) -> Result<(), String> {
    let store = Store::open(Store::default_dir()).map_err(|e| format!("tunnel store: {e}"))?;
    let endpoint = default_endpoint();
    // Binding first makes this the only service: a second one stops here, before the cleanup
    // below could remove the kill switch of the one that is running.
    let mut listener = Listener::bind(&endpoint, opts.owner).map_err(|e| format!("{endpoint}: {e}"))?;
    // Leftovers from a crash (a kill switch above all) would otherwise keep the machine offline.
    if let Err(e) = platform.cleanup_stale() {
        warn!(error = %e, "could not clean up after a previous run");
    }
    info!(
        %endpoint,
        mode = ?opts.mode,
        access = %listener.access(),
        store = %store.dir().display(),
        "service listening"
    );
    let daemon = Arc::new(Daemon::new(platform, store));
    oxiwg_reports::usage!("service_start", {
        "version": env!("CARGO_PKG_VERSION"),
        "mode": format!("{:?}", opts.mode),
        "os": std::env::consts::OS,
        "arch": std::env::consts::ARCH,
        "engines": daemon.platform().engines().iter().map(ToString::to_string).collect::<Vec<_>>(),
    });
    #[cfg(feature = "usage-log")]
    {
        crate::usage::watch_verbose();
        let d = daemon.clone();
        std::thread::spawn(move || {
            loop {
                std::thread::sleep(oxiwg_daemon::USAGE_SUMMARY_INTERVAL);
                d.usage_summary();
            }
        });
    }
    let (stop, stopped) = mpsc::channel::<()>();
    on_ready(stop.clone());

    // Latency probe of the active tunnel, on its own thread so a slow ping never delays the
    // health checks.
    let d = daemon.clone();
    std::thread::spawn(move || {
        loop {
            // Once a second while it matters; otherwise only to notice that it does again.
            let wanted = d.latency_wanted(Instant::now());
            std::thread::sleep(Duration::from_secs(if wanted { 1 } else { 3 }));
            d.probe_latency(Instant::now());
        }
    });

    let d = daemon.clone();
    std::thread::spawn(move || {
        d.auto_connect();
        loop {
            std::thread::sleep(TICK);
            d.tick(Instant::now());
        }
    });

    let clients = Arc::new(Clients {
        count: AtomicUsize::new(0),
        last_seen: Mutex::new(Instant::now()),
    });
    if opts.mode == ServiceMode::Helper {
        let (c, stop) = (clients.clone(), stop.clone());
        std::thread::spawn(move || {
            loop {
                std::thread::sleep(TICK);
                if c.idle_for().is_some_and(|d| d >= HELPER_IDLE) {
                    info!("no client for a while; the helper stops");
                    let _ = stop.send(());
                    return;
                }
            }
        });
    }

    let d = daemon.clone();
    std::thread::spawn(move || {
        loop {
            match listener.accept() {
                Ok(conn) => {
                    let (d, c, stop) = (d.clone(), clients.clone(), stop.clone());
                    c.count.fetch_add(1, Ordering::SeqCst);
                    std::thread::spawn(move || {
                        // Also if it panics: a helper stops when nobody is left.
                        let _gone = Gone(&c);
                        serve(&d, conn, opts.mode, &stop);
                    });
                }
                Err(e) => {
                    warn!(error = %e, "accept failed");
                    std::thread::sleep(Duration::from_millis(200));
                }
            }
        }
    });

    let _ = stopped.recv();
    info!("stopping");
    daemon.shutdown();
    oxiwg_reports::usage!("service_stop");
    #[cfg(unix)]
    let _ = std::fs::remove_file(&endpoint);
    Ok(())
}

#[cfg(not(feature = "usage-log"))]
fn dispatch(daemon: &Daemon, req: Request, _mode: ServiceMode) -> Response {
    daemon.handle(req)
}

/// The usage-log build's own requests first.
#[cfg(feature = "usage-log")]
fn dispatch(daemon: &Daemon, req: Request, mode: ServiceMode) -> Response {
    crate::usage::handle(&req, daemon, mode).unwrap_or_else(|| daemon.handle(req))
}

fn serve(daemon: &Daemon, mut conn: Connection, mode: ServiceMode, stop: &Sender<()>) {
    debug!("client connected");
    let mut last_polled: Option<String> = None;
    loop {
        let mut quit = false;
        let req = conn.recv::<Request>();
        // The tray asks for Status and WaitChange all the time; their exchanges are logged
        // only when what they report changed (see `polled`), or the trace log is mostly them.
        let polling = matches!(&req, Ok(Request::Status | Request::WaitChange { .. }));
        if let Ok(r) = &req
            && !polling
        {
            debug!(req = %oxiwg_ipc::readable_times(&format!("{:?}", r.redacted())), "request");
        }
        let resp = match req {
            Ok(Request::Info) => Response::Info {
                mode,
                data_dir: crate::data_root().display().to_string(),
            },
            Ok(Request::CrashReports) => Response::CrashReports {
                reports: oxiwg_reports::crash::list(&crate::crash_dir()),
            },
            Ok(Request::Log { lines }) => Response::Log {
                text: crate::diag::log_tail(&crate::log_file(), lines.min(5000)),
            },
            Ok(Request::Diagnostics) => {
                info!("diagnostics report requested");
                Response::Diagnostics {
                    report: crate::diag::report(daemon, mode, &crate::log_file()),
                }
            }
            Ok(Request::Shutdown) if mode == ServiceMode::Helper => {
                info!("shutdown requested");
                quit = true;
                Response::Ok
            }
            Ok(Request::Shutdown) => Response::Error {
                message: "the installed OxiWG service is stopped by the system's service manager".into(),
            },
            Ok(req) => dispatch(daemon, req, mode),
            // A whole frame that doesn't decode gets an error; the connection stays usable.
            Err(IpcError::Decode(e)) => Response::Error {
                message: format!("invalid request: {e}"),
            },
            // A client from another build: tell it why, in this version's framing, and hang up.
            Err(e @ IpcError::Version(_)) => {
                debug!(error = %e, "client error");
                let _ = conn.send(&Response::Error {
                    message: e.to_string(),
                });
                break;
            }
            Err(IpcError::Closed) => break,
            Err(e) => {
                debug!(error = %e, "client error");
                break;
            }
        };
        if !polling {
            trace!(resp = %oxiwg_ipc::readable_times(&format!("{:?}", resp.redacted())), "response");
        } else if let Some(summary) = polled(&resp)
            && last_polled.as_ref() != Some(&summary)
        {
            trace!(tunnels = %summary, "status changed");
            last_polled = Some(summary);
        }
        let sent = conn.send(&resp);
        if quit {
            let _ = stop.send(());
        }
        if sent.is_err() {
            break;
        }
    }
    debug!("client disconnected");
}

/// What a `Status` answer says, without the numbers that change every second (traffic,
/// handshake, latency): each tunnel's state, engine, settings and error.
fn polled(resp: &Response) -> Option<String> {
    let Response::Status { tunnels } = resp else {
        return None;
    };
    Some(
        tunnels
            .iter()
            .map(|t| format!("{}={:?} {:?} error={:?}", t.name, t.state, t.settings, t.error))
            .collect::<Vec<_>>()
            .join("; "),
    )
}
