//! Usage-log build only (`usage-log` feature): logging set up with a copy of the service log
//! in the usage folder, the verbose mode's switch, and the requests that only this build
//! answers. See `oxiwg_reports::usage`.

use std::path::Path;
use std::sync::OnceLock;
use std::time::{Duration, SystemTime};

use oxiwg_daemon::Daemon;
use oxiwg_ipc::{Request, Response, ServiceMode};
use oxiwg_reports::usage;
use oxiwg_reports::zip::{ZipWriter, dos_time};
use tracing::{info, warn};
use tracing_subscriber::fmt::writer::BoxMakeWriter;
use tracing_subscriber::prelude::*;
use tracing_subscriber::{EnvFilter, fmt, reload};

/// Largest zip sent to a client, below the IPC frame limit; older log files are left out
/// beyond it.
const EXPORT_BUDGET: usize = 14 * 1024 * 1024;

/// How often the verbose mode's end is checked.
const VERBOSE_CHECK: Duration = Duration::from_secs(20);

/// Directives used outside verbose mode: OXIWG_LOG, else `info`.
static BASE: OnceLock<String> = OnceLock::new();
/// Swaps the log filter.
type SetFilter = Box<dyn Fn(EnvFilter) + Send + Sync>;
static SET_FILTER: OnceLock<SetFilter> = OnceLock::new();

fn base() -> &'static str {
    BASE.get_or_init(|| std::env::var("OXIWG_LOG").unwrap_or_else(|_| "info".to_owned()))
}

fn filter(verbose: bool) -> EnvFilter {
    let directives = if verbose {
        // Every OxiWG crate at trace; the rest as configured.
        format!("{},oxiwg=trace", base())
    } else {
        base().to_owned()
    };
    EnvFilter::try_new(&directives).unwrap_or_else(|_| EnvFilter::new("info"))
}

/// Like the normal build's logging (service log file or console), plus the usage folder's
/// copy and the warnings recorded as events. Opens the usage log first.
pub fn init_logging(to_file: bool) {
    let usage_dir = crate::data_root().join("usage");
    let opened = usage::init(usage_dir.clone());

    let (filter, handle) = reload::Layer::new(filter(usage::verbose_until().is_some()));
    let _ = SET_FILTER.set(Box::new(move |f| {
        let _ = handle.reload(f);
    }));

    let path = crate::log_file();
    let file = to_file
        .then(|| {
            if let Some(dir) = path.parent() {
                let _ = std::fs::create_dir_all(dir);
            }
            std::fs::File::create(&path).ok()
        })
        .flatten();
    let main = match file {
        Some(f) => fmt::layer()
            .with_ansi(false)
            .with_writer(BoxMakeWriter::new(std::sync::Mutex::new(f)))
            .boxed(),
        None => fmt::layer()
            .with_writer(BoxMakeWriter::new(std::io::stderr))
            .boxed(),
    };
    tracing_subscriber::registry()
        .with(filter)
        .with(main)
        .with(fmt::layer().with_ansi(false).with_writer(usage::ServiceLog))
        .with(usage::WarningsLayer)
        .init();

    match opened {
        Ok(()) => {
            info!(dir = %usage_dir.display(), enabled = usage::enabled(), "usage log (usage-log build)")
        }
        Err(e) => warn!(dir = %usage_dir.display(), error = %e, "could not open the usage log"),
    }
}

/// Applies the verbose mode now, then keeps checking for its end. Call once the service runs.
pub fn watch_verbose() {
    std::thread::spawn(|| {
        let mut on = None;
        loop {
            usage::clear_expired_verbose();
            let want = usage::verbose_until().is_some();
            if on != Some(want) {
                if let Some(set) = SET_FILTER.get() {
                    set(filter(want));
                }
                if on.is_some() {
                    info!(verbose = want, "log level changed");
                }
                on = Some(want);
            }
            std::thread::sleep(VERBOSE_CHECK);
        }
    });
}

/// Answers the requests only this build has; `None` for the others.
pub fn handle(req: &Request, daemon: &Daemon, mode: ServiceMode) -> Option<Response> {
    let result = match req {
        Request::UsageLog => Ok(()),
        Request::SetUsageLog { enabled } => {
            let was = usage::enabled();
            usage::set_enabled(*enabled).map_err(|e| e.to_string()).map(|()| {
                if *enabled && !was {
                    daemon.usage_resumed();
                }
            })
        }
        Request::SetVerbose { hours } => usage::set_verbose(*hours)
            .map(|until| {
                // Applied right away rather than at the next check.
                if let Some(set) = SET_FILTER.get() {
                    set(filter(until.is_some()));
                }
                info!(hours, "verbose mode set");
            })
            .map_err(|e| e.to_string()),
        Request::ExportUsageLog => {
            return Some(export(daemon, mode).unwrap_or_else(|message| Response::Error { message }));
        }
        _ => return None,
    };
    Some(match result {
        Ok(()) => Response::UsageLog { info: usage::info() },
        Err(message) => Response::Error { message },
    })
}

/// The zip: the diagnostics report, crash reports, history, the tunnels' configuration made
/// anonymous, then the usage files, newest first, while they fit in [`EXPORT_BUDGET`].
fn export(daemon: &Daemon, mode: ServiceMode) -> Result<Response, String> {
    let now = SystemTime::now();
    let t = dos_time(now);
    let mut zip = ZipWriter::new();
    oxiwg_reports::usage!("export");

    let mut readme = format!(
        "OxiWG usage log export\ngenerated: {}\nversion: {} (usage-log build)\n\n\
         usage/      usage events (JSON lines) and the service log, newest days included first\n\
         crashes/    crash reports of the service\n\
         tunnels/    each tunnel's .conf without keys, endpoint names hashed, public addresses cut\n\
         history.json, diagnostics.txt\n",
        oxiwg_ipc::utc_now(),
        env!("CARGO_PKG_VERSION"),
    );

    let report = crate::diag::report(daemon, mode, &crate::log_file());
    zip.add("diagnostics.txt", usage::scrub(&report).as_bytes(), t);

    let root = crate::data_root();
    if let Ok(h) = std::fs::read_to_string(root.join("history.json")) {
        zip.add("history.json", usage::scrub(&h).as_bytes(), t);
    }
    for c in oxiwg_reports::crash::list(&crate::crash_dir()) {
        let path = Path::new(&c.path);
        if let (Ok(text), Some(name)) = (std::fs::read_to_string(path), path.file_name()) {
            zip.add(
                &format!("crashes/{}", name.to_string_lossy()),
                usage::scrub(&text).as_bytes(),
                t,
            );
        }
    }
    for (name, conf) in daemon.stored_confs() {
        zip.add(
            &format!("tunnels/{}.conf", safe_name(&name)),
            usage::anonymize_conf(&conf).as_bytes(),
            t,
        );
    }

    let mut omitted = 0u32;
    let dir = usage::dir().map(Path::to_path_buf).unwrap_or_default();
    for (path, _, modified) in usage::log_files(&dir).into_iter().rev() {
        let Some(name) = path.file_name().map(|n| n.to_string_lossy().into_owned()) else {
            continue;
        };
        let Ok(data) = std::fs::read(&path) else { continue };
        let compressed = ZipWriter::compress(&data);
        if zip.len() + compressed.len() + 4096 > EXPORT_BUDGET {
            omitted += 1;
            continue;
        }
        zip.add_compressed(&format!("usage/{name}"), &data, &compressed, dos_time(modified));
    }
    if omitted > 0 {
        readme.push_str(&format!(
            "\n{omitted} older usage files did not fit and were left out; they are still in {}\n",
            dir.display()
        ));
    }
    zip.add("README.txt", readme.as_bytes(), t);
    info!(omitted, "usage log exported");
    Ok(Response::UsageExport {
        zip: zip.finish(),
        omitted,
    })
}

/// A tunnel name usable as a file name in the zip.
fn safe_name(name: &str) -> String {
    name.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect()
}
