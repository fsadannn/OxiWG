//! OxiWG service. `run` serves the tray and the `oxiwg` CLI over IPC, either as an installed
//! system service or as a helper started on demand (`run --helper`); `install` and
//! `uninstall` register it with the system; `stop` stops it and any helper before an upgrade;
//! `check` and `up` work on a single `.conf` without the IPC loop, for testing.

mod diag;
#[cfg(windows)]
mod folder;
mod install;
mod server;
mod signals;
#[cfg(feature = "usage-log")]
mod usage;
#[cfg(windows)]
mod winsvc;

use std::process::ExitCode;

use oxiwg_config::TunnelConfig;
use std::sync::mpsc;
use std::time::Duration;

use oxiwg_ipc::ServiceMode;
use oxiwg_ipc::transport::{OWNER_OPTION, Owner};
use oxiwg_manager::{Health, SessionOptions, TunnelSession, backoff};
use oxiwg_platform::{Engine, Platform};
use tracing::{error, info, warn};

#[cfg(target_os = "linux")]
use oxiwg_platform_linux::OsPlatform;
#[cfg(target_os = "macos")]
use oxiwg_platform_mac::OsPlatform;
#[cfg(windows)]
use oxiwg_platform_win::OsPlatform;

/// Log file for the modes that have no console: the helper, the Windows service, and
/// `install`/`uninstall` when the tray runs them.
pub(crate) fn log_file() -> std::path::PathBuf {
    data_root().join("oxiwg-service.log")
}

/// The service's data folder: the tunnels folder's parent.
pub(crate) fn data_root() -> std::path::PathBuf {
    let tunnels = oxiwg_daemon::Store::default_dir();
    tunnels.parent().unwrap_or(&tunnels).to_path_buf()
}

/// Where this program's crash reports go.
pub(crate) fn crash_dir() -> std::path::PathBuf {
    data_root().join("crashes")
}

#[cfg(not(feature = "usage-log"))]
fn init_logging(to_file: bool) {
    // Level from the OXIWG_LOG variable (for example OXIWG_LOG=debug). Defaults to info.
    let filter = tracing_subscriber::EnvFilter::try_from_env("OXIWG_LOG")
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));
    let path = log_file();
    if to_file {
        if let Some(dir) = path.parent() {
            let _ = std::fs::create_dir_all(dir);
        }
        if let Ok(f) = diag::new_log(&path) {
            tracing_subscriber::fmt()
                .with_env_filter(filter)
                .with_ansi(false)
                .with_writer(std::sync::Mutex::new(f))
                .init();
            return;
        }
    }
    tracing_subscriber::fmt().with_env_filter(filter).init();
}

/// Parses `[--owner-uid <uid>]` (`--owner-sid <sid>` on Windows) and `[--start-helper]`.
fn parse_owner(args: &[&str]) -> Result<(Option<Owner>, bool), String> {
    let mut owner: Option<Owner> = None;
    let mut start_helper = false;
    let mut it = args.iter();
    while let Some(&a) = it.next() {
        match a {
            OWNER_OPTION => {
                let v = it
                    .next()
                    .ok_or_else(|| format!("{OWNER_OPTION} needs a user id"))?;
                owner = Some(v.parse().map_err(|_| format!("invalid user id: {v}"))?);
            }
            "--start-helper" => start_helper = true,
            other => return Err(format!("unknown option: {other}\nusage: {USAGE}")),
        }
    }
    Ok((owner, start_helper))
}

/// Who a helper started without the option serves: whoever asked `pkexec` for it, or the
/// user running it on Windows (the same one, unless another administrator's account was used).
fn helper_owner(given: Option<Owner>) -> Option<Owner> {
    #[cfg(unix)]
    let default = || std::env::var("PKEXEC_UID").ok().and_then(|v| v.parse().ok());
    #[cfg(windows)]
    let default = || oxiwg_ipc::transport::current_user().ok();
    given.or_else(default)
}

/// Runs the IPC loop until a stop signal (or, for a helper, until the tray lets it go).
fn serve(opts: server::Options) -> Result<(), String> {
    // Before any thread exists, so that every thread inherits the blocked signals (Unix).
    signals::block();
    server::run(Box::new(OsPlatform), opts, |stop| {
        std::thread::spawn(move || {
            signals::wait();
            let _ = stop.send(());
        });
    })
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let quiet = matches!(
        args.first(),
        Some(&"service" | &"install" | &"uninstall" | &"stop")
    ) || args.get(..2) == Some(&["run", "--helper"]);
    // Before anything is written there. Whoever only looks at a file (`check`) may not be an
    // administrator, and writes nothing. A folder chosen for development is left as it is.
    #[cfg(windows)]
    if !matches!(args.first(), None | Some(&"check"))
        && std::env::var_os("OXIWG_DATA_DIR").is_none()
        && let Err(e) = oxiwg_daemon::secure_data_dir(&data_root())
    {
        eprintln!("oxiwg-service: the data folder can't be used: {e}");
        return ExitCode::FAILURE;
    }
    oxiwg_reports::crash::install(crash_dir(), "oxiwg-service");
    // On Windows the elevated helper gets a hidden console of its own, so stderr looks like
    // a terminal nobody can see: those modes always log to the file there.
    let to_file = quiet && (cfg!(windows) || !std::io::IsTerminal::is_terminal(&std::io::stderr()));
    #[cfg(feature = "usage-log")]
    usage::init_logging(to_file);
    #[cfg(not(feature = "usage-log"))]
    init_logging(to_file);
    info!(
        version = env!("CARGO_PKG_VERSION"),
        protocol = oxiwg_ipc::PROTOCOL_VERSION,
        "OxiWG service"
    );

    let platform = OsPlatform;
    let engines: Vec<String> = platform.engines().iter().map(ToString::to_string).collect();
    info!(engines = %engines.join(", "), "available engines");

    let result = match args.as_slice() {
        // Validates a .conf.
        ["check", path] => load(path).map(|cfg| {
            info!(
                peers = cfg.peers.len(),
                full_tunnel = cfg.is_full_tunnel(),
                "valid configuration"
            );
        }),
        ["run"] => serve(server::Options {
            mode: ServiceMode::Service,
            owner: None,
        }),
        ["run", "--helper", rest @ ..] => parse_owner(rest).and_then(|(owner, _)| {
            serve(server::Options {
                mode: ServiceMode::Helper,
                owner: helper_owner(owner),
            })
        }),
        ["install", rest @ ..] => parse_owner(rest).and_then(|(owner, _)| install::install(owner)),
        ["stop"] => install::stop(),
        ["uninstall", rest @ ..] => parse_owner(rest).and_then(|(owner, start_helper)| {
            install::uninstall()?;
            if start_helper {
                install::spawn_helper(helper_owner(owner))?;
            }
            Ok(())
        }),
        #[cfg(windows)]
        ["service", rest @ ..] => parse_owner(rest).and_then(|(owner, _)| winsvc::dispatch(owner)),
        // Brings a tunnel up until Enter is pressed, without the IPC loop.
        ["up", path, rest @ ..] => {
            parse_up(rest).and_then(|(engine, opts)| up(&platform, path, engine, &opts))
        }
        [] => Ok(()),
        _ => Err(format!("usage: {USAGE}")),
    };
    if let Err(e) = result {
        error!("{e}");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

const USAGE: &str = "oxiwg-service run [--helper [--owner-uid <uid> | --owner-sid <sid>]]\n       \
                     oxiwg-service install [--owner-sid <sid>]\n       \
                     oxiwg-service uninstall [--start-helper [--owner-uid <uid> | --owner-sid <sid>]]\n       \
                     oxiwg-service stop\n       \
                     oxiwg-service check <file.conf>\n       \
                     oxiwg-service up <file.conf> [kernel|userspace|tap] [--kill-switch] [--dns-protection] \
                     [--allow-if <index>]... [--no-reconnect] [--allow-lan]";

/// How often the handshake is checked.
const HEALTH_INTERVAL: Duration = Duration::from_secs(30);

fn parse_up(args: &[&str]) -> Result<(Engine, SessionOptions), String> {
    let mut engine = Engine::Userspace;
    let mut opts = SessionOptions {
        reconnect: true,
        ..Default::default()
    };
    let mut it = args.iter();
    while let Some(&a) = it.next() {
        match a {
            "--kill-switch" => opts.kill_switch = true,
            "--dns-protection" => opts.dns_protection = true,
            "--no-reconnect" => opts.reconnect = false,
            "--allow-lan" => opts.allow_lan = true,
            "--allow-if" => {
                let v = it.next().ok_or("--allow-if needs an interface index")?;
                opts.allowed_interfaces
                    .push(v.parse().map_err(|_| format!("invalid index: {v}"))?);
            }
            other if !other.starts_with("--") => engine = other.parse()?,
            other => return Err(format!("unknown option: {other}\nusage: {USAGE}")),
        }
    }
    Ok((engine, opts))
}

fn load(path: &str) -> Result<TunnelConfig, String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?;
    text.parse().map_err(|e| format!("{path}: {e}"))
}

fn up(platform: &dyn Platform, path: &str, engine: Engine, opts: &SessionOptions) -> Result<(), String> {
    let config = load(path)?;
    let name = std::path::Path::new(path)
        .file_stem()
        .map_or("tunnel".into(), |s| s.to_string_lossy().into_owned());
    let mut session = TunnelSession::up(platform, &name, &config, engine, opts).map_err(|e| e.to_string())?;
    info!(
        kill_switch = opts.kill_switch,
        reconnect = opts.reconnect,
        "tunnel {name} up; press Enter to bring it down"
    );

    let (tx, enter) = mpsc::channel();
    std::thread::spawn(move || {
        let mut line = String::new();
        let _ = std::io::stdin().read_line(&mut line);
        let _ = tx.send(());
    });

    let mut attempt = 0;
    let mut wait = HEALTH_INTERVAL;
    while enter.recv_timeout(wait) == Err(mpsc::RecvTimeoutError::Timeout) {
        match session.check_health() {
            Ok(Health::Stale { .. }) if !opts.reconnect => warn!("no recent handshake"),
            Ok(_) => {
                attempt = 0;
                wait = HEALTH_INTERVAL;
            }
            Err(e) => {
                // Reconnect failed (e.g. no network): retry with increasing backoff.
                wait = backoff(attempt);
                attempt += 1;
                warn!(error = %e, retry_secs = wait.as_secs(), "could not reconnect");
                if let Err(e) = session.reconnect() {
                    warn!(error = %e, "retry failed");
                }
            }
        }
    }

    if let Ok(stats) = session.stats() {
        for p in &stats.peers {
            info!(peer = %p.public_key, rx = p.rx_bytes, tx = p.tx_bytes, "stats");
        }
    }
    session.down().map_err(|e| e.to_string())
}
