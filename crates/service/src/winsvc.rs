//! The Windows service: `oxiwg-service service` is what the Service Control Manager starts,
//! and [`install`]/[`uninstall`] register it (automatic start, LocalSystem); [`stop`] stops it
//! without removing it.

// `define_windows_service!` expands to the `extern "system"` entry point the SCM calls.
#![allow(unsafe_code)]

use std::ffi::{OsStr, OsString};
use std::path::Path;
use std::sync::mpsc::Sender;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use oxiwg_ipc::ServiceMode;
use oxiwg_ipc::transport::OWNER_OPTION;
use oxiwg_platform_win::OsPlatform;
use tracing::{error, info, warn};
use windows_service::service::{
    ServiceAccess, ServiceControl, ServiceControlAccept, ServiceErrorControl, ServiceExitCode, ServiceInfo,
    ServiceStartType, ServiceState, ServiceStatus, ServiceType,
};
use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};
use windows_service::{define_windows_service, service_dispatcher};

use crate::{folder, server};

pub const NAME: &str = "OxiWG";
const DISPLAY_NAME: &str = "OxiWG tunnel service";
const DESCRIPTION: &str = "Brings OxiWG WireGuard tunnels up and applies their routes, DNS and kill switch.";

define_windows_service!(ffi_service_main, service_main);

/// The user the registration names, for [`run`] (the SCM calls it with no context).
static OWNER: OnceLock<Option<String>> = OnceLock::new();

/// Hands this process to the Service Control Manager; returns when the service stops.
pub fn dispatch(owner: Option<String>) -> Result<(), String> {
    let _ = OWNER.set(owner);
    service_dispatcher::start(NAME, ffi_service_main).map_err(|e| format!("not started by the SCM: {e}"))
}

fn service_main(_args: Vec<OsString>) {
    if let Err(e) = run() {
        error!("{e}");
    }
}

fn status(state: ServiceState, exit: u32) -> ServiceStatus {
    ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: state,
        controls_accepted: if state == ServiceState::Running {
            ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN
        } else {
            ServiceControlAccept::empty()
        },
        exit_code: ServiceExitCode::Win32(exit),
        checkpoint: 0,
        wait_hint: Duration::from_secs(10),
        process_id: None,
    }
}

fn run() -> Result<(), String> {
    let stop: Arc<Mutex<Option<Sender<()>>>> = Arc::default();
    let s = stop.clone();
    let handle = service_control_handler::register(NAME, move |ctrl| match ctrl {
        ServiceControl::Stop | ServiceControl::Shutdown => {
            if let Some(tx) = s.lock().ok().and_then(|g| g.clone()) {
                let _ = tx.send(());
            }
            ServiceControlHandlerResult::NoError
        }
        ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
        _ => ServiceControlHandlerResult::NotImplemented,
    })
    .map_err(|e| format!("registering the control handler: {e}"))?;
    let set = |st: ServiceStatus| {
        let _ = handle.set_service_status(st);
    };

    set(status(ServiceState::Running, 0));
    let opts = server::Options {
        mode: ServiceMode::Service,
        owner: OWNER.get().cloned().flatten(),
    };
    let result = server::run(Box::new(OsPlatform), opts, |tx| {
        if let Ok(mut g) = stop.lock() {
            *g = Some(tx);
        }
    });
    set(status(ServiceState::Stopped, u32::from(result.is_err())));
    result
}

fn manager(access: ServiceManagerAccess) -> Result<ServiceManager, String> {
    ServiceManager::local_computer(None::<&str>, access).map_err(|e| format!("Service Control Manager: {e}"))
}

/// The SID after the owner option in a service's command line.
fn owner_in(command: &str) -> Option<String> {
    let mut words = command.split_whitespace();
    words.find(|w| *w == OWNER_OPTION)?;
    words.next().map(str::to_owned)
}

/// The command line of an existing registration.
fn registered_command() -> Option<String> {
    let svc = manager(ServiceManagerAccess::CONNECT)
        .ok()?
        .open_service(NAME, ServiceAccess::QUERY_CONFIG)
        .ok()?;
    let config = svc.query_config().ok()?;
    Some(config.executable_path.to_string_lossy().into_owned())
}

/// Refuses a folder where other users could replace the program, which would run as SYSTEM.
pub fn check(exe: &Path) -> Result<(), String> {
    if folder::is_protected(exe).map_err(|e| format!("checking who can change {}: {e}", exe.display()))? {
        return Ok(());
    }
    let dir = exe.parent().unwrap_or(exe).display();
    // An upgrade of one that already ran from here: refusing would only leave it stopped.
    if registered_command().is_some_and(|c| c.contains(&*exe.to_string_lossy())) {
        warn!("other users of this computer can change the programs in {dir}: move OxiWG to Program Files");
        return Ok(());
    }
    Err(format!(
        "other users of this computer can change the programs in {dir}, and the service runs with full rights: \
         use the setup program, or move OxiWG to a folder inside Program Files"
    ))
}

pub fn install(exe: &Path, owner: Option<String>) -> Result<(), String> {
    let mut launch_arguments: Vec<OsString> = vec!["service".into()];
    // The user an existing registration is for, so that an upgrade (the installer doesn't know
    // the user) keeps the service as private as it was.
    if let Some(sid) = owner.or_else(|| registered_command().as_deref().and_then(owner_in)) {
        launch_arguments.extend([OWNER_OPTION.into(), sid.into()]);
    }
    // Replace an older registration (e.g. one pointing to a previous install folder).
    uninstall()?;
    let m = manager(ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE)?;
    let info = ServiceInfo {
        name: NAME.into(),
        display_name: DISPLAY_NAME.into(),
        service_type: ServiceType::OWN_PROCESS,
        start_type: ServiceStartType::AutoStart,
        error_control: ServiceErrorControl::Normal,
        executable_path: exe.to_path_buf(),
        launch_arguments,
        dependencies: vec![],
        account_name: None, // LocalSystem
        account_password: None,
    };
    let svc = m
        .create_service(&info, ServiceAccess::CHANGE_CONFIG | ServiceAccess::START)
        .map_err(|e| format!("creating the service: {e}"))?;
    let _ = svc.set_description(DESCRIPTION);
    svc.start(&[] as &[&OsStr])
        .map_err(|e| format!("starting the service: {e}"))
}

/// Asks a running service to stop and waits (up to 20 s) until it has.
fn stop_and_wait(svc: &windows_service::service::Service) {
    if svc
        .query_status()
        .is_ok_and(|s| s.current_state != ServiceState::Stopped)
    {
        info!("stopping the service");
        let _ = svc.stop();
        let deadline = Instant::now() + Duration::from_secs(20);
        while svc
            .query_status()
            .is_ok_and(|s| s.current_state != ServiceState::Stopped)
            && Instant::now() < deadline
        {
            std::thread::sleep(Duration::from_millis(250));
        }
    }
}

/// Stops the installed service, if it is installed and running, and keeps its registration
/// (the installer does this before replacing the files).
pub fn stop() -> Result<(), String> {
    let m = manager(ServiceManagerAccess::CONNECT)?;
    if let Ok(svc) = m.open_service(NAME, ServiceAccess::QUERY_STATUS | ServiceAccess::STOP) {
        stop_and_wait(&svc);
    }
    Ok(())
}

pub fn uninstall() -> Result<(), String> {
    let m = manager(ServiceManagerAccess::CONNECT)?;
    let Ok(svc) = m.open_service(
        NAME,
        ServiceAccess::QUERY_STATUS | ServiceAccess::STOP | ServiceAccess::DELETE,
    ) else {
        return Ok(()); // not installed
    };
    stop_and_wait(&svc);
    svc.delete().map_err(|e| format!("deleting the service: {e}"))
}
