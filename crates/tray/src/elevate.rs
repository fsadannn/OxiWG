//! Running `oxiwg-service` with administrator rights: the on-demand helper, and installing or
//! removing the system service. Windows asks through UAC (`ShellExecuteExW` with `runas`),
//! Linux through PolicyKit (`pkexec`) and macOS through the standard administrator prompt
//! (`osascript … with administrator privileges`).
//!
//! These calls block until the user answers the prompt, so run them off the UI thread.

use std::path::PathBuf;

use oxiwg_ipc::transport::{OWNER_OPTION, current_user};

/// `oxiwg-service` next to this program.
pub fn service_exe() -> PathBuf {
    let name = format!("oxiwg-service{}", std::env::consts::EXE_SUFFIX);
    std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.join(&name)))
        .unwrap_or_else(|| name.into())
}

/// Tells the service which user may use it (this one).
fn owner_args() -> Result<Vec<String>, String> {
    let user = current_user().map_err(|e| format!("can't tell which user this is: {e}"))?;
    Ok(vec![OWNER_OPTION.into(), user.to_string()])
}

/// Starts the helper (`run --helper`) and returns once it is launched. The helper keeps
/// running in the background until the tray quits.
pub fn start_helper() -> Result<(), String> {
    let mut args = vec!["run".to_owned(), "--helper".to_owned()];
    args.extend(owner_args()?);
    sys::run(&args, false)
}

/// Installs the system service (stopping the helper), and waits until done.
pub fn install_service() -> Result<(), String> {
    let mut args = vec!["install".to_owned()];
    // Unix lets the group in instead (see `oxiwg_ipc::transport`).
    if cfg!(windows) {
        args.extend(owner_args()?);
    }
    sys::run(&args, true)
}

/// Removes the system service and starts a helper in its place, and waits until done.
pub fn uninstall_service() -> Result<(), String> {
    let mut args = vec!["uninstall".to_owned(), "--start-helper".to_owned()];
    args.extend(owner_args()?);
    sys::run(&args, true)
}

fn failed(code: impl std::fmt::Display) -> String {
    format!(
        "oxiwg-service failed (exit code {code}); details in its log, oxiwg-service.log, next to the tunnels folder"
    )
}

#[cfg(windows)]
#[allow(unsafe_code)]
mod sys {
    use std::mem::zeroed;

    use windows_sys::Win32::Foundation::{CloseHandle, ERROR_CANCELLED};
    use windows_sys::Win32::System::Threading::{GetExitCodeProcess, INFINITE, WaitForSingleObject};
    use windows_sys::Win32::UI::Shell::{
        SEE_MASK_NOASYNC, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW, ShellExecuteExW,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::SW_HIDE;

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(Some(0)).collect()
    }

    pub fn run(args: &[String], wait: bool) -> Result<(), String> {
        let verb = wide("runas");
        let file = wide(&super::service_exe().to_string_lossy());
        let params = wide(&args.join(" "));
        // SAFETY: plain-data struct; the strings outlive the call.
        let mut info: SHELLEXECUTEINFOW = unsafe { zeroed() };
        info.cbSize = size_of::<SHELLEXECUTEINFOW>() as u32;
        info.fMask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC;
        info.lpVerb = verb.as_ptr();
        info.lpFile = file.as_ptr();
        info.lpParameters = params.as_ptr();
        // The service is a console program: keep its window hidden.
        info.nShow = SW_HIDE;
        // SAFETY: `info` is fully initialized above.
        if unsafe { ShellExecuteExW(&mut info) } == 0 {
            let e = std::io::Error::last_os_error();
            return Err(if e.raw_os_error() == Some(ERROR_CANCELLED as i32) {
                "administrator rights were not granted".into()
            } else {
                format!("could not start oxiwg-service: {e}")
            });
        }
        if info.hProcess.is_null() {
            return Ok(());
        }
        let mut code = 0u32;
        // SAFETY: process handle returned by ShellExecuteExW, closed once below.
        unsafe {
            if wait {
                WaitForSingleObject(info.hProcess, INFINITE);
                GetExitCodeProcess(info.hProcess, &mut code);
            }
            CloseHandle(info.hProcess);
        }
        if code == 0 {
            Ok(())
        } else {
            Err(super::failed(code))
        }
    }
}

#[cfg(target_os = "linux")]
mod sys {
    use std::process::{Command, Stdio};

    fn explain(code: Option<i32>) -> String {
        match code {
            // pkexec: the dialog was dismissed, or the user isn't allowed.
            Some(126 | 127) => "administrator rights were not granted".into(),
            Some(c) => super::failed(c),
            None => super::failed("none"),
        }
    }

    pub fn run(args: &[String], wait: bool) -> Result<(), String> {
        let mut child = Command::new("pkexec")
            .arg(super::service_exe())
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| format!("pkexec: {e} (is PolicyKit installed?)"))?;
        if wait {
            let status = child.wait().map_err(|e| e.to_string())?;
            return if status.success() {
                Ok(())
            } else {
                Err(explain(status.code()))
            };
        }
        // pkexec stays as the helper's parent until the helper exits: watch it from a thread,
        // so a dismissed prompt still reaches the user.
        std::thread::spawn(move || {
            if let Ok(status) = child.wait()
                && matches!(status.code(), Some(126 | 127))
            {
                crate::post(crate::Message::Failed(explain(status.code())));
            }
        });
        Ok(())
    }
}

#[cfg(target_os = "macos")]
mod sys {
    use std::process::Command;

    /// Quotes for `sh`.
    fn sh_quote(s: &str) -> String {
        format!("'{}'", s.replace('\'', r"'\''"))
    }

    /// Quotes for an AppleScript string literal.
    fn as_quote(s: &str) -> String {
        format!("\"{}\"", s.replace('\\', r"\\").replace('"', "\\\""))
    }

    pub fn run(args: &[String], wait: bool) -> Result<(), String> {
        let mut cmd = std::iter::once(super::service_exe().to_string_lossy().into_owned())
            .chain(args.iter().cloned())
            .map(|a| sh_quote(&a))
            .collect::<Vec<_>>()
            .join(" ");
        if !wait {
            // Detach, so `do shell script` returns as soon as the helper is running.
            cmd.push_str(" >/dev/null 2>&1 &");
        }
        let script = format!("do shell script {} with administrator privileges", as_quote(&cmd));
        let out = Command::new("osascript")
            .args(["-e", &script])
            .output()
            .map_err(|e| format!("osascript: {e}"))?;
        if out.status.success() {
            return Ok(());
        }
        let err = String::from_utf8_lossy(&out.stderr);
        Err(if err.contains("-128") {
            "administrator rights were not granted".into()
        } else {
            format!("{} ({})", super::failed("non-zero"), err.trim())
        })
    }
}
