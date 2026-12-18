//! One tray app per user session.
//!
//! The first instance claims a per-session name; a second one only asks the first to show
//! its window and exits. `oxiwg-tray --quit` asks it to quit instead, which the Windows
//! installer uses before replacing the files. Windows: a named mutex in the session's
//! `Local\` namespace and two named events the first instance waits on. Unix: a socket in
//! the user's runtime folder, which is both the lock and the doorbell.

use std::time::{Duration, Instant};

/// What `claim` decided.
pub enum Instance {
    /// This is the only instance; keep running.
    First,
    /// Another instance was running and was asked to show its window.
    Other,
}

/// What another process asked the running instance to do.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Wake {
    /// Show the window (OxiWG was launched again).
    Show,
    /// Quit, as from the tray menu (`oxiwg-tray --quit`).
    Quit,
}

/// Claims the instance, or wakes the running one. When this is the first instance, a thread
/// turns later wake-ups into `on_wake` calls.
pub fn claim(on_wake: impl Fn(Wake) + Send + 'static) -> Instance {
    imp::claim(on_wake)
}

/// What `quit_running` found.
#[derive(Debug, PartialEq, Eq)]
pub enum QuitOutcome {
    /// An instance was running and has exited.
    Quit,
    /// No instance was running.
    NotRunning,
    /// An instance was asked to quit but is still running.
    StillRunning,
}

/// Asks the running instance, if any, to quit and waits up to `timeout` for it to exit.
pub fn quit_running(timeout: Duration) -> QuitOutcome {
    if !imp::send_quit() {
        return QuitOutcome::NotRunning;
    }
    let deadline = Instant::now() + timeout;
    while imp::running() {
        if Instant::now() > deadline {
            return QuitOutcome::StillRunning;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    QuitOutcome::Quit
}

#[cfg(windows)]
#[allow(unsafe_code)]
mod imp {
    use std::ptr::null;

    use windows_sys::Win32::Foundation::{CloseHandle, ERROR_ALREADY_EXISTS, GetLastError, WAIT_OBJECT_0};
    use windows_sys::Win32::System::Threading::{
        CreateEventW, CreateMutexW, EVENT_MODIFY_STATE, INFINITE, OpenEventW, OpenMutexW,
        SYNCHRONIZATION_SYNCHRONIZE, SetEvent, WaitForMultipleObjects,
    };

    use super::{Instance, Wake};

    const MUTEX: &str = r"Local\OxiWG-tray";
    const SHOW: &str = r"Local\OxiWG-tray-show";
    const QUIT: &str = r"Local\OxiWG-tray-quit";

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(Some(0)).collect()
    }

    /// Sets the running instance's named event; false when there is none.
    fn signal(name: &str) -> bool {
        let name = wide(name);
        // SAFETY: NUL-terminated name; the handle is closed right after use.
        unsafe {
            let event = OpenEventW(EVENT_MODIFY_STATE, 0, name.as_ptr());
            if event.is_null() {
                return false;
            }
            SetEvent(event);
            CloseHandle(event);
        }
        true
    }

    pub fn send_quit() -> bool {
        signal(QUIT)
    }

    /// Whether an instance still holds the mutex in this session.
    pub fn running() -> bool {
        let name = wide(MUTEX);
        // SAFETY: NUL-terminated name; the handle is closed right after the check.
        unsafe {
            let mutex = OpenMutexW(SYNCHRONIZATION_SYNCHRONIZE, 0, name.as_ptr());
            if mutex.is_null() {
                return false;
            }
            CloseHandle(mutex);
        }
        true
    }

    pub fn claim(on_wake: impl Fn(Wake) + Send + 'static) -> Instance {
        let name = wide(MUTEX);
        // SAFETY: NUL-terminated name. The handle is never closed: the mutex lives as long
        // as the process, and Windows drops it when the process ends.
        let mutex = unsafe { CreateMutexW(null(), 0, name.as_ptr()) };
        // SAFETY: plain call, right after CreateMutexW.
        let exists = unsafe { GetLastError() } == ERROR_ALREADY_EXISTS;
        if mutex.is_null() {
            // Can't tell: better two instances than none.
            return Instance::First;
        }
        if exists {
            signal(SHOW);
            return Instance::Other;
        }
        let (show, quit) = (wide(SHOW), wide(QUIT));
        // SAFETY: NUL-terminated names; auto-reset, initially clear; they live with the process.
        let events = unsafe {
            [
                CreateEventW(null(), 0, 0, show.as_ptr()),
                CreateEventW(null(), 0, 0, quit.as_ptr()),
            ]
        };
        if events.iter().all(|e| !e.is_null()) {
            let events = events.map(|e| e as usize);
            std::thread::Builder::new()
                .name("oxiwg-single".into())
                .spawn(move || {
                    let handles = events.map(|e| e as _);
                    loop {
                        // SAFETY: the event handles are never closed while the process runs.
                        let r = unsafe { WaitForMultipleObjects(2, handles.as_ptr(), 0, INFINITE) };
                        match r.wrapping_sub(WAIT_OBJECT_0) {
                            0 => on_wake(Wake::Show),
                            1 => on_wake(Wake::Quit),
                            _ => break,
                        }
                    }
                })
                .ok();
        }
        Instance::First
    }
}

#[cfg(unix)]
mod imp {
    use std::io::{Read, Write};
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::path::PathBuf;

    use super::{Instance, Wake};

    #[allow(unsafe_code)]
    fn uid() -> u32 {
        // SAFETY: getuid has no preconditions.
        unsafe { libc::getuid() }
    }

    /// `$XDG_RUNTIME_DIR` (Linux) or `$TMPDIR` (macOS) are per-user; `/tmp` gets the uid.
    fn path() -> PathBuf {
        for var in ["XDG_RUNTIME_DIR", "TMPDIR"] {
            if let Some(dir) = std::env::var_os(var).filter(|d| !d.is_empty()) {
                return PathBuf::from(dir).join("oxiwg-tray.sock");
            }
        }
        PathBuf::from(format!("/tmp/oxiwg-tray-{}.sock", uid()))
    }

    /// Writes `msg` to the running instance; false when none answers.
    fn send(msg: &[u8]) -> bool {
        UnixStream::connect(path())
            .and_then(|mut s| s.write_all(msg))
            .is_ok()
    }

    pub fn send_quit() -> bool {
        send(b"quit")
    }

    /// The listener goes away with the process (the socket file may stay behind).
    pub fn running() -> bool {
        UnixStream::connect(path()).is_ok()
    }

    pub fn claim(on_wake: impl Fn(Wake) + Send + 'static) -> Instance {
        let path = path();
        let listener = match UnixListener::bind(&path) {
            Ok(l) => l,
            Err(_) => {
                // Someone answers: another instance runs. Nobody: a stale socket left by a
                // crash, so take it over.
                if let Ok(mut s) = UnixStream::connect(&path) {
                    let _ = s.write_all(b"show");
                    return Instance::Other;
                }
                let _ = std::fs::remove_file(&path);
                match UnixListener::bind(&path) {
                    Ok(l) => l,
                    Err(_) => return Instance::First,
                }
            }
        };
        std::thread::Builder::new()
            .name("oxiwg-single".into())
            .spawn(move || {
                for mut s in listener.incoming().flatten() {
                    let mut buf = [0u8; 8];
                    let n = s.read(&mut buf).unwrap_or(0);
                    on_wake(if &buf[..n] == b"quit" {
                        Wake::Quit
                    } else {
                        Wake::Show
                    });
                }
            })
            .ok();
        Instance::First
    }

    #[cfg(test)]
    mod tests {
        use std::sync::mpsc;
        use std::time::Duration;

        use super::*;

        #[test]
        fn second_instance_wakes_the_first() {
            let dir = std::env::temp_dir().join(format!("oxiwg-single-{}", std::process::id()));
            std::fs::create_dir_all(&dir).unwrap();
            // SAFETY: test-only; no other test reads these variables.
            #[allow(unsafe_code)]
            unsafe {
                std::env::set_var("XDG_RUNTIME_DIR", &dir);
            }
            let (tx, rx) = mpsc::channel();
            assert!(matches!(claim(move |w| tx.send(w).unwrap()), Instance::First));
            assert!(matches!(
                claim(|_| panic!("second instance woken")),
                Instance::Other
            ));
            assert_eq!(rx.recv_timeout(Duration::from_secs(5)), Ok(Wake::Show));
            assert!(send_quit());
            assert_eq!(rx.recv_timeout(Duration::from_secs(5)), Ok(Wake::Quit));
            let _ = std::fs::remove_dir_all(&dir);
        }
    }
}
