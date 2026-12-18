//! Waiting for a stop request: SIGINT/SIGTERM/SIGHUP on Unix, Ctrl+C or console close on Windows.

#[cfg(unix)]
#[allow(unsafe_code)]
mod imp {
    fn set() -> libc::sigset_t {
        // SAFETY: sigset_t is plain data, initialized by sigemptyset before use.
        let mut set = unsafe { std::mem::zeroed() };
        // SAFETY: valid pointer to a local sigset_t.
        unsafe {
            libc::sigemptyset(&mut set);
            libc::sigaddset(&mut set, libc::SIGINT);
            libc::sigaddset(&mut set, libc::SIGTERM);
            libc::sigaddset(&mut set, libc::SIGHUP);
        }
        set
    }

    /// Blocks the stop signals in this thread and in every thread spawned afterwards, so that
    /// only [`wait`] receives them.
    pub fn block() {
        let set = set();
        // SAFETY: valid signal set; the old mask isn't needed.
        unsafe { libc::pthread_sigmask(libc::SIG_BLOCK, &set, std::ptr::null_mut()) };
    }

    pub fn wait() {
        let set = set();
        let mut sig = 0;
        // SAFETY: valid signal set and output pointer.
        unsafe { libc::sigwait(&set, &mut sig) };
        tracing::info!(signal = sig, "stop signal");
    }
}

#[cfg(windows)]
#[allow(unsafe_code)]
mod imp {
    use std::sync::mpsc::{Receiver, SyncSender, sync_channel};
    use std::sync::{Mutex, OnceLock};
    use std::time::Duration;

    use windows_sys::Win32::System::Console::SetConsoleCtrlHandler;

    static STOP: OnceLock<(SyncSender<()>, Mutex<Receiver<()>>)> = OnceLock::new();

    fn channel() -> &'static (SyncSender<()>, Mutex<Receiver<()>>) {
        STOP.get_or_init(|| {
            let (tx, rx) = sync_channel(1);
            (tx, Mutex::new(rx))
        })
    }

    unsafe extern "system" fn handler(_ctrl: u32) -> i32 {
        let _ = channel().0.try_send(());
        // On console close or shutdown Windows ends the process when the handler returns:
        // give the main thread time to bring the tunnel down.
        std::thread::sleep(Duration::from_secs(5));
        1
    }

    pub fn block() {
        channel();
        // SAFETY: `handler` is a valid handler for the whole life of the process.
        unsafe { SetConsoleCtrlHandler(Some(handler), 1) };
    }

    pub fn wait() {
        let _ = channel().1.lock().map(|rx| rx.recv());
        tracing::info!("stop requested");
    }
}

pub use imp::{block, wait};
