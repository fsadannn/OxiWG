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

    use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, WPARAM};
    use windows_sys::Win32::System::Console::SetConsoleCtrlHandler;
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        CreateWindowExW, DefWindowProcW, DispatchMessageW, GetMessageW, MSG, RegisterClassW, WM_ENDSESSION,
        WNDCLASSW, WS_OVERLAPPED,
    };

    /// How long Windows is kept waiting for the tunnel to come down when it shuts down; it
    /// allows about 5 s.
    const SHUTDOWN_GRACE: Duration = Duration::from_millis(4500);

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

    unsafe extern "system" fn window(hwnd: HWND, msg: u32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
        // `wparam` is 0 when another program cancelled the shutdown.
        if msg == WM_ENDSESSION && wparam != 0 {
            tracing::info!("Windows is shutting down or the user is signing out");
            let _ = channel().0.try_send(());
            // Windows may end the process as soon as this returns.
            std::thread::sleep(SHUTDOWN_GRACE);
            return 0;
        }
        // SAFETY: the arguments Windows passed.
        unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) }
    }

    /// A hidden window that hears about Windows shutting down: the console handler doesn't, as
    /// Windows skips it in programs that load user32.dll or gdi32.dll.
    fn watch_session_end() {
        std::thread::spawn(|| {
            let class: Vec<u16> = "OxiWGServiceSession\0".encode_utf16().collect();
            // SAFETY: plain-data structs and a NUL-terminated name that outlive the calls; the
            // window belongs to this thread, which pumps its messages.
            unsafe {
                let mut wc: WNDCLASSW = std::mem::zeroed();
                wc.lpfnWndProc = Some(window);
                wc.lpszClassName = class.as_ptr();
                RegisterClassW(&wc);
                let hwnd = CreateWindowExW(
                    0,
                    class.as_ptr(),
                    class.as_ptr(),
                    WS_OVERLAPPED,
                    0,
                    0,
                    0,
                    0,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    std::ptr::null(),
                );
                if hwnd.is_null() {
                    let error = std::io::Error::last_os_error();
                    tracing::warn!(%error, "can't tell when Windows shuts down");
                    return;
                }
                let mut msg: MSG = std::mem::zeroed();
                while GetMessageW(&mut msg, std::ptr::null_mut(), 0, 0) > 0 {
                    DispatchMessageW(&msg);
                }
            }
        });
    }

    pub fn block() {
        watch_session_end();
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
