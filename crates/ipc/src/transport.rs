//! Local transport between the service and its clients: a named pipe on Windows and a Unix
//! socket on macOS and Linux. Access is limited by the OS:
//!
//! - Windows: SYSTEM, administrators and one user: who started the on-demand helper, or who
//!   installed the service from the app. A service installed by other means (the installer, by
//!   hand) lets in every interactively logged-on user.
//!   The client, in turn, only talks to a pipe that one of them created.
//! - Unix: root and the members of one group (`oxiwg`, else `sudo` or `wheel` on Linux;
//!   `admin` on macOS). Without any of those groups, only root. An on-demand helper instead
//!   gives the socket to the user who started it (see [`Listener::bind`]).
//!
//! The service still validates every request, because clients run unprivileged.

use std::io::{self, BufReader};

use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::{IpcError, PROTOCOL_VERSION, Request, Response};

#[cfg(unix)]
type Stream = std::os::unix::net::UnixStream;
#[cfg(windows)]
type Stream = std::fs::File;

/// Default endpoint, overridable with `OXIWG_SOCKET` (useful for tests and development).
pub fn default_endpoint() -> String {
    if let Ok(e) = std::env::var("OXIWG_SOCKET") {
        return e;
    }
    if cfg!(windows) {
        r"\\.\pipe\oxiwg".into()
    } else if cfg!(target_os = "macos") {
        "/var/run/oxiwg.sock".into()
    } else {
        "/run/oxiwg.sock".into()
    }
}

/// One connected client or server: requests and responses as frames (see the crate docs).
#[derive(Debug)]
pub struct Connection {
    reader: BufReader<Stream>,
    writer: Stream,
}

impl Connection {
    fn new(stream: Stream) -> io::Result<Self> {
        Ok(Connection {
            reader: BufReader::new(stream.try_clone()?),
            writer: stream,
        })
    }

    pub fn send<T: Serialize>(&mut self, msg: &T) -> Result<(), IpcError> {
        crate::send(&mut self.writer, msg)
    }

    pub fn recv<T: DeserializeOwned>(&mut self) -> Result<T, IpcError> {
        crate::recv(&mut self.reader)
    }

    /// Client side: sends a request and waits for its response.
    pub fn request(&mut self, req: &Request) -> Result<Response, IpcError> {
        tracing::trace!(req = ?req.redacted(), "ipc request");
        self.send(req)?;
        let resp: Response = self.recv()?;
        tracing::trace!(resp = ?resp.redacted(), "ipc response");
        Ok(resp)
    }
}

/// Connects to the service and checks that it speaks the same protocol version.
pub fn connect(endpoint: &str) -> Result<Connection, IpcError> {
    let mut conn = Connection::new(sys::connect(endpoint)?)?;
    match conn.request(&Request::Hello {
        version: PROTOCOL_VERSION,
    })? {
        Response::Hello { version } if version == PROTOCOL_VERSION => Ok(conn),
        Response::Hello { version } => Err(IpcError::Version(version)),
        Response::Error { message } => Err(IpcError::Service(message)),
        other => Err(IpcError::Service(format!("unexpected response: {other:?}"))),
    }
}

/// Server side. Dropping it removes the socket file on Unix.
#[derive(Debug)]
pub struct Listener(sys::Listener);

/// A user of this system, as [`Listener::bind`] takes it: a uid.
#[cfg(unix)]
pub type Owner = u32;
/// A user of this system, as [`Listener::bind`] takes it: a SID (`S-1-5-21-…`).
#[cfg(windows)]
pub type Owner = String;

/// `oxiwg-service`'s option that takes an [`Owner`].
pub const OWNER_OPTION: &str = if cfg!(windows) {
    "--owner-sid"
} else {
    "--owner-uid"
};

/// The user this process runs as.
pub fn current_user() -> std::io::Result<Owner> {
    sys::current_user()
}

/// What a client may do with the Windows pipe: read and write (`FILE_GENERIC_READ` and
/// `FILE_GENERIC_WRITE`), but not `FILE_CREATE_PIPE_INSTANCE`, which generic writing includes.
/// With it, a user could add an end of the pipe of their own and get what others send.
#[cfg(any(windows, test))]
const CLIENT_ACCESS: u32 = 0x0012_019b;

/// The Windows pipe's access list. Protected: full access for SYSTEM, administrators and who
/// runs the service (one of them, except in a developer's tests), and read/write for `owner` (a
/// SID) only, or for every interactive user without one.
#[cfg(any(windows, test))]
fn sddl(owner: Option<&str>) -> std::io::Result<String> {
    // The SID becomes part of the descriptor, so nothing else may slip in.
    let is_sid = |s: &str| {
        s.strip_prefix("S-1-").is_some_and(|r| {
            r.split('-')
                .all(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
        })
    };
    let user = match owner {
        None => "IU",
        Some(s) if is_sid(s) => s,
        Some(s) => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("invalid user SID: {s}"),
            ));
        }
    };
    Ok(format!(
        "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;OW)(A;;0x{CLIENT_ACCESS:x};;;{user})"
    ))
}

impl Listener {
    /// `owner`: the only user allowed to connect, besides root (Unix) or administrators and
    /// SYSTEM (Windows): the one who started an on-demand helper or, on Windows, installed the
    /// service from the app. `None` uses the group rule above on Unix, and lets every
    /// interactive user in on Windows.
    pub fn bind(endpoint: &str, owner: Option<Owner>) -> Result<Self, IpcError> {
        Ok(Listener(sys::Listener::bind(endpoint, owner)?))
    }

    /// Waits for the next client.
    pub fn accept(&mut self) -> Result<Connection, IpcError> {
        Ok(Connection::new(self.0.accept()?)?)
    }

    /// Group whose members may connect (Unix), for logging.
    pub fn access(&self) -> String {
        self.0.access()
    }
}

#[cfg(unix)]
#[allow(unsafe_code)]
mod sys {
    use std::ffi::CString;
    use std::io;
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::path::PathBuf;

    const GROUPS: &[&str] = if cfg!(target_os = "macos") {
        &["admin"]
    } else {
        &["oxiwg", "sudo", "wheel"]
    };

    pub fn current_user() -> io::Result<u32> {
        // SAFETY: getuid has no preconditions and can't fail.
        Ok(unsafe { libc::getuid() })
    }

    pub fn connect(endpoint: &str) -> io::Result<UnixStream> {
        UnixStream::connect(endpoint)
    }

    fn group_id(name: &str) -> Option<libc::gid_t> {
        let c = CString::new(name).ok()?;
        // SAFETY: valid C string; the returned record is only read before the next call.
        let gr = unsafe { libc::getgrnam(c.as_ptr()) };
        // SAFETY: non-null pointer returned by getgrnam.
        (!gr.is_null()).then(|| unsafe { (*gr).gr_gid })
    }

    #[derive(Debug)]
    pub struct Listener {
        inner: UnixListener,
        path: PathBuf,
        access: String,
    }

    impl Listener {
        pub fn bind(endpoint: &str, owner: Option<u32>) -> io::Result<Self> {
            let path = PathBuf::from(endpoint);
            if path.exists() {
                if UnixStream::connect(&path).is_ok() {
                    return Err(io::Error::new(
                        io::ErrorKind::AddrInUse,
                        format!("{endpoint}: the service is already running"),
                    ));
                }
                std::fs::remove_file(&path)?; // left over from a crash
            }
            let inner = UnixListener::bind(&path)?;
            let c = CString::new(endpoint).map_err(io::Error::other)?;
            if let Some(uid) = owner {
                // SAFETY: valid C string; gid -1 keeps the group.
                if unsafe { libc::chown(c.as_ptr(), uid, libc::gid_t::MAX) } != 0 {
                    return Err(io::Error::last_os_error());
                }
                std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
                return Ok(Listener {
                    inner,
                    path,
                    access: format!("user {uid} only"),
                });
            }
            let group = GROUPS.iter().copied().find_map(|g| group_id(g).map(|id| (g, id)));
            let mut access = "owner only".to_owned();
            let mut mode = 0o600;
            if let Some((name, gid)) = group {
                // SAFETY: valid C string; uid -1 keeps the owner.
                if unsafe { libc::chown(c.as_ptr(), libc::uid_t::MAX, gid) } == 0 {
                    mode = 0o660;
                    access = format!("owner and group `{name}`");
                }
            }
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode))?;
            Ok(Listener { inner, path, access })
        }

        pub fn accept(&mut self) -> io::Result<UnixStream> {
            self.inner.accept().map(|(s, _)| s)
        }

        pub fn access(&self) -> String {
            self.access.clone()
        }
    }

    impl Drop for Listener {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

#[cfg(windows)]
#[allow(unsafe_code)]
mod sys {
    use std::fs::File;
    use std::io;
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle, RawHandle};
    use std::ptr::{null, null_mut};

    use windows_sys::Win32::Foundation::{
        ERROR_ACCESS_DENIED, ERROR_PIPE_BUSY, ERROR_PIPE_CONNECTED, GetLastError, INVALID_HANDLE_VALUE,
        LocalFree,
    };
    use windows_sys::Win32::Security::Authorization::{
        ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, GetSecurityInfo,
        SDDL_REVISION_1, SE_KERNEL_OBJECT,
    };
    use windows_sys::Win32::Security::{
        GetTokenInformation, OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID, SECURITY_ATTRIBUTES,
        TOKEN_QUERY, TOKEN_USER, TokenUser,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FILE_FLAG_FIRST_PIPE_INSTANCE, OPEN_EXISTING, PIPE_ACCESS_DUPLEX,
        SECURITY_IDENTIFICATION, SECURITY_SQOS_PRESENT,
    };
    use windows_sys::Win32::System::Pipes::{
        ConnectNamedPipe, CreateNamedPipeW, PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE,
        PIPE_UNLIMITED_INSTANCES, PIPE_WAIT, WaitNamedPipeW,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(Some(0)).collect()
    }

    fn file(h: RawHandle) -> File {
        // SAFETY: `h` is a valid handle that we own from here on.
        File::from(unsafe { OwnedHandle::from_raw_handle(h) })
    }

    pub fn current_user() -> io::Result<String> {
        let mut token = null_mut();
        // SAFETY: valid out-pointer; the token is closed by its OwnedHandle.
        let token = unsafe {
            if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
                return Err(io::Error::last_os_error());
            }
            OwnedHandle::from_raw_handle(token)
        };
        // TOKEN_USER followed by its SID (68 bytes at most); u64s keep it aligned.
        let mut buf = [0u64; 32];
        let mut len = 0u32;
        // SAFETY: the buffer is writable for the size given and aligned for TOKEN_USER, and its
        // SID points into it.
        unsafe {
            if GetTokenInformation(
                token.as_raw_handle(),
                TokenUser,
                buf.as_mut_ptr().cast(),
                size_of_val(&buf) as u32,
                &mut len,
            ) == 0
            {
                return Err(io::Error::last_os_error());
            }
            let user = &*buf.as_ptr().cast::<TOKEN_USER>();
            sid_text(user.User.Sid)
        }
    }

    /// SAFETY: `sid` must be a valid SID.
    unsafe fn sid_text(sid: PSID) -> io::Result<String> {
        let mut text: *mut u16 = null_mut();
        // SAFETY: as the caller promises; the string is NUL-terminated, only read here, and
        // freed with LocalFree.
        unsafe {
            if ConvertSidToStringSidW(sid, &mut text) == 0 {
                return Err(io::Error::last_os_error());
            }
            let n = (0..).take_while(|&i| *text.add(i) != 0).count();
            let sid = String::from_utf16_lossy(std::slice::from_raw_parts(text, n));
            LocalFree(text.cast());
            Ok(sid)
        }
    }

    /// The SID of who created the pipe.
    fn pipe_owner(pipe: &File) -> io::Result<String> {
        let (mut sid, mut descriptor): (PSID, PSECURITY_DESCRIPTOR) = (null_mut(), null_mut());
        // SAFETY: open pipe; the SID points into the descriptor, freed after its last use.
        unsafe {
            let code = GetSecurityInfo(
                pipe.as_raw_handle(),
                SE_KERNEL_OBJECT,
                OWNER_SECURITY_INFORMATION,
                &mut sid,
                null_mut(),
                null_mut(),
                null_mut(),
                &mut descriptor,
            );
            if code != 0 {
                return Err(io::Error::from_raw_os_error(code as i32));
            }
            let text = sid_text(sid);
            LocalFree(descriptor);
            text
        }
    }

    /// Anyone may create a pipe with this name while the service isn't running, and would get
    /// the private keys of the tunnels being saved. The service's is owned by SYSTEM or, for an
    /// elevated helper, by the administrators; one of this same user is no danger to them.
    fn check_server(pipe: File) -> io::Result<File> {
        const TRUSTED: [&str; 2] = ["S-1-5-18", "S-1-5-32-544"];
        let owner = pipe_owner(&pipe)?;
        if TRUSTED.contains(&owner.as_str()) || owner == current_user()? {
            return Ok(pipe);
        }
        Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "another user of this computer is pretending to be OxiWG's service",
        ))
    }

    pub fn connect(endpoint: &str) -> io::Result<File> {
        let name = wide(endpoint);
        loop {
            // SAFETY: valid NUL-terminated name; no security attributes or template.
            let h = unsafe {
                CreateFileW(
                    name.as_ptr(),
                    super::CLIENT_ACCESS,
                    0,
                    null(),
                    OPEN_EXISTING,
                    // The other end can see who this is, but not act as this user.
                    SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION,
                    null_mut(),
                )
            };
            if h != INVALID_HANDLE_VALUE {
                return check_server(file(h));
            }
            let e = io::Error::last_os_error();
            match e.raw_os_error().map(|c| c as u32) {
                Some(ERROR_PIPE_BUSY) => {}
                Some(ERROR_ACCESS_DENIED) => {
                    return Err(io::Error::new(
                        e.kind(),
                        "OxiWG's service is running for another user of this computer",
                    ));
                }
                _ => return Err(e),
            }
            // All instances busy: wait for one to free up.
            // SAFETY: valid NUL-terminated name.
            if unsafe { WaitNamedPipeW(name.as_ptr(), 2000) } == 0 {
                return Err(io::Error::last_os_error());
            }
        }
    }

    #[derive(Debug)]
    pub struct Listener {
        name: Vec<u16>,
        sd: PSECURITY_DESCRIPTOR,
        /// Pipe instance created but not yet handed to a client. `bind` creates the first one,
        /// so a second service fails there, before it touches anything.
        pending: Option<File>,
        access: String,
    }

    // SAFETY: the security descriptor is only read, and freed once in Drop.
    unsafe impl Send for Listener {}

    impl Listener {
        pub fn bind(endpoint: &str, owner: Option<String>) -> io::Result<Self> {
            let mut sd: PSECURITY_DESCRIPTOR = null_mut();
            let sddl = wide(&super::sddl(owner.as_deref())?);
            // SAFETY: valid NUL-terminated SDDL; the descriptor is freed with LocalFree in Drop.
            if unsafe {
                ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    sddl.as_ptr(),
                    SDDL_REVISION_1,
                    &mut sd,
                    null_mut(),
                )
            } == 0
            {
                return Err(io::Error::last_os_error());
            }
            let mut listener = Listener {
                name: wide(endpoint),
                sd,
                pending: None,
                access: match owner {
                    // Without the SID: this goes to the log, and people share their reports.
                    Some(_) => "SYSTEM, administrators and one user".into(),
                    None => "SYSTEM, administrators and interactive users".into(),
                },
            };
            // The first instance fails if another process already owns the name.
            listener.pending = Some(listener.instance(true).map_err(|e| {
                if e.raw_os_error() == Some(ERROR_ACCESS_DENIED as i32) {
                    io::Error::new(
                        io::ErrorKind::AddrInUse,
                        format!("{endpoint}: the service is already running"),
                    )
                } else {
                    e
                }
            })?);
            Ok(listener)
        }

        fn instance(&self, first: bool) -> io::Result<File> {
            let sa = SECURITY_ATTRIBUTES {
                nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
                lpSecurityDescriptor: self.sd,
                bInheritHandle: 0,
            };
            let flags = PIPE_ACCESS_DUPLEX | if first { FILE_FLAG_FIRST_PIPE_INSTANCE } else { 0 };
            // SAFETY: valid name and security attributes for the duration of the call.
            let h = unsafe {
                CreateNamedPipeW(
                    self.name.as_ptr(),
                    flags,
                    PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                    PIPE_UNLIMITED_INSTANCES,
                    4096,
                    4096,
                    0,
                    &sa,
                )
            };
            if h == INVALID_HANDLE_VALUE {
                return Err(io::Error::last_os_error());
            }
            Ok(file(h))
        }

        pub fn accept(&mut self) -> io::Result<File> {
            let pipe = match self.pending.take() {
                Some(p) => p,
                None => self.instance(false)?,
            };
            let h = pipe.as_raw_handle();
            // SAFETY: valid pipe handle, synchronous call.
            if unsafe { ConnectNamedPipe(h, null_mut()) } == 0 {
                // SAFETY: plain call.
                if unsafe { GetLastError() } != ERROR_PIPE_CONNECTED {
                    return Err(io::Error::last_os_error());
                }
            }
            Ok(pipe)
        }

        pub fn access(&self) -> String {
            self.access.clone()
        }
    }

    impl Drop for Listener {
        fn drop(&mut self) {
            // SAFETY: allocated by ConvertStringSecurityDescriptorToSecurityDescriptorW.
            unsafe { LocalFree(self.sd) };
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pipe_access_is_for_the_owner_or_interactive_users() {
        assert_eq!(
            sddl(None).unwrap(),
            "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;OW)(A;;0x12019b;;;IU)"
        );
        assert_eq!(
            sddl(Some("S-1-5-21-1-2-3-1001")).unwrap(),
            "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;OW)(A;;0x12019b;;;S-1-5-21-1-2-3-1001)"
        );
        for bad in ["", "WD", "S-1-", "S-1-5-", "S-1-1-0)(A;;GA;;;WD"] {
            assert!(sddl(Some(bad)).is_err(), "{bad}");
        }
    }

    /// Answers one client until it leaves.
    fn answer(mut c: Connection) {
        while let Ok(req) = c.recv::<Request>() {
            let resp = match req {
                Request::Hello { .. } => Response::Hello {
                    version: PROTOCOL_VERSION,
                },
                _ => Response::Ok,
            };
            c.send(&resp).unwrap();
        }
    }

    #[test]
    #[cfg(unix)]
    fn hello_and_request_over_a_socket() {
        let path = std::env::temp_dir().join(format!("oxiwg-test-{}.sock", std::process::id()));
        let endpoint = path.to_string_lossy().into_owned();
        let mut listener = Listener::bind(&endpoint, None).unwrap();
        let server = std::thread::spawn(move || answer(listener.accept().unwrap()));
        let mut c = connect(&endpoint).unwrap();
        assert_eq!(c.request(&Request::Disconnect).unwrap(), Response::Ok);
        drop(c);
        server.join().unwrap();
        assert!(!path.exists(), "the socket file is removed with the listener");
    }

    #[test]
    #[cfg(windows)]
    fn several_clients_over_a_pipe() {
        let endpoint = format!(r"\\.\pipe\oxiwg-test-{}", std::process::id());
        let mut listener = Listener::bind(&endpoint, Some(current_user().unwrap())).unwrap();
        let server = std::thread::spawn(move || {
            for _ in 0..2 {
                answer(listener.accept().unwrap());
            }
        });
        for _ in 0..2 {
            // The second end of the pipe may not be there yet.
            let mut c = (0..50)
                .find_map(|_| {
                    std::thread::sleep(std::time::Duration::from_millis(20));
                    connect(&endpoint).ok()
                })
                .unwrap();
            assert_eq!(c.request(&Request::Disconnect).unwrap(), Response::Ok);
        }
        server.join().unwrap();
    }
}
