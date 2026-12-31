//! Web panel of `oxiwg-server`.
//!
//! It runs only while someone uses it: `oxiwg-server panel` starts it in an SSH session, whose
//! tunnel is the only way in from outside. It listens on `127.0.0.1`, and since other programs
//! and users of the server can reach that too, everything under `/api` needs a key made for that
//! run. The page keeps the key in the browser tab and sends it as a header, so other sites open
//! in the same browser can't use it.
//!
//! Only compiled on Linux; elsewhere the crate is empty.
#![cfg(target_os = "linux")]

mod api;
mod http;
mod qr;

use std::fmt;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use oxiwg_server::Admin;

use http::{Request, Response};

/// Without use for this long, the panel closes: nobody should find it open later.
pub const IDLE: Duration = Duration::from_secs(30 * 60);
/// Connections at the same time. A browser opens about six.
const MAX_CONNECTIONS: usize = 32;
/// Pause after a wrong key.
const WRONG_KEY_DELAY: Duration = Duration::from_millis(500);

type Open = dyn Fn() -> oxiwg_server::Result<Admin> + Send + Sync;

pub struct Panel {
    listener: TcpListener,
    address: SocketAddr,
    shared: Arc<Shared>,
}

struct Shared {
    key: String,
    open: Box<Open>,
    /// Where the SSH session comes from, to warn before cutting it.
    ssh_client: Option<IpAddr>,
    started: Instant,
    /// Seconds after `started` of the last request with the key.
    last_use: AtomicU64,
    connections: AtomicUsize,
    closing: AtomicBool,
}

impl fmt::Debug for Panel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Panel")
            .field("address", &self.address)
            .finish_non_exhaustive()
    }
}

/// 100 random bits, in characters that are hard to mix up.
fn new_key() -> io::Result<String> {
    const ALPHABET: &[u8; 32] = b"abcdefghijkmnpqrstuvwxyz23456789";
    let random = oxiwg_config::Key::generate_preshared().map_err(|e| io::Error::other(e.to_string()))?;
    let chars = random.0.iter().take(20);
    Ok(chars.map(|b| char::from(ALPHABET[usize::from(b % 32)])).collect())
}

impl Panel {
    /// `open` gives the interface to manage. It is called for each request, so changes made
    /// elsewhere show up.
    pub fn bind(
        port: u16,
        open: impl Fn() -> oxiwg_server::Result<Admin> + Send + Sync + 'static,
        ssh_client: Option<IpAddr>,
    ) -> io::Result<Self> {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, port))?;
        Ok(Self {
            address: listener.local_addr()?,
            listener,
            shared: Arc::new(Shared {
                key: new_key()?,
                open: Box::new(open),
                ssh_client,
                started: Instant::now(),
                last_use: AtomicU64::new(0),
                connections: AtomicUsize::new(0),
                closing: AtomicBool::new(false),
            }),
        })
    }

    /// The key goes after `#`, which browsers don't send or keep in other sites' logs.
    pub fn url(&self) -> String {
        format!("http://localhost:{}/#{}", self.address.port(), self.shared.key)
    }

    /// Answers requests until nobody has used it for [`IDLE`].
    pub fn serve(self) {
        let (shared, address) = (self.shared.clone(), self.address);
        std::thread::spawn(move || {
            loop {
                let idle = shared.idle();
                if idle >= IDLE {
                    shared.closing.store(true, Ordering::Relaxed);
                    // Wakes `accept` up.
                    let _ = TcpStream::connect(address);
                    return;
                }
                std::thread::sleep(IDLE - idle);
            }
        });
        for stream in self.listener.incoming() {
            if self.shared.closing.load(Ordering::Relaxed) {
                return;
            }
            let Ok(stream) = stream else {
                // Out of file descriptors, for example: don't spin.
                std::thread::sleep(Duration::from_millis(100));
                continue;
            };
            let shared = self.shared.clone();
            if shared.connections.fetch_add(1, Ordering::Relaxed) >= MAX_CONNECTIONS {
                shared.connections.fetch_sub(1, Ordering::Relaxed);
                continue;
            }
            std::thread::spawn(move || {
                let _guard = Connected(&shared);
                http::answer(stream, |request| shared.respond(request));
            });
        }
    }
}

struct Connected<'a>(&'a Shared);

impl Drop for Connected<'_> {
    fn drop(&mut self) {
        self.0.connections.fetch_sub(1, Ordering::Relaxed);
    }
}

impl Shared {
    fn idle(&self) -> Duration {
        let last = Duration::from_secs(self.last_use.load(Ordering::Relaxed));
        self.started.elapsed().saturating_sub(last)
    }

    fn respond(&self, request: &Request) -> Response {
        // A site that points its own name to 127.0.0.1 would have it here.
        if !request.host.as_deref().is_some_and(is_local) {
            return Response::error(403, "open the panel as http://localhost");
        }
        let get = request.method == "GET";
        match request.path.as_str() {
            "/" if get => Response::asset("text/html; charset=utf-8", include_str!("../assets/index.html")),
            "/app.js" if get => {
                Response::asset("text/javascript; charset=utf-8", include_str!("../assets/app.js"))
            }
            "/style.css" if get => {
                Response::asset("text/css; charset=utf-8", include_str!("../assets/style.css"))
            }
            "/icon.svg" if get => {
                Response::asset("image/svg+xml", include_str!("../../../assets/icons/oxiwg.svg"))
            }
            path => {
                let Some(action) = path.strip_prefix("/api/") else {
                    return Response::error(404, "there is nothing here");
                };
                if !request.key.as_deref().is_some_and(|k| same(k, &self.key)) {
                    std::thread::sleep(WRONG_KEY_DELAY);
                    return Response::error(401, "wrong key");
                }
                self.last_use
                    .store(self.started.elapsed().as_secs(), Ordering::Relaxed);
                match (self.open)() {
                    Ok(admin) => {
                        api::respond(&admin, self.ssh_client, &request.method, action, &request.body)
                    }
                    Err(e) => Response::error(500, &e.to_string()),
                }
            }
        }
    }
}

/// `localhost`, `127.0.0.1` or `[::1]`, with any port: the tunnel may use another one.
fn is_local(host: &str) -> bool {
    let name = match host.rsplit_once(':') {
        Some((name, port)) if port.bytes().all(|b| b.is_ascii_digit()) => name,
        _ => host,
    };
    ["localhost", "127.0.0.1", "[::1]"]
        .iter()
        .any(|h| name.eq_ignore_ascii_case(h))
}

/// Compares without telling by the time it takes how much of the key was right.
fn same(a: &str, b: &str) -> bool {
    a.len() == b.len() && a.bytes().zip(b.bytes()).fold(0, |diff, (a, b)| diff | (a ^ b)) == 0
}

/// For `fuzz/`, which can't see the private modules.
#[cfg(fuzzing)]
#[doc(hidden)]
pub mod fuzzing {
    /// Reads a request as it comes from the network.
    pub fn request(data: &[u8]) {
        if let Ok(Some((request, head, _))) = crate::http::parse_head(data) {
            assert!(head <= data.len());
            let _ = request.host.as_deref().map(crate::is_local);
            // Whether it is the start of a longer request or all of it doesn't change what it says.
            let again = crate::http::parse_head(&data[..head]);
            assert!(matches!(again, Ok(Some((r, h, _))) if h == head && r.path == request.path));
        }
    }
}

#[cfg(test)]
mod tests;
