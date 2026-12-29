//! Messages between the service and the tray.
//!
//! Format: binary frames, one request and one response at a time. Each frame is
//!
//! ```text
//! | length: u32 LE | version: u16 LE | payload: postcard |
//! ```
//!
//! where `length` counts the version and the payload, and is at most [`MAX_FRAME`]. The
//! payload is the message encoded with [postcard](https://docs.rs/postcard) (serde, compact,
//! not self-describing: both ends must be the same [`PROTOCOL_VERSION`], which every frame
//! carries). [`transport`] carries frames over a named pipe on Windows and a Unix socket on
//! macOS and Linux; [`send`] and [`recv`] work over any `Read`/`Write`.
//!
//! For debugging, the service logs every decoded request at `debug` level and every response
//! at `trace` (`OXIWG_LOG=trace`), with `.conf` text (private keys) left out; see
//! [`Request::redacted`].

pub mod transport;

use std::io::{Read, Write};

use oxiwg_platform::{Engine, NetInterface, TunnelStats};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Protocol version, in every frame. Any change to a message type (a field, a variant, their
/// order) must bump it: postcard encodes by position, not by name.
/// Builds with the `usage-log` feature speak their own version (high bit set): their messages
/// have extra variants, so a tray and a service from different kinds of build refuse each
/// other with a clear error instead of misreading frames.
pub const PROTOCOL_VERSION: u16 = if cfg!(feature = "usage-log") {
    0x8000 | BASE_VERSION
} else {
    BASE_VERSION
};

/// Version of the messages every build has.
const BASE_VERSION: u16 = 9;

/// Largest frame accepted, length field excluded. A diagnostics report is the biggest
/// message, well under this.
pub const MAX_FRAME: usize = 16 * 1024 * 1024;

/// Name of the named pipe on Windows and of the socket on Unix.
pub const ENDPOINT_NAME: &str = "oxiwg";

// Not internally tagged (`#[serde(tag)]`): postcard can't decode those.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Request {
    Hello {
        version: u16,
    },
    /// Imports a `.conf`, replacing any tunnel with the same name. The text is sent: the
    /// tray never stores keys.
    ImportTunnel {
        name: String,
        conf: String,
    },
    RemoveTunnel {
        name: String,
    },
    /// Changes a tunnel's settings. If it is connected, they apply on the next connect.
    SetSettings {
        name: String,
        settings: TunnelSettings,
    },
    /// Connects a tunnel. Only one is active at a time: any other one is disconnected first.
    Connect {
        name: String,
    },
    Disconnect,
    /// Every stored tunnel with its settings and state.
    Status,
    Engines,
    /// The system's network adapters, to pick the ones the kill switch lets through.
    Interfaces,
    /// How the service was started.
    Info,
    /// A plain-text report for bug reports: service state, the service log and the output of
    /// read-only system commands (addresses, routes, DNS, firewall). It holds no keys.
    Diagnostics,
    /// The last `lines` lines of the service log.
    Log {
        lines: usize,
    },
    /// Saves a tunnel from the editor. `replaces`: the tunnel it was opened from (renamed if
    /// `name` differs, keeping its settings); `None` creates a new one and fails if `name` is
    /// taken.
    SaveTunnel {
        name: String,
        conf: String,
        replaces: Option<String>,
    },
    /// A tunnel's `.conf`, keys included, for the editor.
    GetConfig {
        name: String,
    },
    /// Past connections, newest first.
    History,
    /// The system's routing table.
    Routes,
    /// Waits until something clients show changes (tunnels, states, errors) or about 30 s
    /// pass; answers [`Response::Changed`]. `seen` is the generation from the last answer (0
    /// the first time): the answer comes as soon as the generation differs. Lets an idle tray
    /// sleep instead of polling.
    WaitChange {
        seen: u64,
    },
    /// Local half of the DNS leak test: the system's DNS servers and whether each one is
    /// reached through the tunnel.
    DnsCheck,
    /// Forgets the connection history.
    ClearHistory,
    /// Stops an on-demand helper (`oxiwg-service run --helper`), bringing the tunnel down.
    /// An installed service refuses it: the system's service manager stops that one.
    Shutdown,
    /// The service's crash reports, newest first (see [`CrashReport`]).
    CrashReports,
    /// Usage log status: folder, size, verbose mode. `usage-log` builds only.
    #[cfg(feature = "usage-log")]
    UsageLog,
    /// Turns verbose (trace-level) logging on for `hours` hours, or off with 0. It turns
    /// itself off when the time is up, also across restarts. `usage-log` builds only.
    #[cfg(feature = "usage-log")]
    SetVerbose {
        hours: u32,
    },
    /// Turns the usage log on or off (on by default). Turning it off keeps what was saved.
    /// `usage-log` builds only.
    #[cfg(feature = "usage-log")]
    SetUsageLog {
        enabled: bool,
    },
    /// A zip with the usage log, crash reports, the diagnostics report, the history and the
    /// tunnels' configuration without keys or public addresses. `usage-log` builds only.
    #[cfg(feature = "usage-log")]
    ExportUsageLog,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Response {
    Hello {
        version: u16,
    },
    Ok,
    Status {
        tunnels: Vec<TunnelStatus>,
    },
    Engines {
        available: Vec<Engine>,
    },
    /// `data_dir`: the service's folder with its log and crash reports (and the usage log in
    /// usage-log builds), for the window's "Open folder".
    Info {
        mode: ServiceMode,
        data_dir: String,
    },
    Interfaces {
        interfaces: Vec<NetInterface>,
    },
    Diagnostics {
        report: String,
    },
    Log {
        text: String,
    },
    Config {
        conf: String,
    },
    History {
        entries: Vec<HistoryEntry>,
    },
    Routes {
        routes: Vec<oxiwg_platform::RouteEntry>,
    },
    DnsCheck {
        check: DnsCheck,
    },
    Changed {
        generation: u64,
    },
    Error {
        message: String,
    },
    CrashReports {
        reports: Vec<CrashReport>,
    },
    #[cfg(feature = "usage-log")]
    UsageLog {
        info: UsageLogInfo,
    },
    /// A zip file ([`Request::ExportUsageLog`]); `omitted` files didn't fit in the message.
    #[cfg(feature = "usage-log")]
    UsageExport {
        zip: Vec<u8>,
        omitted: u32,
    },
}

/// A panic report saved by `oxiwg-service` or `oxiwg-tray`, kept on disk until it is one of
/// the oldest beyond the newest 20. Every build saves them; nothing is sent anywhere.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CrashReport {
    /// Full path of the report file.
    pub path: String,
    /// The program that crashed (`oxiwg-service`, `oxiwg-tray`).
    pub program: String,
    pub time: std::time::SystemTime,
    /// The panic message's first line.
    pub message: String,
}

/// State of the local usage log (`usage-log` builds).
#[cfg(feature = "usage-log")]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UsageLogInfo {
    /// Events are being recorded.
    pub enabled: bool,
    /// Folder with the usage log files.
    pub dir: String,
    pub files: u32,
    pub total_bytes: u64,
    /// Size the folder is kept under; the oldest files go first.
    pub cap_bytes: u64,
    /// Verbose (trace-level) logging is on until then.
    pub verbose_until: Option<std::time::SystemTime>,
}

/// How the privileged side is running.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ServiceMode {
    /// Started on demand by the tray (`run --helper`); stops when the tray quits.
    Helper,
    /// Installed system service (Windows service, launchd daemon, systemd unit).
    Service,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TunnelStatus {
    pub name: String,
    pub settings: TunnelSettings,
    pub state: TunnelState,
    /// Only while connected.
    pub stats: Option<TunnelStats>,
    /// Last connect or reconnect error, if the tunnel isn't working.
    pub error: Option<String>,
    /// What the `.conf` says, without keys. `None` if it can't be read.
    #[serde(default)]
    pub summary: Option<TunnelSummary>,
    /// When the tunnel was connected (kept across automatic reconnects).
    #[serde(default)]
    pub connected_since: Option<std::time::SystemTime>,
    /// Last latency measurement, while connected.
    #[serde(default)]
    pub latency: Option<Latency>,
    /// The sections of the way to [`latency`](Self::latency)'s target, nearest first, while
    /// connected: where packets get lost.
    #[serde(default)]
    pub path: Vec<HopLatency>,
    /// The MTU in use, while connected.
    #[serde(default)]
    pub mtu: Option<oxiwg_platform::TunnelMtu>,
}

/// A point on the way to the VPN server, probed outside the tunnel.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Hop {
    /// The local network's router: loss up to here is the Wi-Fi's (or the cable's).
    Router,
    /// The VPN server's public address: loss from the router up to here is the Internet
    /// provider's, or the server's connection.
    Server,
}

/// Round trip and loss up to a [`Hop`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HopLatency {
    pub hop: Hop,
    pub result: HopResult,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HopResult {
    Measured {
        target: String,
        /// Latest round trip in microseconds; `None` once the last few probes were all lost.
        rtt_us: Option<u32>,
        /// Share of the recent probes that were lost, in percent.
        loss_pct: u8,
        probe: LatencyProbe,
    },
    /// It has not answered any kind of probe, which says nothing about loss: many routers
    /// and servers ignore them.
    NoAnswer { target: String },
    /// The kill switch blocks probes outside the tunnel.
    KillSwitch,
    /// Its address isn't known (no default gateway, an endpoint that didn't resolve).
    Unknown,
}

/// Where most of the loss through the tunnel comes from, when the probes can tell.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LossOrigin {
    LocalNetwork,
    /// Between the router and the VPN server.
    Internet,
    /// The VPN server, or beyond it.
    Server,
}

/// Compares the loss through the tunnel with the loss of each section. `None` with little
/// loss, or when a section that would decide it wasn't measured.
pub fn loss_origin(latency: &Latency, path: &[HopLatency]) -> Option<LossOrigin> {
    const WORTH_NOTING: u8 = 10;
    if latency.loss_pct < WORTH_NOTING {
        return None;
    }
    let loss = |hop: Hop| {
        path.iter().find(|h| h.hop == hop).and_then(|h| match h.result {
            HopResult::Measured { loss_pct, .. } => Some(loss_pct),
            _ => None,
        })
    };
    // A section explains the loss if it loses at least half as much.
    let explains = |l: u8| l >= latency.loss_pct.div_ceil(2);
    match (loss(Hop::Router), loss(Hop::Server)) {
        (Some(r), _) if explains(r) => Some(LossOrigin::LocalNetwork),
        (Some(_), Some(s)) if explains(s) => Some(LossOrigin::Internet),
        (_, Some(s)) if !explains(s) => Some(LossOrigin::Server),
        _ => None,
    }
}

/// A latency measurement through the tunnel.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Latency {
    /// The address pinged.
    pub target: String,
    /// Whether the target was chosen automatically.
    pub auto: bool,
    /// Latest round trip in microseconds. A single lost probe keeps the previous value (the
    /// loss shows in `loss_pct`); `None` once the last few probes all got no reply.
    pub rtt_us: Option<u32>,
    /// Share of the recent probes that got no reply in time, in percent. A TCP probe whose
    /// SYN had to be sent again (about one second late) counts as lost, not as a slow reply.
    #[serde(default)]
    pub loss_pct: u8,
    /// How the round trip was measured (ICMP echo, or a TCP connect when ICMP gets no answer).
    #[serde(default)]
    pub probe: LatencyProbe,
    /// Why the last probe got no reply (ICMP and TCP errors), when it got none.
    #[serde(default)]
    pub error: Option<String>,
}

/// How a [`Latency`] round trip was measured.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum LatencyProbe {
    /// ICMP echo ("ping").
    #[default]
    Icmp,
    /// Time to open a TCP connection to this port (a refusal counts too: it is a round trip).
    /// Used when the server or the path drops ICMP.
    Tcp(u16),
}

impl std::fmt::Display for LatencyProbe {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Icmp => f.write_str("icmp"),
            Self::Tcp(port) => write!(f, "tcp {port}"),
        }
    }
}

/// Local DNS leak check ([`Request::DnsCheck`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsCheck {
    /// The tunnel that is up, if any.
    pub tunnel: Option<String>,
    /// Its interface, as the system names it.
    pub tunnel_interface: Option<String>,
    /// Its `DNS =` servers.
    pub tunnel_dns: Vec<String>,
    /// The firewall lets DNS reach only the tunnel's servers.
    pub dns_protected: bool,
    pub kill_switch: bool,
    pub resolvers: Vec<ResolverCheck>,
}

/// One of the system's DNS servers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolverCheck {
    pub address: String,
    /// Adapter it is configured on, when the system says.
    pub interface: Option<String>,
    pub path: ResolverPath,
}

/// Where queries to a DNS server go.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResolverPath {
    /// Through the tunnel.
    Tunnel,
    /// A resolver on this machine (systemd-resolved's 127.0.0.53, dnsmasq); where it
    /// forwards to is listed separately when the system says.
    Local,
    /// Outside the tunnel, but the firewall drops it.
    Blocked,
    /// Outside the tunnel, on an adapter the kill switch lets through (e.g. another VPN client's).
    Allowed,
    /// Outside the tunnel: queries to it can leak (or there is no tunnel).
    Outside,
    /// No route to it.
    Unreachable,
}

/// One past connection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HistoryEntry {
    pub tunnel: String,
    /// The engine that ran it; `None` if it never came up.
    pub engine: Option<Engine>,
    pub started: std::time::SystemTime,
    pub ended: std::time::SystemTime,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    /// Automatic reconnects while it was up.
    #[serde(default)]
    pub reconnects: u32,
    pub outcome: Outcome,
}

/// How a connection ended.
///
/// Serialized internally tagged (`{"kind":"failed","error":…}`) in human-readable formats, as
/// `history.json` stores it, and externally tagged in binary ones (the IPC), which can't
/// decode internally tagged enums.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// The user disconnected it.
    Disconnected,
    /// Another tunnel was connected.
    Replaced,
    /// The tunnel was removed while connected.
    Removed,
    /// The service stopped (quit, shutdown, service stop).
    ServiceStopped,
    /// A setting that needs a new session (the engine) changed; it connected again.
    SettingsChanged,
    /// The service ended without closing it (the computer lost power or was restarted, a crash);
    /// noticed on the next start.
    Interrupted,
    /// It could not connect.
    Failed { error: String },
}

mod outcome_serde {
    use super::Outcome;
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    macro_rules! mirror {
        ($name:ident, $($attr:tt)*) => {
            #[derive(Serialize, Deserialize)]
            #[serde($($attr)*)]
            enum $name {
                Disconnected,
                Replaced,
                Removed,
                ServiceStopped,
                SettingsChanged,
                Interrupted,
                Failed { error: String },
            }

            impl From<Outcome> for $name {
                fn from(o: Outcome) -> Self {
                    match o {
                        Outcome::Disconnected => $name::Disconnected,
                        Outcome::Replaced => $name::Replaced,
                        Outcome::Removed => $name::Removed,
                        Outcome::ServiceStopped => $name::ServiceStopped,
                        Outcome::SettingsChanged => $name::SettingsChanged,
                        Outcome::Interrupted => $name::Interrupted,
                        Outcome::Failed { error } => $name::Failed { error },
                    }
                }
            }

            impl From<$name> for Outcome {
                fn from(o: $name) -> Self {
                    match o {
                        $name::Disconnected => Outcome::Disconnected,
                        $name::Replaced => Outcome::Replaced,
                        $name::Removed => Outcome::Removed,
                        $name::ServiceStopped => Outcome::ServiceStopped,
                        $name::SettingsChanged => Outcome::SettingsChanged,
                        $name::Interrupted => Outcome::Interrupted,
                        $name::Failed { error } => Outcome::Failed { error },
                    }
                }
            }
        };
    }
    mirror!(Tagged, tag = "kind", rename_all = "snake_case");
    mirror!(Plain, rename_all = "snake_case");

    impl Serialize for Outcome {
        fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
            if s.is_human_readable() {
                Tagged::from(self.clone()).serialize(s)
            } else {
                Plain::from(self.clone()).serialize(s)
            }
        }
    }

    impl<'de> Deserialize<'de> for Outcome {
        fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
            if d.is_human_readable() {
                Tagged::deserialize(d).map(Into::into)
            } else {
                Plain::deserialize(d).map(Into::into)
            }
        }
    }
}

/// The parts of a tunnel's `.conf` the UI shows. Never holds keys.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct TunnelSummary {
    /// Interface addresses, e.g. `10.0.0.2/32`.
    pub addresses: Vec<String>,
    /// DNS servers and search domains from the `.conf`; empty: the system's DNS.
    pub dns: Vec<String>,
    /// First peer's endpoint (`host:port`).
    pub endpoint: Option<String>,
    /// Every peer's AllowedIPs.
    pub allowed_ips: Vec<String>,
    pub peers: usize,
}

/// Per-tunnel options, stored by the service next to the `.conf`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct TunnelSettings {
    /// `None`: the system's preferred engine (the first one it offers).
    pub engine: Option<Engine>,
    pub kill_switch: bool,
    pub dns_protection: bool,
    /// Adapters the kill switch lets through (index, or LUID on Windows).
    pub allowed_interfaces: Vec<u64>,
    pub reconnect: bool,
    /// Connect this tunnel when the service starts (e.g. at boot, with the installed service).
    pub auto_connect: bool,
    /// Reach the local network (private ranges) outside the tunnel, also with the kill switch.
    pub allow_lan: bool,
    /// Host to measure latency against while connected; `None`: chosen automatically (the
    /// tunnel's DNS server, else 1.1.1.1 for a full tunnel, else the first AllowedIPs host).
    pub latency_target: Option<String>,
    /// Measure latency and packet loss while connected (a few small packets every 5 s, only
    /// while a client is watching).
    pub measure_latency: bool,
}

impl Default for TunnelSettings {
    fn default() -> Self {
        TunnelSettings {
            engine: None,
            kill_switch: false,
            dns_protection: false,
            allowed_interfaces: Vec::new(),
            reconnect: true,
            auto_connect: false,
            allow_lan: false,
            latency_target: None,
            measure_latency: true,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TunnelState {
    Disconnected,
    Connecting,
    Connected,
    Reconnecting,
}

#[derive(Debug, Error)]
pub enum IpcError {
    #[error(transparent)]
    Io(#[from] std::io::Error),
    /// The frame arrived whole but its payload doesn't decode; the connection stays usable.
    #[error("invalid message: {0}")]
    Decode(#[from] postcard::Error),
    #[error("message of {0} bytes is larger than the {MAX_FRAME}-byte limit")]
    TooLarge(usize),
    #[error("connection closed")]
    Closed,
    /// The other end speaks another protocol version (a tray and a service from different
    /// builds).
    #[error(
        "the other end speaks protocol version {0}, this one speaks {PROTOCOL_VERSION}; update OxiWG so both match (a usage-log build only works with another usage-log build)"
    )]
    Version(u16),
    #[error("{0}")]
    Service(String),
}

/// Writes a message as one frame.
pub fn send<T: Serialize>(w: &mut impl Write, msg: &T) -> Result<(), IpcError> {
    let payload = postcard::to_stdvec(msg)?;
    let len = payload.len() + 2;
    if len > MAX_FRAME {
        return Err(IpcError::TooLarge(len));
    }
    let mut frame = Vec::with_capacity(4 + len);
    frame.extend_from_slice(&(len as u32).to_le_bytes());
    frame.extend_from_slice(&PROTOCOL_VERSION.to_le_bytes());
    frame.extend_from_slice(&payload);
    // One write, so a frame is never interleaved or split by the pipe more than needed.
    w.write_all(&frame)?;
    w.flush()?;
    Ok(())
}

/// Reads the next frame and decodes it. Returns `Closed` if the other end closed between
/// frames. A frame from another protocol version is read whole and answered with `Version`.
pub fn recv<T: for<'de> Deserialize<'de>>(r: &mut impl Read) -> Result<T, IpcError> {
    let mut len = [0u8; 4];
    match r.read_exact(&mut len) {
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Err(IpcError::Closed),
        r => r?,
    }
    let len = u32::from_le_bytes(len) as usize;
    if len > MAX_FRAME {
        // Can't skip it safely: the stream is out of step (or not OxiWG at all).
        return Err(IpcError::TooLarge(len));
    }
    if len < 2 {
        return Err(IpcError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "frame shorter than its version field",
        )));
    }
    let mut frame = vec![0u8; len];
    r.read_exact(&mut frame)?;
    let version = u16::from_le_bytes([frame[0], frame[1]]);
    if version != PROTOCOL_VERSION {
        return Err(IpcError::Version(version));
    }
    Ok(postcard::from_bytes(&frame[2..])?)
}

/// `<N bytes>` in place of a `.conf`, for logs.
fn hidden(conf: &str) -> String {
    format!("<{} bytes, not logged>", conf.len())
}

impl Request {
    /// A copy safe to log: `.conf` text (which holds private keys) is left out.
    pub fn redacted(&self) -> Request {
        match self {
            Request::ImportTunnel { name, conf } => Request::ImportTunnel {
                name: name.clone(),
                conf: hidden(conf),
            },
            Request::SaveTunnel { name, conf, replaces } => Request::SaveTunnel {
                name: name.clone(),
                conf: hidden(conf),
                replaces: replaces.clone(),
            },
            other => other.clone(),
        }
    }
}

impl Response {
    /// A copy safe to log: `.conf` text is left out, and long text (log, report) shortened.
    pub fn redacted(&self) -> Response {
        match self {
            Response::Config { conf } => Response::Config { conf: hidden(conf) },
            Response::Log { text } => Response::Log {
                text: format!("<{} bytes>", text.len()),
            },
            Response::Diagnostics { report } => Response::Diagnostics {
                report: format!("<{} bytes>", report.len()),
            },
            #[cfg(feature = "usage-log")]
            // The zip's bytes are left out of the log.
            Response::UsageExport { omitted, .. } => Response::UsageExport {
                zip: Vec::new(),
                omitted: *omitted,
            },
            other => other.clone(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn loss_origin_needs_the_section_that_decides() {
        let origin = |tunnel: u8, router: Option<u8>, server: Option<u8>| {
            let latency = Latency {
                target: "1.1.1.1".into(),
                auto: true,
                rtt_us: Some(1),
                loss_pct: tunnel,
                probe: LatencyProbe::Icmp,
                error: None,
            };
            let hop = |hop, loss: Option<u8>| HopLatency {
                hop,
                result: loss.map_or(HopResult::KillSwitch, |loss_pct| HopResult::Measured {
                    target: "x".into(),
                    rtt_us: Some(1),
                    loss_pct,
                    probe: LatencyProbe::Icmp,
                }),
            };
            loss_origin(&latency, &[hop(Hop::Router, router), hop(Hop::Server, server)])
        };
        assert_eq!(origin(5, Some(5), Some(5)), None);
        assert_eq!(origin(15, Some(10), Some(15)), Some(LossOrigin::LocalNetwork));
        assert_eq!(origin(15, Some(0), Some(15)), Some(LossOrigin::Internet));
        assert_eq!(origin(15, Some(0), Some(0)), Some(LossOrigin::Server));
        assert_eq!(origin(15, None, Some(0)), Some(LossOrigin::Server));
        // The router's part of the server's loss isn't known.
        assert_eq!(origin(15, None, Some(15)), None);
        assert_eq!(origin(15, Some(0), None), None);
        assert_eq!(origin(15, None, None), None);
    }

    #[test]
    fn round_trip() {
        let msgs = [
            Request::Hello {
                version: PROTOCOL_VERSION,
            },
            Request::Connect { name: "home".into() },
            Request::SetSettings {
                name: "home".into(),
                settings: TunnelSettings {
                    engine: Some(Engine::Userspace),
                    ..Default::default()
                },
            },
        ];
        let mut buf = Vec::new();
        for m in &msgs {
            send(&mut buf, m).unwrap();
        }
        let mut r = Cursor::new(buf);
        for m in &msgs {
            assert_eq!(&recv::<Request>(&mut r).unwrap(), m);
        }
        assert!(matches!(recv::<Request>(&mut r), Err(IpcError::Closed)));
    }

    #[test]
    fn every_response_shape_round_trips() {
        let entry = HistoryEntry {
            tunnel: "home".into(),
            engine: Some(Engine::Kernel),
            started: std::time::UNIX_EPOCH,
            ended: std::time::SystemTime::now(),
            rx_bytes: 1,
            tx_bytes: 2,
            reconnects: 3,
            outcome: Outcome::Failed { error: "no".into() },
        };
        let msgs = [
            Response::History { entries: vec![entry] },
            Response::Error { message: "x".into() },
            Response::DnsCheck {
                check: DnsCheck {
                    tunnel: Some("home".into()),
                    tunnel_interface: None,
                    tunnel_dns: vec!["10.0.0.1".into()],
                    dns_protected: true,
                    kill_switch: false,
                    resolvers: vec![ResolverCheck {
                        address: "10.0.0.1".into(),
                        interface: Some("oxiwg0".into()),
                        path: ResolverPath::Tunnel,
                    }],
                },
            },
        ];
        for m in &msgs {
            let mut buf = Vec::new();
            send(&mut buf, m).unwrap();
            assert_eq!(&recv::<Response>(&mut Cursor::new(buf)).unwrap(), m);
        }
    }

    #[test]
    fn frame_layout() {
        let mut buf = Vec::new();
        send(&mut buf, &Request::Connect { name: "x".into() }).unwrap();
        let len = u32::from_le_bytes(buf[..4].try_into().unwrap()) as usize;
        assert_eq!(len, buf.len() - 4);
        assert_eq!(u16::from_le_bytes([buf[4], buf[5]]), PROTOCOL_VERSION);
    }

    #[test]
    fn rejects_other_versions_and_huge_frames() {
        let mut buf = Vec::new();
        send(&mut buf, &Request::Disconnect).unwrap();
        buf[4..6].copy_from_slice(&1u16.to_le_bytes());
        assert!(matches!(
            recv::<Request>(&mut Cursor::new(&buf)),
            Err(IpcError::Version(1))
        ));

        // A JSON line from an old client reads as an absurd length.
        let old = br#"{"type":"status"}"#.to_vec();
        assert!(matches!(
            recv::<Request>(&mut Cursor::new(old)),
            Err(IpcError::TooLarge(_))
        ));

        // A whole frame with a bad payload: an error, and the next frame still reads.
        let mut buf = vec![3, 0, 0, 0];
        buf.extend_from_slice(&PROTOCOL_VERSION.to_le_bytes());
        buf.push(0xff);
        send(&mut buf, &Request::Status).unwrap();
        let mut r = Cursor::new(buf);
        assert!(matches!(recv::<Request>(&mut r), Err(IpcError::Decode(_))));
        assert_eq!(recv::<Request>(&mut r).unwrap(), Request::Status);
    }

    #[test]
    fn redacted_hides_keys() {
        let conf = "[Interface]\nPrivateKey = secret\n";
        let r = Request::SaveTunnel {
            name: "a".into(),
            conf: conf.into(),
            replaces: None,
        };
        assert!(!format!("{:?}", r.redacted()).contains("secret"));
        let r = Response::Config { conf: conf.into() };
        assert!(!format!("{:?}", r.redacted()).contains("secret"));
    }

    #[test]
    fn stored_formats_are_stable() {
        // history.json keeps the internally tagged outcome.
        let json = serde_json::to_string(&Outcome::Failed { error: "e".into() }).unwrap();
        assert_eq!(json, r#"{"kind":"failed","error":"e"}"#);
        let back: Outcome = serde_json::from_str(r#"{"kind":"service_stopped"}"#).unwrap();
        assert_eq!(back, Outcome::ServiceStopped);
        // Missing settings fields take their defaults, so older settings files keep loading.
        let s: TunnelSettings = serde_json::from_str(r#"{"engine":"kernel"}"#).unwrap();
        assert_eq!(s.engine, Some(Engine::Kernel));
        assert!(s.reconnect && !s.kill_switch && !s.auto_connect);
    }
}

/// A UTC date and time, for timestamps in reports and file names (no time zone database).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UtcTime {
    pub year: i64,
    pub month: u32,
    pub day: u32,
    pub hour: u32,
    pub minute: u32,
    pub second: u32,
}

impl UtcTime {
    /// `YYYYMMDD-HHMMSS`, for file names.
    pub fn compact(&self) -> String {
        format!(
            "{:04}{:02}{:02}-{:02}{:02}{:02}",
            self.year, self.month, self.day, self.hour, self.minute, self.second
        )
    }
}

impl std::fmt::Display for UtcTime {
    /// `YYYY-MM-DD HH:MM:SS UTC`.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{:04}-{:02}-{:02} {:02}:{:02}:{:02} UTC",
            self.year, self.month, self.day, self.hour, self.minute, self.second
        )
    }
}

/// UTC date and time from seconds since the Unix epoch.
pub fn utc_time(secs: u64) -> UtcTime {
    let (days, rem) = (secs / 86_400, secs % 86_400);
    // Civil date from days since 1970-01-01 (Howard Hinnant's algorithm).
    let z = days as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    UtcTime {
        year: yoe + era * 400 + i64::from(month <= 2),
        month: month as u32,
        day: day as u32,
        hour: (rem / 3600) as u32,
        minute: (rem / 60 % 60) as u32,
        second: (rem % 60) as u32,
    }
}

/// Replaces the `SystemTime { .. }` that `Debug` prints (Windows: 100 ns intervals since 1601;
/// Unix: `tv_sec`/`tv_nsec`), on one line or pretty-printed, with a UTC date, so logs and
/// diagnostics are readable.
pub fn readable_times(text: &str) -> String {
    const OPEN: &str = "SystemTime {";
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(i) = rest.find(OPEN) {
        out.push_str(&rest[..i]);
        let after = &rest[i + OPEN.len()..];
        match parse_system_time(after) {
            Some((secs, used)) => {
                out.push_str(&utc_time(secs).to_string());
                rest = &after[used..];
            }
            None => {
                out.push_str(OPEN);
                rest = after;
            }
        }
    }
    out.push_str(rest);
    out
}

/// Seconds since the Unix epoch and the length up to and including the closing brace.
fn parse_system_time(s: &str) -> Option<(u64, usize)> {
    let end = s.find('}')?;
    let mut fields = std::collections::HashMap::new();
    for part in s[..end].split(',') {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        let (k, v) = part.split_once(':')?;
        fields.insert(k.trim(), v.trim().parse::<u64>().ok()?);
    }
    // 100 ns intervals between 1601-01-01 and 1970-01-01.
    const UNIX_EPOCH_INTERVALS: u64 = 116_444_736_000_000_000;
    let secs = match (fields.get("intervals"), fields.get("tv_sec")) {
        (Some(&i), None) if fields.len() == 1 => i.checked_sub(UNIX_EPOCH_INTERVALS)? / 10_000_000,
        (None, Some(&s)) if fields.len() == 2 && fields.contains_key("tv_nsec") => s,
        _ => return None,
    };
    Some((secs, end + 1))
}

/// Now, in UTC.
pub fn utc_now() -> UtcTime {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    utc_time(secs)
}

#[cfg(test)]
mod time_tests {
    use super::utc_time;

    #[test]
    fn utc_time_formats() {
        assert_eq!(utc_time(0).compact(), "19700101-000000");
        assert_eq!(utc_time(1_797_456_905).compact(), "20261216-213505");
        assert_eq!(utc_time(951_782_400).to_string(), "2000-02-29 00:00:00 UTC");
    }

    #[test]
    fn readable_times_replaces_debug_system_times() {
        use super::readable_times;
        assert_eq!(
            readable_times("until: Some(SystemTime { intervals: 134421284140000000 }) }"),
            "until: Some(2026-12-19 04:33:34 UTC) }"
        );
        assert_eq!(
            readable_times(
                "since: Some(\n    SystemTime {\n        intervals: 134421113366974642,\n    },\n),"
            ),
            "since: Some(\n    2026-12-18 23:48:56 UTC,\n),"
        );
        assert_eq!(
            readable_times("t: SystemTime { tv_sec: 1797456905, tv_nsec: 12 }"),
            "t: 2026-12-16 21:35:05 UTC"
        );
        // Anything else stays as it was.
        assert_eq!(
            readable_times("SystemTime { foo: 1 } x"),
            "SystemTime { foo: 1 } x"
        );
        assert_eq!(readable_times("SystemTime {"), "SystemTime {");
    }
}
