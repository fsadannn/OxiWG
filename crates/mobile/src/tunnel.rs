use std::net::{IpAddr, UdpSocket};
use std::os::fd::{AsRawFd, OwnedFd, RawFd};
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender, channel};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime};

use oxiwg_config::TunnelConfig;
use oxiwg_engine::{EngineOptions, SocketHook, UserspaceEngine};
use oxiwg_manager::backoff;
use oxiwg_manager::silence::{Change, PATIENCE, Silence};
use oxiwg_platform::{PlatformError, Result, TunnelStats};
use serde::Serialize;
use tracing::{info, warn};

use crate::TunFd;
use crate::cpu::{ThreadCpu, engine_threads};

/// How often the tunnel is looked at while waiting for the server to answer.
const WATCH_TICK: Duration = Duration::from_secs(1);
/// And while it works. These waits don't count time asleep, so they never wake the phone up.
const QUIET_TICK: Duration = Duration::from_secs(10);

/// What only the app can do. Called from the tunnel's threads and from [`Tunnel::start`].
pub trait Host: Send + Sync + 'static {
    /// Keeps a socket's traffic out of the VPN. `false` if the system refuses.
    fn protect(&self, socket: RawFd) -> bool;
    /// Looks a name up outside the VPN.
    fn resolve(&self, host: &str) -> Option<IpAddr>;
    /// Must return soon, and not stop the tunnel itself.
    fn state_changed(&self, state: State);
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum State {
    /// Waiting for the first handshake.
    Connecting,
    Connected,
    /// It worked, and the server stopped answering.
    Reconnecting,
    /// The server never answered. It keeps trying.
    NoAnswer,
}

impl State {
    pub fn as_str(self) -> &'static str {
        match self {
            State::Connecting => "connecting",
            State::Connected => "connected",
            State::Reconnecting => "reconnecting",
            State::NoAnswer => "no_answer",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Status {
    pub state: State,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    /// Seconds since the last handshake with any peer.
    pub handshake_age: Option<u64>,
    /// Times the engine was rebuilt: a network change, or a server that went silent.
    pub rebuilds: u32,
    /// CPU milliseconds of each engine thread since the tunnel started.
    pub cpu: ThreadCpu,
}

enum Command {
    NetworkChanged,
    Stop,
}

struct Live {
    engine: Option<UserspaceEngine>,
    state: State,
    /// Traffic of the engines before this one.
    past_rx: u64,
    past_tx: u64,
    /// The previous engines' last handshake.
    past_handshake: Option<SystemTime>,
    rebuilds: u32,
    past_cpu: ThreadCpu,
}

struct Shared {
    config: TunnelConfig,
    device: Arc<TunFd>,
    host: Arc<dyn Host>,
    live: Mutex<Live>,
}

/// A running tunnel. Dropping it (or calling [`stop`](Self::stop)) stops it and closes the TUN.
pub struct Tunnel {
    shared: Arc<Shared>,
    commands: Sender<Command>,
    monitor: Option<JoinHandle<()>>,
}

impl std::fmt::Debug for Tunnel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Tunnel").field("status", &self.status()).finish()
    }
}

fn totals(stats: &TunnelStats) -> (u64, u64) {
    stats
        .peers
        .iter()
        .fold((0, 0), |(rx, tx), p| (rx + p.rx_bytes, tx + p.tx_bytes))
}

impl Live {
    fn unanswered_since(&self) -> Option<Instant> {
        self.engine.as_ref()?.unanswered_since()
    }
}

impl Shared {
    fn live(&self) -> MutexGuard<'_, Live> {
        self.live.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The config with names turned into addresses. The engine can't look them up itself: its
    /// lookup would go through the tunnel that isn't up yet.
    fn resolved(&self) -> TunnelConfig {
        let mut config = self.config.clone();
        for peer in &mut config.peers {
            let Some(endpoint) = peer.endpoint.as_mut() else {
                continue;
            };
            if endpoint.ip().is_some() {
                continue;
            }
            match self.host.resolve(&endpoint.host) {
                Some(ip) => endpoint.host = ip.to_string(),
                None => {
                    warn!(host = %endpoint.host, "could not resolve the endpoint");
                    peer.endpoint = None;
                }
            }
        }
        config
    }

    /// Starts an engine in place of the current one, keeping the counters.
    fn build(&self) -> Result<()> {
        let config = self.resolved();
        let host = self.host.clone();
        let hook: SocketHook = Arc::new(move |socket: &UdpSocket| {
            if host.protect(socket.as_raw_fd()) {
                Ok(())
            } else {
                Err(std::io::Error::other(
                    "the system refused to keep the socket out of the VPN",
                ))
            }
        });
        let mut live = self.live();
        if let Some(old) = live.engine.take() {
            let stats = old.stats();
            let (rx, tx) = totals(&stats);
            live.past_rx += rx;
            live.past_tx += tx;
            live.past_handshake = stats.last_handshake().max(live.past_handshake);
            let before = engine_threads();
            // Before the new one starts: both would read from the same device, and a fixed
            // ListenPort can only be bound once.
            old.stop();
            // Only the threads that ended with it. The monitor and the app's own go on, and still
            // report all their time.
            let after = engine_threads();
            for (name, ms) in before {
                let ended = ms.saturating_sub(after.get(&name).copied().unwrap_or(0));
                *live.past_cpu.entry(name).or_default() += ended;
            }
        }
        // Stopping woke the device's reader for good; it has to wait again.
        self.device.resume();
        let engine = UserspaceEngine::start(
            &config,
            self.device.clone(),
            EngineOptions {
                socket_hook: Some(hook),
                ..EngineOptions::default()
            },
        )?;
        engine.start_handshakes();
        live.engine = Some(engine);
        Ok(())
    }

    /// Bytes received and sent since the tunnel started, and the last handshake.
    fn stats(live: &Live) -> (u64, u64, Option<SystemTime>) {
        let stats = live
            .engine
            .as_ref()
            .map(UserspaceEngine::stats)
            .unwrap_or_default();
        let (rx, tx) = totals(&stats);
        (
            live.past_rx + rx,
            live.past_tx + tx,
            stats.last_handshake().max(live.past_handshake),
        )
    }

    fn set_state(&self, state: State) {
        {
            let mut live = self.live();
            if live.state == state {
                return;
            }
            live.state = state;
        }
        info!(state = state.as_str(), "tunnel state");
        self.host.state_changed(state);
    }
}

impl Tunnel {
    /// Runs `config` over the TUN `fd`, which the system already set up. Looks the endpoints up,
    /// so it can take a few seconds.
    pub fn start(fd: OwnedFd, mtu: u16, config: TunnelConfig, host: Arc<dyn Host>) -> Result<Self> {
        let shared = Arc::new(Shared {
            config,
            device: Arc::new(TunFd::new(fd, mtu)?),
            host,
            live: Mutex::new(Live {
                engine: None,
                state: State::Connecting,
                past_rx: 0,
                past_tx: 0,
                past_handshake: None,
                rebuilds: 0,
                past_cpu: ThreadCpu::new(),
            }),
        });
        let started = SystemTime::now();
        shared.build()?;
        let (commands, inbox) = channel();
        let monitor = {
            let shared = shared.clone();
            thread::Builder::new()
                .name("oxiwg-monitor".into())
                .spawn(move || Monitor::new(&shared, started).run(&inbox))
                .map_err(PlatformError::from)?
        };
        Ok(Tunnel {
            shared,
            commands,
            monitor: Some(monitor),
        })
    }

    /// The phone moved to another network (Wi-Fi to mobile data): a new socket and a new
    /// handshake, at once, so the server learns the new address without waiting for traffic.
    pub fn network_changed(&self) {
        let _ = self.commands.send(Command::NetworkChanged);
    }

    pub fn status(&self) -> Status {
        let live = self.shared.live();
        let (rx_bytes, tx_bytes, handshake) = Shared::stats(&live);
        let mut cpu = live.past_cpu.clone();
        for (name, ms) in engine_threads() {
            *cpu.entry(name).or_default() += ms;
        }
        Status {
            state: live.state,
            rx_bytes,
            tx_bytes,
            handshake_age: handshake.map(|h| h.elapsed().unwrap_or_default().as_secs()),
            rebuilds: live.rebuilds,
            cpu,
        }
    }

    pub fn stop(self) {}
}

impl Drop for Tunnel {
    fn drop(&mut self) {
        let _ = self.commands.send(Command::Stop);
        if let Some(monitor) = self.monitor.take() {
            let _ = monitor.join();
        }
        let engine = self.shared.live().engine.take();
        if let Some(engine) = engine {
            engine.stop();
        }
        info!("tunnel stopped");
    }
}

/// Tells whether the server answers, and rebuilds the engine when it helps.
struct Monitor<'a> {
    shared: &'a Shared,
    /// `Some` while waiting for a handshake.
    silence: Option<Silence>,
    /// Rebuilds since the server went silent.
    attempt: u32,
    next_rebuild: Instant,
}

impl<'a> Monitor<'a> {
    fn new(shared: &'a Shared, started: SystemTime) -> Self {
        let now = Instant::now();
        Monitor {
            shared,
            // The engine just asked for a handshake, so silence isn't normal.
            silence: Some(Silence::new(now, started, 0, true, false)),
            attempt: 0,
            next_rebuild: now,
        }
    }

    fn run(mut self, inbox: &Receiver<Command>) {
        loop {
            let tick = {
                let live = self.shared.live();
                let quiet = live.state == State::Connected && self.silence.is_none();
                if quiet && live.unanswered_since().is_none() {
                    QUIET_TICK
                } else {
                    WATCH_TICK
                }
            };
            match inbox.recv_timeout(tick) {
                Ok(Command::NetworkChanged) => {
                    info!("the network changed");
                    self.attempt = 0;
                    self.rebuild();
                }
                Ok(Command::Stop) | Err(RecvTimeoutError::Disconnected) => return,
                Err(RecvTimeoutError::Timeout) => self.check(),
            }
        }
    }

    fn check(&mut self) {
        let live = self.shared.live();
        let (_, tx, handshake) = Shared::stats(&live);
        let unanswered = live.unanswered_since();
        drop(live);
        let (now, wall) = (Instant::now(), SystemTime::now());
        if self.silence.is_none() {
            // An old handshake says nothing by itself: an idle tunnel has none newer. A request
            // without an answer does.
            if let Some(asked) = unanswered {
                let waited = now.saturating_duration_since(asked);
                if waited >= PATIENCE {
                    self.silence = Some(Silence::new(asked, wall - waited, tx, true, false));
                }
            }
        }
        let Some(silence) = self.silence.as_mut() else {
            return;
        };
        match silence.check(now, handshake, tx) {
            Some(Change::Answered { .. }) => {
                self.silence = None;
                self.attempt = 0;
                self.shared.set_state(State::Connected);
            }
            Some(Change::Died) => {
                warn!("the server isn't answering");
                self.next_rebuild = now + backoff(self.attempt);
                let was_up = self.shared.live().past_handshake.max(handshake).is_some();
                self.shared.set_state(if was_up {
                    State::Reconnecting
                } else {
                    State::NoAnswer
                });
            }
            None if silence.dead && now >= self.next_rebuild => self.rebuild(),
            None => {}
        }
    }

    fn rebuild(&mut self) {
        // The state stays as it is: only an answer, or its absence, changes it.
        let wall = SystemTime::now();
        if let Err(e) = self.shared.build() {
            warn!(error = %e, "could not restart the engine");
        }
        let now = Instant::now();
        let mut live = self.shared.live();
        live.rebuilds += 1;
        let (_, tx, _) = Shared::stats(&live);
        let dead = matches!(live.state, State::Reconnecting | State::NoAnswer);
        drop(live);
        self.silence = Some(Silence::new(now, wall, tx, true, dead));
        self.attempt += 1;
        self.next_rebuild = now + backoff(self.attempt);
    }
}
