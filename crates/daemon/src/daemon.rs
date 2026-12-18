//! The service's state machine: one active tunnel at a time, health checks with automatic
//! reconnect, and one [`Response`] for each [`Request`].
//!
//! Only one tunnel is active because the engines use a fixed interface name (`oxiwg0`,
//! `OxiWG`); connecting another one disconnects the current one first.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Condvar, Mutex, MutexGuard};
use std::time::{Duration, Instant, SystemTime};

use oxiwg_ipc::{
    HistoryEntry, Latency, LatencyProbe, Outcome as EndReason, PROTOCOL_VERSION, Request, Response,
    TunnelSettings, TunnelState, TunnelStatus, TunnelSummary,
};
use oxiwg_manager::{Health, SessionOptions, TunnelSession, backoff};
use oxiwg_platform::{Engine, Platform, PlatformError};
use tracing::{debug, info, warn};

use crate::Store;
use crate::history::History;

/// How often the active tunnel's latency is measured.
pub const PING_INTERVAL: Duration = Duration::from_secs(5);
const PING_TIMEOUT: Duration = Duration::from_secs(2);

/// Latency is only measured while a client looked at the status this recently (the window
/// polls it every couple of seconds while open): no pings, and no radio wake-ups, when
/// nobody is looking.
const LATENCY_WATCH: Duration = Duration::from_secs(15);

/// Longest a `WaitChange` request blocks.
const WAIT_CHANGE_TIMEOUT: Duration = Duration::from_secs(30);

/// How often the active tunnel's handshake is checked.
pub const HEALTH_INTERVAL: Duration = Duration::from_secs(30);

struct Active {
    name: String,
    settings: TunnelSettings,
    session: TunnelSession,
    /// The last reconnect failed; retrying with backoff.
    reconnecting: bool,
    attempt: u32,
    next_check: Instant,
    since: SystemTime,
    /// Successful automatic reconnects, for the history.
    reconnects: u32,
    latency: Option<Latency>,
    probes: crate::latency::Tracker,
    next_ping: Instant,
    /// What the next usage summary covers.
    #[cfg(feature = "usage-log")]
    usage: crate::usage::Window,
}

#[derive(Default)]
struct State {
    active: Option<Active>,
    /// Last connect or reconnect error per tunnel, until it connects again.
    errors: HashMap<String, String>,
}

pub struct Daemon {
    platform: Box<dyn Platform>,
    store: Store,
    state: Mutex<State>,
    summaries: Mutex<HashMap<String, TunnelSummary>>,
    history: Mutex<History>,
    /// Last `Status` request, for [`LATENCY_WATCH`].
    status_seen: Mutex<Option<Instant>>,
    /// Bumped whenever something a client shows changes (tunnels, states, errors), so
    /// [`wait_change`](Daemon::wait_change) can wake watchers instead of them polling.
    generation: Mutex<u64>,
    changed: Condvar,
    /// Stored tunnels and their settings, as `Status` lists them; read from disk again only
    /// after a change (every change goes through [`bump`](Daemon::bump)).
    listing: Mutex<Option<Vec<(String, TunnelSettings)>>>,
    /// Network adapters at the last usage summary, to record changes.
    #[cfg(feature = "usage-log")]
    adapters: Mutex<Option<std::collections::BTreeSet<String>>>,
    /// Wall-clock time of the last usage summary, to notice the machine sleeping (the
    /// summaries stop while it sleeps).
    #[cfg(feature = "usage-log")]
    last_summary: Mutex<Option<SystemTime>>,
}

impl std::fmt::Debug for Daemon {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Daemon")
            .field("store", &self.store)
            .finish_non_exhaustive()
    }
}

fn options(s: &TunnelSettings) -> SessionOptions {
    SessionOptions {
        kill_switch: s.kill_switch,
        dns_protection: s.dns_protection,
        allowed_interfaces: s.allowed_interfaces.clone(),
        reconnect: s.reconnect,
        allow_lan: s.allow_lan,
    }
}

type Outcome = Result<Response, String>;

/// Names of the settings that differ, for the usage log.
fn changed_settings(a: &TunnelSettings, b: &TunnelSettings) -> Vec<&'static str> {
    let mut out = Vec::new();
    let mut check = |name, differs: bool| {
        if differs {
            out.push(name);
        }
    };
    check("engine", a.engine != b.engine);
    check("kill_switch", a.kill_switch != b.kill_switch);
    check("dns_protection", a.dns_protection != b.dns_protection);
    check("allowed_adapters", a.allowed_interfaces != b.allowed_interfaces);
    check("reconnect", a.reconnect != b.reconnect);
    check("auto_connect", a.auto_connect != b.auto_connect);
    check("allow_lan", a.allow_lan != b.allow_lan);
    check("latency_target", a.latency_target != b.latency_target);
    out
}

impl Daemon {
    pub fn new(platform: Box<dyn Platform>, store: Store) -> Self {
        let history = History::open(store.dir().parent().unwrap_or(store.dir()));
        Daemon {
            history: Mutex::new(history),
            platform,
            store,
            state: Mutex::new(State::default()),
            summaries: Mutex::new(HashMap::new()),
            status_seen: Mutex::new(None),
            generation: Mutex::new(0),
            changed: Condvar::new(),
            listing: Mutex::new(None),
            #[cfg(feature = "usage-log")]
            adapters: Mutex::new(None),
            #[cfg(feature = "usage-log")]
            last_summary: Mutex::new(None),
        }
    }

    /// The system this daemon runs on.
    pub fn platform(&self) -> &dyn Platform {
        self.platform.as_ref()
    }

    fn history(&self) -> MutexGuard<'_, History> {
        self.history.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        // A panic while holding the lock must not take the whole service down.
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Wakes the clients waiting in [`wait_change`](Self::wait_change).
    fn bump(&self) {
        *self.listing.lock().unwrap_or_else(|e| e.into_inner()) = None;
        *self.generation.lock().unwrap_or_else(|e| e.into_inner()) += 1;
        self.changed.notify_all();
    }

    /// Blocks until the generation differs from `seen` or `timeout` passes; returns the
    /// current generation. A client that passes the last value it got sleeps until
    /// something changes.
    pub fn wait_change(&self, seen: u64, timeout: Duration) -> u64 {
        let g = self.generation.lock().unwrap_or_else(|e| e.into_inner());
        let (g, _) = self
            .changed
            .wait_timeout_while(g, timeout, |g| *g == seen)
            .unwrap_or_else(|e| e.into_inner());
        *g
    }

    pub fn handle(&self, req: Request) -> Response {
        let mutates = matches!(
            req,
            Request::ImportTunnel { .. }
                | Request::RemoveTunnel { .. }
                | Request::SetSettings { .. }
                | Request::Connect { .. }
                | Request::Disconnect
                | Request::SaveTunnel { .. }
                | Request::ClearHistory
        );
        let response = self.handle_inner(req);
        if mutates {
            self.bump();
        }
        response
    }

    fn handle_inner(&self, req: Request) -> Response {
        let result = match req {
            Request::Hello { .. } => Ok(Response::Hello {
                version: PROTOCOL_VERSION,
            }),
            Request::Engines => Ok(Response::Engines {
                available: self.platform.engines().to_vec(),
            }),
            Request::Status => self.status(),
            Request::Interfaces => self
                .platform
                .interfaces()
                .map(|interfaces| Response::Interfaces { interfaces })
                .map_err(|e| e.to_string()),
            Request::ImportTunnel { name, conf } => self.import(&name, &conf),
            Request::RemoveTunnel { name } => self.remove(&name),
            Request::SetSettings { name, settings } => self.set_settings(&name, &settings),
            Request::Connect { name } => self.connect(&name),
            Request::Disconnect => self.disconnect(),
            Request::SaveTunnel { name, conf, replaces } => self.save(&name, &conf, replaces.as_deref()),
            Request::GetConfig { name } => self
                .store
                .conf_text(&name)
                .map(|conf| Response::Config { conf })
                .map_err(|e| e.to_string()),
            Request::Routes => self
                .platform
                .route_table()
                .map(|routes| Response::Routes { routes })
                .map_err(|e| e.to_string()),
            Request::DnsCheck => self.dns_check(),
            Request::WaitChange { seen } => Ok(Response::Changed {
                generation: self.wait_change(seen, WAIT_CHANGE_TIMEOUT),
            }),
            Request::History => Ok(Response::History {
                entries: self.history().entries().to_vec(),
            }),
            Request::ClearHistory => {
                self.history().clear();
                Ok(Response::Ok)
            }
            // Only the server loop knows whether it may stop; it answers this itself.
            Request::Shutdown
            | Request::Info
            | Request::Diagnostics
            | Request::Log { .. }
            | Request::CrashReports => Err("handled by the service loop".into()),
            #[cfg(feature = "usage-log")]
            Request::UsageLog
            | Request::SetUsageLog { .. }
            | Request::SetVerbose { .. }
            | Request::ExportUsageLog => Err("handled by the service loop".into()),
        };
        result.unwrap_or_else(|message| Response::Error { message })
    }

    fn dns_check(&self) -> Outcome {
        let resolvers = self.platform.system_resolvers().map_err(|e| e.to_string())?;
        let interfaces = self.platform.interfaces().unwrap_or_default();
        let tunnel = self
            .lock()
            .active
            .as_ref()
            .map(|a| (a.name.clone(), a.session.dns_view()));
        let check = crate::dnscheck::check(
            &resolvers,
            &interfaces,
            tunnel.as_ref().map(|(n, v)| (n.as_str(), v)),
            crate::dnscheck::source_address,
        );
        Ok(Response::DnsCheck { check })
    }

    fn status(&self) -> Outcome {
        *self.status_seen.lock().unwrap_or_else(|e| e.into_inner()) = Some(Instant::now());
        let listing = self.listing()?;
        let state = self.lock();
        let mut tunnels = Vec::new();
        for (name, stored) in listing {
            let active = state.active.as_ref().filter(|a| a.name == name);
            let settings = match active {
                Some(a) => a.settings.clone(),
                None => stored,
            };
            tunnels.push(TunnelStatus {
                state: match active {
                    Some(a) if a.reconnecting => TunnelState::Reconnecting,
                    Some(_) => TunnelState::Connected,
                    None => TunnelState::Disconnected,
                },
                stats: active.and_then(|a| a.session.stats().ok()),
                error: state.errors.get(&name).cloned(),
                connected_since: active.map(|a| a.since),
                latency: active.and_then(|a| a.latency.clone()),
                summary: self.summary(&name),
                settings,
                name,
            });
        }
        Ok(Response::Status { tunnels })
    }

    /// Stored tunnels and their settings, from the cache when nothing changed since.
    fn listing(&self) -> Result<Vec<(String, TunnelSettings)>, String> {
        let mut cache = self.listing.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(l) = cache.as_ref() {
            return Ok(l.clone());
        }
        let l: Vec<_> = self
            .store
            .names()
            .map_err(|e| e.to_string())?
            .into_iter()
            .map(|n| {
                let s = self.store.settings(&n).unwrap_or_default();
                (n, s)
            })
            .collect();
        *cache = Some(l.clone());
        Ok(l)
    }

    /// The `.conf`'s summary, cached: on Windows reading it means a DPAPI decryption, and the
    /// UI asks for the status every couple of seconds.
    fn summary(&self, name: &str) -> Option<TunnelSummary> {
        let mut cache = self.summaries.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(s) = cache.get(name) {
            return Some(s.clone());
        }
        let c = self.store.config(name).ok()?;
        let dns = &c.interface.dns;
        let s = TunnelSummary {
            addresses: c.interface.addresses.iter().map(ToString::to_string).collect(),
            dns: dns
                .servers
                .iter()
                .map(ToString::to_string)
                .chain(dns.search_domains.iter().cloned())
                .collect(),
            endpoint: c
                .peers
                .iter()
                .find_map(|p| p.endpoint.as_ref())
                .map(ToString::to_string),
            allowed_ips: c
                .peers
                .iter()
                .flat_map(|p| p.allowed_ips.iter().map(ToString::to_string))
                .collect(),
            peers: c.peers.len(),
        };
        cache.insert(name.to_owned(), s.clone());
        Some(s)
    }

    fn import(&self, name: &str, conf: &str) -> Outcome {
        self.summaries
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(name);
        self.store.import(name, conf).map_err(|e| e.to_string())?;
        info!(%name, "tunnel imported");
        Ok(Response::Ok)
    }

    /// Editor save: create, update in place, or rename (keeping the settings).
    fn save(&self, name: &str, conf: &str, replaces: Option<&str>) -> Outcome {
        crate::validate_name(name).map_err(|e| e.to_string())?;
        conf.parse::<oxiwg_config::TunnelConfig>()
            .map_err(|e| e.to_string())?;
        match replaces {
            None if self.store.exists(name) => Err(format!("a tunnel named `{name}` already exists")),
            None => self.import(name, conf),
            Some(old) if old == name => self.import(name, conf),
            Some(old) => {
                if self.store.exists(name) {
                    return Err(format!("a tunnel named `{name}` already exists"));
                }
                if self.lock().active.as_ref().is_some_and(|a| a.name == old) {
                    return Err(format!("disconnect `{old}` before renaming it"));
                }
                let settings = self.store.settings(old).map_err(|e| e.to_string())?;
                self.import(name, conf)?;
                self.store
                    .set_settings(name, &settings)
                    .map_err(|e| e.to_string())?;
                self.remove(old)?;
                info!(from = %old, to = %name, "tunnel renamed");
                Ok(Response::Ok)
            }
        }
    }

    fn remove(&self, name: &str) -> Outcome {
        let mut state = self.lock();
        if state.active.as_ref().is_some_and(|a| a.name == name) {
            self.take_down(&mut state, EndReason::Removed)?;
        }
        self.store.remove(name).map_err(|e| e.to_string())?;
        self.summaries
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(name);
        state.errors.remove(name);
        info!(%name, "tunnel removed");
        Ok(Response::Ok)
    }

    fn set_settings(&self, name: &str, settings: &TunnelSettings) -> Outcome {
        if let Some(e) = settings.engine
            && !self.platform.engines().contains(&e)
        {
            return Err(format!("the {e} engine is not available on this system"));
        }
        self.store
            .set_settings(name, settings)
            .map_err(|e| e.to_string())?;
        let mut state = self.lock();
        let State { active, errors } = &mut *state;
        let Some(a) = active.as_mut().filter(|a| a.name == name) else {
            return Ok(Response::Ok);
        };
        if a.settings.latency_target != settings.latency_target {
            a.latency = None;
            a.probes = crate::latency::Tracker::default();
            a.next_ping = Instant::now();
        }
        // Another engine needs a new session; everything else applies to the one that is up,
        // so changing a setting never needs a manual reconnect.
        if settings.engine.is_some_and(|e| e != a.session.engine()) {
            drop(state);
            info!(%name, "engine changed; reconnecting");
            return self.connect_as(name, EndReason::SettingsChanged);
        }
        let old = std::mem::replace(&mut a.settings, settings.clone());
        match a.session.update_options(&options(settings)) {
            Ok(rebuilt) => {
                if rebuilt {
                    info!(%name, "settings applied to the tunnel that is up");
                    oxiwg_reports::usage!("settings_applied", {
                        "tunnel": name,
                        "changed": changed_settings(&old, settings),
                        "dns_protected": a.session.dns_view().dns_protected,
                        "kill_switch_on": a.session.dns_view().kill_switch,
                    });
                }
                errors.remove(name);
            }
            Err(e) => {
                // Like a failed reconnect: the health check retries with backoff.
                warn!(%name, error = %e, "could not apply the new settings; retrying");
                oxiwg_reports::usage!("reconnect_failed", {
                    "tunnel": name, "cause": "settings", "attempt": 0, "error": e.to_string(),
                });
                a.reconnecting = true;
                a.attempt = 0;
                a.next_check = Instant::now();
                errors.insert(name.to_owned(), e.to_string());
            }
        }
        Ok(Response::Ok)
    }

    fn connect(&self, name: &str) -> Outcome {
        self.connect_as(name, EndReason::Replaced)
    }

    /// Connects `name`; a tunnel that is up goes down first, recorded as `replaced`.
    fn connect_as(&self, name: &str, replaced: EndReason) -> Outcome {
        let config = self.store.config(name).map_err(|e| e.to_string())?;
        let settings = self.store.settings(name).map_err(|e| e.to_string())?;
        // "Auto" tries the system's engines in order of preference, skipping the ones whose
        // driver is missing (e.g. no wireguard kernel module).
        let candidates: Vec<Engine> = match settings.engine {
            Some(e) => vec![e],
            None => self.platform.engines().to_vec(),
        };
        let mut state = self.lock();
        if state.active.is_some() {
            self.take_down(&mut state, replaced)?;
        }
        let mut last_error = String::from("this system offers no engine");
        let started = Instant::now();
        for (i, &engine) in candidates.iter().enumerate() {
            match TunnelSession::up(self.platform.as_ref(), name, &config, engine, &options(&settings)) {
                Ok(session) => {
                    oxiwg_reports::usage!("connect", {
                        "tunnel": name,
                        "engine": engine.to_string(),
                        "engine_auto": settings.engine.is_none(),
                        "kill_switch": settings.kill_switch,
                        "dns_protection": settings.dns_protection,
                        "allow_lan": settings.allow_lan,
                        "allowed_adapters": settings.allowed_interfaces.len(),
                        "reconnect": settings.reconnect,
                        "peers": config.peers.len(),
                        "full_tunnel": config.is_full_tunnel(),
                        // What the firewall actually does (full tunnel always protects DNS).
                        "dns_protected": session.dns_view().dns_protected,
                        "kill_switch_on": session.dns_view().kill_switch,
                        "took_ms": started.elapsed().as_millis() as u64,
                    });
                    state.errors.remove(name);
                    state.active = Some(Active {
                        name: name.to_owned(),
                        settings,
                        session,
                        reconnecting: false,
                        attempt: 0,
                        next_check: Instant::now() + HEALTH_INTERVAL,
                        since: SystemTime::now(),
                        reconnects: 0,
                        latency: None,
                        probes: crate::latency::Tracker::default(),
                        next_ping: Instant::now(),
                        #[cfg(feature = "usage-log")]
                        usage: crate::usage::Window::default(),
                    });
                    return Ok(Response::Ok);
                }
                Err(e @ (PlatformError::MissingDriver(_) | PlatformError::EngineUnavailable(_)))
                    if i + 1 < candidates.len() =>
                {
                    info!(%name, %engine, error = %e, "engine unavailable; trying the next one");
                    oxiwg_reports::usage!("engine_unavailable", {
                        "tunnel": name, "engine": engine.to_string(), "error": e.to_string(),
                    });
                    last_error = e.to_string();
                }
                Err(e) => {
                    last_error = e.to_string();
                    warn!(%name, %engine, error = %last_error, "could not connect");
                    break;
                }
            }
        }
        state.errors.insert(name.to_owned(), last_error.clone());
        oxiwg_reports::usage!("connect_failed", {
            "tunnel": name,
            "engines": candidates.iter().map(ToString::to_string).collect::<Vec<_>>(),
            "error": &last_error,
            "took_ms": started.elapsed().as_millis() as u64,
        });
        let now = SystemTime::now();
        self.history().add(HistoryEntry {
            tunnel: name.to_owned(),
            engine: None,
            started: now,
            ended: now,
            rx_bytes: 0,
            tx_bytes: 0,
            reconnects: 0,
            outcome: EndReason::Failed {
                error: last_error.clone(),
            },
        });
        Err(last_error)
    }

    fn disconnect(&self) -> Outcome {
        self.take_down(&mut self.lock(), EndReason::Disconnected)?;
        Ok(Response::Ok)
    }

    /// Brings the active tunnel down and records it in the history.
    fn take_down(&self, state: &mut State, reason: EndReason) -> Result<(), String> {
        let Some(a) = state.active.take() else {
            return Ok(());
        };
        info!(name = %a.name, "disconnecting");
        let (rx_bytes, tx_bytes) = a.session.stats().map_or((0, 0), |s| {
            s.peers
                .iter()
                .fold((0, 0), |(r, t), p| (r + p.rx_bytes, t + p.tx_bytes))
        });
        oxiwg_reports::usage!("disconnect", {
            "tunnel": &a.name,
            "engine": a.session.engine().to_string(),
            "reason": format!("{reason:?}"),
            "duration_s": a.since.elapsed().map_or(0, |d| d.as_secs()),
            "rx_bytes": rx_bytes,
            "tx_bytes": tx_bytes,
            "reconnects": a.reconnects,
        });
        self.history().add(HistoryEntry {
            tunnel: a.name.clone(),
            engine: Some(a.session.engine()),
            started: a.since,
            ended: SystemTime::now(),
            rx_bytes,
            tx_bytes,
            reconnects: a.reconnects,
            outcome: reason,
        });
        a.session.down().map_err(|e| e.to_string())
    }

    /// Connects the first tunnel marked `auto_connect`, if any. Call once at startup.
    pub fn auto_connect(&self) {
        let Ok(names) = self.store.names() else { return };
        let Some(name) = names
            .into_iter()
            .find(|n| self.store.settings(n).is_ok_and(|s| s.auto_connect))
        else {
            return;
        };
        info!(%name, "connecting at startup");
        if let Err(e) = self.connect(&name) {
            warn!(%name, error = %e, "could not connect at startup");
        }
        self.bump();
    }

    /// Health check of the active tunnel; call every few seconds. Does nothing until the
    /// tunnel's next check is due.
    pub fn tick(&self, now: Instant) {
        if self.tick_inner(now) {
            self.bump();
        }
    }

    /// The health check; `true` if what a client shows changed (reconnecting, errors).
    fn tick_inner(&self, now: Instant) -> bool {
        let mut state = self.lock();
        let State { active, errors } = &mut *state;
        let Some(a) = active.as_mut().filter(|a| now >= a.next_check) else {
            return false;
        };
        let before = (a.reconnecting, a.reconnects, errors.get(&a.name).cloned());
        let result = if a.reconnecting {
            a.session.reconnect().map(|()| Health::Healthy)
        } else {
            a.session.check_health()
        };
        match result {
            Ok(Health::Stale { age }) if !a.settings.reconnect => {
                warn!(name = %a.name, "no recent handshake");
                oxiwg_reports::usage!("handshake_stale", {
                    "tunnel": &a.name, "age_s": age.as_secs(), "reconnect": false,
                });
                a.next_check = now + HEALTH_INTERVAL;
            }
            Ok(health) => {
                if a.reconnecting {
                    info!(name = %a.name, "reconnected");
                    a.reconnects += 1;
                    oxiwg_reports::usage!("reconnect", {
                        "tunnel": &a.name, "cause": "retry", "attempt": a.attempt, "ok": true,
                    });
                } else if let Health::Stale { age } = health {
                    // check_health reconnected it.
                    oxiwg_reports::usage!("reconnect", {
                        "tunnel": &a.name, "cause": "stale_handshake", "age_s": age.as_secs(), "ok": true,
                    });
                }
                errors.remove(&a.name);
                a.reconnecting = false;
                a.attempt = 0;
                a.next_check = now + HEALTH_INTERVAL;
            }
            Err(e) => {
                let wait = backoff(a.attempt);
                a.attempt += 1;
                a.reconnecting = true;
                a.next_check = now + wait;
                warn!(name = %a.name, error = %e, retry_secs = wait.as_secs(), "could not reconnect");
                oxiwg_reports::usage!("reconnect_failed", {
                    "tunnel": &a.name,
                    "cause": if before.0 { "retry" } else { "health_check" },
                    "attempt": a.attempt,
                    "retry_s": wait.as_secs(),
                    "error": e.to_string(),
                });
                errors.insert(a.name.clone(), e.to_string());
            }
        }
        before != (a.reconnecting, a.reconnects, errors.get(&a.name).cloned())
    }

    /// Whether latency should be measured now: a tunnel is up and a client is watching.
    pub fn latency_wanted(&self, now: Instant) -> bool {
        // The usage log summarizes latency every minute, watched or not.
        #[cfg(feature = "usage-log")]
        if oxiwg_reports::usage::enabled() {
            return self.lock().active.is_some();
        }
        let seen = *self.status_seen.lock().unwrap_or_else(|e| e.into_inner());
        seen.is_some_and(|t| now.saturating_duration_since(t) < LATENCY_WATCH) && self.lock().active.is_some()
    }

    /// Measures the active tunnel's latency when due (every [`PING_INTERVAL`]). Call from the
    /// service's background loop; the ping runs without holding the state lock.
    pub fn probe_latency(&self, now: Instant) {
        if !self.latency_wanted(now) {
            return;
        }
        let (name, setting, last_probe) = {
            let state = self.lock();
            let Some(a) = state
                .active
                .as_ref()
                .filter(|a| now >= a.next_ping && !a.reconnecting)
            else {
                return;
            };
            // The probe that answered last time, for the same target.
            let last_probe = a.latency.as_ref().filter(|l| l.rtt_us.is_some()).map(|l| l.probe);
            (a.name.clone(), a.settings.latency_target.clone(), last_probe)
        };
        let auto = setting.as_deref().is_none_or(|t| t.trim().is_empty());
        let summary = self.summary(&name);
        let target = if auto {
            summary.as_ref().and_then(crate::latency::auto_target)
        } else {
            setting.as_deref().and_then(crate::latency::resolve)
        };
        let probe = target.map(|ip| {
            let is_dns = summary
                .as_ref()
                .is_some_and(|s| s.dns.iter().any(|d| d.parse::<IpAddr>() == Ok(ip)));
            self.measure(ip, auto, is_dns, last_probe)
        });
        let mut state = self.lock();
        if let Some(a) = state.active.as_mut().filter(|a| a.name == name) {
            let recorded = probe.map(|p| a.probes.record(p));
            #[cfg(feature = "usage-log")]
            a.usage
                .latency(recorded.as_ref().map(|(l, sample)| (*sample, l.probe)));
            a.latency = recorded.map(|(l, _)| l);
            a.next_ping = Instant::now() + PING_INTERVAL;
        }
    }

    /// One latency measurement to `ip`: the probes of [`crate::latency::probe_order`] in turn,
    /// until one answers. With none answering, the errors say why.
    fn measure(
        &self,
        ip: IpAddr,
        auto: bool,
        is_dns: bool,
        last: Option<LatencyProbe>,
    ) -> crate::latency::Probe {
        let mut errors = Vec::new();
        for probe in crate::latency::probe_order(is_dns, last) {
            let rtt = match probe {
                LatencyProbe::Icmp => self.platform.ping(ip, PING_TIMEOUT).map_err(|e| e.to_string()),
                LatencyProbe::Tcp(port) => {
                    crate::latency::tcp_rtt(ip, port, PING_TIMEOUT).map_err(|e| e.to_string())
                }
            };
            match rtt {
                Ok(d) => {
                    if !errors.is_empty() {
                        debug!(target = %ip, %probe, failed = ?errors, "latency probe fell back");
                    }
                    return crate::latency::Probe {
                        target: ip,
                        auto,
                        probe,
                        rtt: Ok(d),
                    };
                }
                Err(e) => errors.push(format!("{probe}: {e}")),
            }
        }
        let error = errors.join("; ");
        debug!(target = %ip, %error, "latency probe got no reply");
        crate::latency::Probe {
            target: ip,
            auto,
            probe: last.unwrap_or_default(),
            rtt: Err(error),
        }
    }

    /// Signals that the machine just woke up, so the next check gets its grace period.
    pub fn note_wake(&self) {
        if let Some(a) = self.lock().active.as_mut() {
            a.session.note_wake();
        }
    }

    /// Brings the active tunnel down. Call before exiting.
    pub fn shutdown(&self) {
        if let Err(e) = self.take_down(&mut self.lock(), EndReason::ServiceStopped) {
            warn!(error = %e, "error while shutting down");
        }
    }
}

/// Usage-log build: the per-minute summary and the export's tunnel list.
#[cfg(feature = "usage-log")]
impl Daemon {
    /// Records a `minute` event for the active tunnel (traffic, latency, handshake age) and a
    /// `network_change` event when the system's adapters changed. Call every
    /// [`USAGE_SUMMARY_INTERVAL`](crate::USAGE_SUMMARY_INTERVAL).
    pub fn usage_summary(&self) {
        if !oxiwg_reports::usage::enabled() {
            return;
        }
        let now = SystemTime::now();
        let last = self
            .last_summary
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .replace(now);
        if let Some(gap) = last.and_then(|l| now.duration_since(l).ok())
            && gap > crate::USAGE_SUMMARY_INTERVAL * 3 / 2
        {
            // No summary for longer than one interval: the machine slept (or the service
            // was stalled), which is when tunnels usually break.
            oxiwg_reports::usage!("sleep", {
                "missed_s": gap.saturating_sub(crate::USAGE_SUMMARY_INTERVAL).as_secs(),
                "tunnel_up": self.lock().active.is_some(),
            });
        }
        if let Ok(list) = self.platform.interfaces() {
            let now: std::collections::BTreeSet<String> = list.into_iter().map(|i| i.name).collect();
            let mut seen = self.adapters.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(before) = seen.as_ref()
                && *before != now
            {
                oxiwg_reports::usage!("network_change", {
                    "added": now.difference(before).collect::<Vec<_>>(),
                    "removed": before.difference(&now).collect::<Vec<_>>(),
                });
            }
            *seen = Some(now);
        }

        let mut state = self.lock();
        let Some(a) = state.active.as_mut() else { return };
        let stats = a.session.stats().ok();
        let (rx, tx) = stats.as_ref().map_or((0, 0), |s| {
            s.peers
                .iter()
                .fold((0, 0), |(r, t), p| (r + p.rx_bytes, t + p.tx_bytes))
        });
        let handshake_age = stats
            .as_ref()
            .and_then(|s| s.peers.iter().filter_map(|p| p.last_handshake).max())
            .and_then(|t| t.elapsed().ok())
            .map(|d| d.as_secs());
        let summary = a.usage.take(rx, tx);
        oxiwg_reports::usage!("minute", {
            "tunnel": &a.name,
            "engine": a.session.engine().to_string(),
            "state": if a.reconnecting { "reconnecting" } else { "connected" },
            "rx_bytes": summary.rx_bytes,
            "tx_bytes": summary.tx_bytes,
            "rx_kbit_s": summary.rx_kbit_s,
            "tx_kbit_s": summary.tx_kbit_s,
            "latency": summary.latency,
            "handshake_age_s": handshake_age,
        });
    }

    /// Every stored tunnel's `.conf` text (with keys: the caller anonymizes it).
    pub fn stored_confs(&self) -> Vec<(String, String)> {
        self.store
            .names()
            .unwrap_or_default()
            .into_iter()
            .filter_map(|n| self.store.conf_text(&n).ok().map(|c| (n, c)))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use oxiwg_platform::stub::Unimplemented;
    use oxiwg_platform::{Dns, Firewall, Routes, TunnelBackend};

    struct NoSystem;

    impl Platform for NoSystem {
        fn engines(&self) -> &'static [Engine] {
            &[]
        }
        fn backend(&self, _: Engine) -> oxiwg_platform::Result<Box<dyn TunnelBackend>> {
            Err(PlatformError::NotImplemented("engines"))
        }
        fn routes(&self) -> Box<dyn Routes> {
            Box::new(Unimplemented)
        }
        fn dns(&self) -> Box<dyn Dns> {
            Box::new(Unimplemented)
        }
        fn firewall(&self) -> Box<dyn Firewall> {
            Box::new(Unimplemented)
        }
    }

    const CONF: &str = "[Interface]\nPrivateKey = yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=\n\
                        Address = 10.0.0.2/32\n[Peer]\n\
                        PublicKey = xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=\nAllowedIPs = 0.0.0.0/0\n";

    fn daemon() -> (std::sync::Arc<Daemon>, std::path::PathBuf) {
        // Only characters valid in a Windows file name (Instant's Debug has ':' and braces).
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let dir = std::env::temp_dir().join(format!("oxiwg-daemon-test-{}-{nanos}", std::process::id()));
        let store = Store::open(dir.join("tunnels")).unwrap();
        (std::sync::Arc::new(Daemon::new(Box::new(NoSystem), store)), dir)
    }

    fn names(d: &Daemon) -> Vec<String> {
        match d.handle(Request::Status) {
            Response::Status { tunnels } => tunnels.into_iter().map(|t| t.name).collect(),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn a_change_wakes_waiters_and_refreshes_the_listing() {
        let (d, dir) = daemon();
        assert!(names(&d).is_empty());
        // Nothing changed: the wait times out with the same generation.
        assert_eq!(d.wait_change(0, Duration::from_millis(50)), 0);

        let waiter = {
            let d = d.clone();
            std::thread::spawn(move || {
                let start = Instant::now();
                (d.wait_change(0, Duration::from_secs(10)), start.elapsed())
            })
        };
        std::thread::sleep(Duration::from_millis(100));
        let r = d.handle(Request::ImportTunnel {
            name: "home".into(),
            conf: CONF.into(),
        });
        assert_eq!(r, Response::Ok);
        let (generation, waited) = waiter.join().unwrap();
        assert_eq!(generation, 1);
        assert!(waited < Duration::from_secs(5));
        // The cached listing was dropped with the change.
        assert_eq!(names(&d), ["home"]);
        // Read-only requests don't count as changes.
        d.handle(Request::Status);
        assert_eq!(d.wait_change(1, Duration::from_millis(50)), 1);
        let _ = std::fs::remove_dir_all(dir);
    }
}
