//! The daemon against a fake platform and a temporary store.

use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use ipnet::IpNet;
use oxiwg_config::{DnsSetting, TunnelConfig};
use oxiwg_daemon::{Daemon, HEALTH_INTERVAL, Store};
use oxiwg_ipc::{Request, Response, TunnelSettings, TunnelState, TunnelStatus};
use oxiwg_platform::{
    Dns, Engine, Firewall, FirewallPolicy, PeerStats, Platform, PlatformError, Result, Route, Routes,
    TunnelBackend, TunnelStats,
};

type Log = Arc<Mutex<Vec<String>>>;

#[derive(Clone, Default)]
struct Fake {
    log: Log,
    /// Makes `down` fail, or take this long.
    fail_down: Arc<Mutex<bool>>,
    slow_down: Arc<Mutex<std::time::Duration>>,
    /// Offers the TAP engine too.
    has_tap: Arc<Mutex<bool>>,
    /// No route to the server.
    offline: Arc<Mutex<bool>>,
    /// Makes `up` fail, to simulate a broken engine or network.
    fail_up: Arc<Mutex<bool>>,
    /// Bytes the engine that is up has moved each way; a new engine starts from zero.
    traffic: Arc<Mutex<u64>>,
}

struct FakeBackend(Fake, Option<String>, Engine);

impl TunnelBackend for FakeBackend {
    fn engine(&self) -> Engine {
        self.2
    }
    fn up(&mut self, c: &TunnelConfig) -> Result<()> {
        if *self.0.fail_up.lock().unwrap() {
            return Err(PlatformError::Other("no network".into()));
        }
        let addr = c.interface.addresses[0].to_string();
        self.0.log.lock().unwrap().push(format!("up {addr}"));
        *self.0.traffic.lock().unwrap() = 0;
        self.1 = Some(addr);
        Ok(())
    }
    fn down(&mut self) -> Result<()> {
        std::thread::sleep(*self.0.slow_down.lock().unwrap());
        if *self.0.fail_down.lock().unwrap() {
            return Err(PlatformError::Other("driver error".into()));
        }
        let addr = self.1.take().unwrap_or_default();
        self.0.log.lock().unwrap().push(format!("down {addr}"));
        Ok(())
    }
    fn set_config(&mut self, _: &TunnelConfig) -> Result<()> {
        Ok(())
    }
    fn stats(&self) -> Result<TunnelStats> {
        let bytes = *self.0.traffic.lock().unwrap();
        let mut peer = PeerStats::new(&oxiwg_config::Key([0; 32]));
        peer.rx_bytes = bytes;
        peer.tx_bytes = bytes;
        Ok(TunnelStats { peers: vec![peer] })
    }
    fn interface_index(&self) -> Option<u64> {
        Some(7)
    }
}

struct Nop;
struct FakeRoutes(Arc<Mutex<bool>>);
impl Routes for FakeRoutes {
    fn set_addresses(&mut self, _: u64, _: &[IpNet]) -> Result<()> {
        Ok(())
    }
    fn add(&mut self, _: &Route) -> Result<()> {
        Ok(())
    }
    fn remove(&mut self, _: &Route) -> Result<()> {
        Ok(())
    }
    fn physical_route_to(&self, _: std::net::IpAddr) -> Result<Route> {
        if *self.0.lock().unwrap() {
            return Err(PlatformError::NoNetwork);
        }
        Ok(Route {
            destination: "0.0.0.0/0".parse().unwrap(),
            gateway: None,
            interface_index: 1,
            metric: None,
        })
    }
}
impl Dns for Nop {
    fn apply(&mut self, _: u64, _: &DnsSetting) -> Result<()> {
        Ok(())
    }
    fn restore(&mut self) -> Result<()> {
        Ok(())
    }
}

struct FakeFirewall(Log, bool);
impl Firewall for FakeFirewall {
    fn enable(&mut self, p: &FirewallPolicy) -> Result<()> {
        self.0.lock().unwrap().push(format!("fw ks={}", p.kill_switch));
        self.1 = true;
        Ok(())
    }
    fn disable(&mut self) -> Result<()> {
        if std::mem::take(&mut self.1) {
            self.0.lock().unwrap().push("fw off".into());
        }
        Ok(())
    }
    fn is_enabled(&self) -> bool {
        self.1
    }
}

impl Platform for Fake {
    /// Kernel is preferred but its driver is "missing", so "auto" must fall back to Userspace.
    fn engines(&self) -> &'static [Engine] {
        if *self.has_tap.lock().unwrap() {
            return &[Engine::Kernel, Engine::Userspace, Engine::Tap];
        }
        &[Engine::Kernel, Engine::Userspace]
    }
    fn backend(&self, e: Engine) -> Result<Box<dyn TunnelBackend>> {
        match e {
            Engine::Userspace | Engine::Tap => Ok(Box::new(FakeBackend(self.clone(), None, e))),
            Engine::Kernel => Err(PlatformError::MissingDriver("wireguard module".into())),
        }
    }
    fn routes(&self) -> Box<dyn Routes> {
        Box::new(FakeRoutes(self.offline.clone()))
    }
    fn dns(&self) -> Box<dyn Dns> {
        Box::new(Nop)
    }
    fn firewall(&self) -> Box<dyn Firewall> {
        Box::new(FakeFirewall(self.log.clone(), false))
    }
}

const KEY: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";

fn conf(addr: &str) -> String {
    format!(
        "[Interface]\nPrivateKey={KEY}\nAddress={addr}\n[Peer]\nPublicKey={KEY}\nAllowedIPs=10.9.0.0/16\n\
         Endpoint=203.0.113.10:51820\n"
    )
}

struct Fixture {
    daemon: Daemon,
    fake: Fake,
    dir: PathBuf,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn fixture(test: &str) -> Fixture {
    let dir = std::env::temp_dir().join(format!("oxiwg-daemon-{test}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let fake = Fake::default();
    let daemon = Daemon::new(Box::new(fake.clone()), Store::open(dir.join("tunnels")).unwrap());
    Fixture { daemon, fake, dir }
}

fn ok(d: &Daemon, req: Request) {
    assert_eq!(d.handle(req), Response::Ok);
}

fn err(d: &Daemon, req: Request) -> String {
    match d.handle(req) {
        Response::Error { message } => message,
        other => panic!("expected an error, got {other:?}"),
    }
}

fn status(d: &Daemon) -> Vec<TunnelStatus> {
    match d.handle(Request::Status) {
        Response::Status { tunnels } => tunnels,
        other => panic!("{other:?}"),
    }
}

fn import(d: &Daemon, name: &str, addr: &str) {
    ok(
        d,
        Request::ImportTunnel {
            name: name.into(),
            conf: conf(addr),
        },
    );
}

#[test]
fn import_validates_name_and_config() {
    let f = fixture("import");
    import(&f.daemon, "home", "10.0.0.2/32");
    assert!(
        err(
            &f.daemon,
            Request::ImportTunnel {
                name: "../x".into(),
                conf: conf("10.0.0.2/32")
            }
        )
        .contains("invalid tunnel name")
    );
    assert!(
        err(
            &f.daemon,
            Request::ImportTunnel {
                name: "bad".into(),
                conf: "[Peer]\n".into()
            }
        )
        .contains("invalid configuration")
    );
    let s = status(&f.daemon);
    assert_eq!(s.len(), 1);
    assert_eq!(
        (s[0].name.as_str(), s[0].state),
        ("home", TunnelState::Disconnected)
    );
    assert_eq!(s[0].settings, TunnelSettings::default());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(f.dir.join("tunnels/home.conf"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(
            mode & 0o777,
            0o600,
            "the private key is only readable by the service"
        );
    }
}

#[test]
fn connecting_another_tunnel_disconnects_the_first() {
    let f = fixture("switch");
    import(&f.daemon, "home", "10.0.0.2/32");
    import(&f.daemon, "work", "10.1.0.2/32");
    ok(&f.daemon, Request::Connect { name: "home".into() });
    ok(&f.daemon, Request::Connect { name: "work".into() });
    let s = status(&f.daemon);
    assert_eq!(s[0].state, TunnelState::Disconnected);
    assert_eq!(s[1].state, TunnelState::Connected);
    assert!(s[1].stats.is_some());
    ok(&f.daemon, Request::Disconnect);
    assert_eq!(
        *f.fake.log.lock().unwrap(),
        [
            "up 10.0.0.2/32",
            "down 10.0.0.2/32",
            "up 10.1.0.2/32",
            "down 10.1.0.2/32"
        ]
    );
}

#[test]
fn settings_are_stored_and_used_on_connect() {
    let f = fixture("settings");
    import(&f.daemon, "home", "10.0.0.2/32");
    let settings = TunnelSettings {
        kill_switch: true,
        allowed_interfaces: vec![12],
        ..Default::default()
    };
    ok(
        &f.daemon,
        Request::SetSettings {
            name: "home".into(),
            settings: settings.clone(),
        },
    );
    assert!(
        err(
            &f.daemon,
            Request::SetSettings {
                name: "home".into(),
                settings: TunnelSettings {
                    engine: Some(Engine::Tap),
                    ..Default::default()
                },
            }
        )
        .contains("not available")
    );
    assert!(
        err(
            &f.daemon,
            Request::SetSettings {
                name: "nope".into(),
                settings: settings.clone()
            }
        )
        .contains("no tunnel named")
    );
    // Re-importing keeps the settings.
    import(&f.daemon, "home", "10.0.0.3/32");
    assert_eq!(status(&f.daemon)[0].settings, settings);
    ok(&f.daemon, Request::Connect { name: "home".into() });
    assert!(f.fake.log.lock().unwrap().contains(&"fw ks=true".to_string()));
    f.daemon.shutdown();
    assert_eq!(
        f.fake.log.lock().unwrap().last().map(String::as_str),
        Some("fw off")
    );
}

#[test]
fn removing_the_active_tunnel_disconnects_it() {
    let f = fixture("remove");
    import(&f.daemon, "home", "10.0.0.2/32");
    ok(&f.daemon, Request::Connect { name: "home".into() });
    ok(&f.daemon, Request::RemoveTunnel { name: "home".into() });
    assert!(status(&f.daemon).is_empty());
    assert_eq!(
        f.fake.log.lock().unwrap().last().map(String::as_str),
        Some("down 10.0.0.2/32")
    );
    assert!(err(&f.daemon, Request::Connect { name: "home".into() }).contains("no tunnel named"));
}

#[test]
fn connect_errors_are_reported_in_status() {
    let f = fixture("errors");
    import(&f.daemon, "home", "10.0.0.2/32");
    *f.fake.fail_up.lock().unwrap() = true;
    assert!(err(&f.daemon, Request::Connect { name: "home".into() }).contains("no network"));
    assert!(
        status(&f.daemon)[0]
            .error
            .as_deref()
            .unwrap()
            .contains("no network")
    );
    *f.fake.fail_up.lock().unwrap() = false;
    ok(&f.daemon, Request::Connect { name: "home".into() });
    assert_eq!(status(&f.daemon)[0].error, None);
}

#[test]
fn a_chosen_engine_does_not_fall_back() {
    let f = fixture("engine");
    import(&f.daemon, "home", "10.0.0.2/32");
    let kernel = TunnelSettings {
        engine: Some(Engine::Kernel),
        ..Default::default()
    };
    ok(
        &f.daemon,
        Request::SetSettings {
            name: "home".into(),
            settings: kernel,
        },
    );
    assert!(err(&f.daemon, Request::Connect { name: "home".into() }).contains("wireguard module"));
    assert!(f.fake.log.lock().unwrap().is_empty());
}

#[test]
fn health_check_keeps_a_fresh_tunnel_connected() {
    let f = fixture("health");
    import(&f.daemon, "home", "10.0.0.2/32");
    ok(&f.daemon, Request::Connect { name: "home".into() });
    let now = Instant::now();
    f.daemon.tick(now); // not due yet
    // Due: the tunnel came up less than 180 s ago, so no reconnect even without a handshake.
    f.daemon.tick(now + HEALTH_INTERVAL);
    assert_eq!(status(&f.daemon)[0].state, TunnelState::Connected);
    assert_eq!(*f.fake.log.lock().unwrap(), ["up 10.0.0.2/32"]);
}

#[test]
fn auto_connect_brings_up_the_marked_tunnel() {
    let f = fixture("auto");
    import(&f.daemon, "a", "10.0.0.2/32");
    import(&f.daemon, "b", "10.1.0.2/32");
    f.daemon.auto_connect();
    assert!(
        f.fake.log.lock().unwrap().is_empty(),
        "nothing marked, nothing connected"
    );
    ok(
        &f.daemon,
        Request::SetSettings {
            name: "b".into(),
            settings: TunnelSettings {
                auto_connect: true,
                ..Default::default()
            },
        },
    );
    f.daemon.auto_connect();
    let s = status(&f.daemon);
    assert_eq!(s[0].state, TunnelState::Disconnected);
    assert_eq!(s[1].state, TunnelState::Connected);
}

#[test]
fn settings_apply_to_the_tunnel_that_is_up() {
    let f = fixture("live-settings");
    import(&f.daemon, "home", "10.0.0.2/32");
    ok(&f.daemon, Request::Connect { name: "home".into() });
    let set = |settings: TunnelSettings| {
        ok(
            &f.daemon,
            Request::SetSettings {
                name: "home".into(),
                settings,
            },
        );
    };
    let log_len = || f.fake.log.lock().unwrap().len();

    // Only `reconnect` changed: nothing is rebuilt.
    let before = log_len();
    set(TunnelSettings {
        reconnect: false,
        ..Default::default()
    });
    assert_eq!(log_len(), before);

    // The kill switch: rebuilt in place, the new firewall rules applied, no manual reconnect.
    set(TunnelSettings {
        reconnect: false,
        kill_switch: true,
        ..Default::default()
    });
    let log = f.fake.log.lock().unwrap()[before..].to_vec();
    assert_eq!(log, ["down 10.0.0.2/32", "up 10.0.0.2/32", "fw ks=true"]);
    let s = &status(&f.daemon)[0];
    assert_eq!(s.state, TunnelState::Connected);
    assert!(s.settings.kill_switch);
    f.daemon.shutdown();
}

#[test]
fn history_keeps_the_bytes_from_before_a_live_settings_change() {
    let f = fixture("history-bytes");
    // The history file sits next to the store, shared with other tests and earlier runs:
    // only this run's entries for a name of its own count.
    let t0 = std::time::SystemTime::now();
    import(&f.daemon, "bytes-kept", "10.0.0.2/32");
    ok(
        &f.daemon,
        Request::Connect {
            name: "bytes-kept".into(),
        },
    );
    *f.fake.traffic.lock().unwrap() = 5000;
    // Rebuilds the engine, whose counters restart from zero.
    ok(
        &f.daemon,
        Request::SetSettings {
            name: "bytes-kept".into(),
            settings: TunnelSettings {
                kill_switch: true,
                ..Default::default()
            },
        },
    );
    *f.fake.traffic.lock().unwrap() = 70;
    ok(&f.daemon, Request::Disconnect);
    let Response::History { entries } = f.daemon.handle(Request::History) else {
        panic!("expected the history");
    };
    let ours: Vec<_> = entries
        .iter()
        .filter(|e| e.tunnel == "bytes-kept" && e.started >= t0)
        .collect();
    assert_eq!(ours.len(), 1, "one session: {ours:?}");
    assert_eq!((ours[0].rx_bytes, ours[0].tx_bytes), (5070, 5070));
    f.daemon.shutdown();
}

fn history(d: &Daemon) -> Vec<oxiwg_ipc::HistoryEntry> {
    match d.handle(Request::History) {
        Response::History { entries } => entries,
        other => panic!("{other:?}"),
    }
}

fn change_engine(d: &Daemon, engine: Engine) -> Response {
    let settings = TunnelSettings {
        engine: Some(engine),
        ..Default::default()
    };
    d.handle(Request::SetSettings {
        name: "t".into(),
        settings,
    })
}

#[test]
fn engine_change_goes_on_when_the_old_engine_fails_to_close() {
    let f = fixture("fail-down");
    *f.fake.has_tap.lock().unwrap() = true;
    import(&f.daemon, "t", "10.9.0.2/32");
    ok(&f.daemon, Request::Connect { name: "t".into() });
    *f.fake.fail_down.lock().unwrap() = true;
    assert_eq!(change_engine(&f.daemon, Engine::Tap), Response::Ok);
    assert_eq!(status(&f.daemon)[0].state, TunnelState::Connected);
}

#[test]
fn status_answers_while_an_engine_is_slow_to_close() {
    let f = fixture("slow-down");
    import(&f.daemon, "t", "10.9.0.2/32");
    ok(&f.daemon, Request::Connect { name: "t".into() });
    *f.fake.slow_down.lock().unwrap() = std::time::Duration::from_secs(4);
    std::thread::scope(|s| {
        s.spawn(|| ok(&f.daemon, Request::Disconnect));
        std::thread::sleep(std::time::Duration::from_millis(300));
        let started = Instant::now();
        let t = status(&f.daemon);
        assert!(started.elapsed() < std::time::Duration::from_secs(3));
        assert_eq!((t.len(), t[0].state), (1, TunnelState::Connecting));
    });
    assert_eq!(status(&f.daemon)[0].state, TunnelState::Disconnected);
}

#[test]
fn connects_by_itself_once_there_is_a_network() {
    let f = fixture("offline");
    import(&f.daemon, "t", "10.9.0.2/32");
    *f.fake.offline.lock().unwrap() = true;
    let e = err(&f.daemon, Request::Connect { name: "t".into() });
    assert!(e.contains("no network connection"), "{e}");
    assert_eq!(status(&f.daemon)[0].state, TunnelState::Connecting);
    let later = |mins: u64| Instant::now() + std::time::Duration::from_secs(60 * mins);
    f.daemon.tick(later(1));
    assert_eq!(status(&f.daemon)[0].state, TunnelState::Connecting);
    assert_eq!(history(&f.daemon).len(), 1, "one failed attempt, not one per try");
    assert!(f.fake.log.lock().unwrap().is_empty(), "no adapter is created");
    *f.fake.offline.lock().unwrap() = false;
    f.daemon.tick(later(2));
    let t = &status(&f.daemon)[0];
    assert_eq!((t.state, &t.error), (TunnelState::Connected, &None));
    ok(&f.daemon, Request::Disconnect);

    // Disconnecting stops the wait.
    *f.fake.offline.lock().unwrap() = true;
    err(&f.daemon, Request::Connect { name: "t".into() });
    ok(&f.daemon, Request::Disconnect);
    *f.fake.offline.lock().unwrap() = false;
    f.daemon.tick(later(3));
    let t = &status(&f.daemon)[0];
    assert_eq!((t.state, &t.error), (TunnelState::Disconnected, &None));
}

#[test]
fn a_run_that_ends_without_closing_the_tunnel_is_in_the_history() {
    let f = fixture("interrupted");
    import(&f.daemon, "t", "10.9.0.2/32");
    ok(&f.daemon, Request::Connect { name: "t".into() });
    // Like a restarted computer: a new service starts with nothing closed.
    let next = Daemon::new(
        Box::new(f.fake.clone()),
        Store::open(f.dir.join("tunnels")).unwrap(),
    );
    let h = history(&next);
    assert_eq!(h.len(), 1);
    assert_eq!(h[0].outcome, oxiwg_ipc::Outcome::Interrupted);
}
