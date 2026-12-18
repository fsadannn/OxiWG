//! The manager against a fake platform that logs every call.

use std::net::IpAddr;
use std::sync::{Arc, Mutex};

use ipnet::IpNet;
use oxiwg_config::{DnsSetting, TunnelConfig};
use oxiwg_manager::{SessionOptions, TunnelSession};
use oxiwg_platform::{
    Dns, Engine, Firewall, FirewallPolicy, PeerStats, Platform, PlatformError, Result, Route, Routes,
    TunnelBackend, TunnelStats,
};

type Log = Arc<Mutex<Vec<String>>>;

struct Fake {
    log: Log,
    fail_on: Option<&'static str>,
    /// Bytes the engine that is up has received; a new engine starts from zero.
    traffic: Arc<Mutex<u64>>,
}

struct FakeBackend(Log, Arc<Mutex<u64>>);
struct FakeRoutes(Log, Option<&'static str>);
struct FakeDns(Log);
struct FakeFirewall(Log, bool);

impl Firewall for FakeFirewall {
    fn enable(&mut self, p: &FirewallPolicy) -> Result<()> {
        self.0.lock().unwrap().push(format!(
            "fw ks={} dns={} ep={}",
            p.kill_switch,
            p.dns_servers.is_some(),
            p.allowed_endpoints.len()
        ));
        self.1 = true;
        Ok(())
    }
    fn disable(&mut self) -> Result<()> {
        self.0.lock().unwrap().push("fw off".into());
        self.1 = false;
        Ok(())
    }
    fn is_enabled(&self) -> bool {
        self.1
    }
}

impl TunnelBackend for FakeBackend {
    fn engine(&self) -> Engine {
        Engine::Userspace
    }
    fn up(&mut self, _: &TunnelConfig) -> Result<()> {
        self.0.lock().unwrap().push("up".into());
        *self.1.lock().unwrap() = 0;
        Ok(())
    }
    fn down(&mut self) -> Result<()> {
        self.0.lock().unwrap().push("down".into());
        Ok(())
    }
    fn set_config(&mut self, _: &TunnelConfig) -> Result<()> {
        Ok(())
    }
    fn stats(&self) -> Result<TunnelStats> {
        let rx = *self.1.lock().unwrap();
        let mut peer = PeerStats::new(&oxiwg_config::Key([0; 32]));
        peer.rx_bytes = rx;
        peer.tx_bytes = rx / 2;
        Ok(TunnelStats { peers: vec![peer] })
    }
    fn interface_index(&self) -> Option<u64> {
        Some(7)
    }
}

impl Routes for FakeRoutes {
    fn set_addresses(&mut self, i: u64, a: &[IpNet]) -> Result<()> {
        self.0.lock().unwrap().push(format!("addr {i} {}", a.len()));
        Ok(())
    }
    fn clear_addresses(&mut self, i: u64) -> Result<()> {
        self.0.lock().unwrap().push(format!("clear addr {i}"));
        Ok(())
    }
    fn add(&mut self, r: &Route) -> Result<()> {
        let s = format!("+route {}", r.destination);
        if self.1 == Some("add 128.0.0.0/1") && r.destination.to_string() == "128.0.0.0/1" {
            return Err(PlatformError::Other("simulated failure".into()));
        }
        self.0.lock().unwrap().push(s);
        Ok(())
    }
    fn remove(&mut self, r: &Route) -> Result<()> {
        self.0.lock().unwrap().push(format!("-route {}", r.destination));
        Ok(())
    }
    fn physical_route_to(&self, dest: IpAddr) -> Result<Route> {
        Ok(Route {
            destination: dest.into(),
            gateway: Some("192.168.1.1".parse().unwrap()),
            interface_index: 2,
            metric: None,
        })
    }
}

impl Dns for FakeDns {
    fn apply(&mut self, _: u64, d: &DnsSetting) -> Result<()> {
        self.0.lock().unwrap().push(format!("dns {}", d.servers.len()));
        Ok(())
    }
    fn restore(&mut self) -> Result<()> {
        self.0.lock().unwrap().push("dns restore".into());
        Ok(())
    }
}

impl Platform for Fake {
    fn engines(&self) -> &'static [Engine] {
        &[Engine::Userspace]
    }
    fn backend(&self, _: Engine) -> Result<Box<dyn TunnelBackend>> {
        Ok(Box::new(FakeBackend(self.log.clone(), self.traffic.clone())))
    }
    fn routes(&self) -> Box<dyn Routes> {
        Box::new(FakeRoutes(self.log.clone(), self.fail_on))
    }
    fn dns(&self) -> Box<dyn Dns> {
        Box::new(FakeDns(self.log.clone()))
    }
    fn firewall(&self) -> Box<dyn Firewall> {
        Box::new(FakeFirewall(self.log.clone(), false))
    }
}

fn config() -> TunnelConfig {
    let k = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
    format!(
        "[Interface]\nPrivateKey={k}\nAddress=10.0.0.2/24\nDNS=1.1.1.1\n\
         [Peer]\nPublicKey={k}\nAllowedIPs=0.0.0.0/0\nEndpoint=203.0.113.10:51820\n"
    )
    .parse()
    .unwrap()
}

#[test]
fn up_and_down_in_order() {
    let log: Log = Default::default();
    let p = Fake {
        log: log.clone(),
        fail_on: None,
        traffic: Default::default(),
    };
    let s = TunnelSession::up(
        &p,
        "home",
        &config(),
        Engine::Userspace,
        &SessionOptions::default(),
    )
    .unwrap();
    s.down().unwrap();
    assert_eq!(
        *log.lock().unwrap(),
        [
            "up",
            "fw ks=false dns=true ep=1",
            "addr 7 1",
            "+route 203.0.113.10/32",
            "+route 0.0.0.0/1",
            "+route 128.0.0.0/1",
            "dns 1",
            "dns restore",
            "-route 128.0.0.0/1",
            "-route 0.0.0.0/1",
            "-route 203.0.113.10/32",
            "clear addr 7",
            "down",
            "fw off",
        ]
    );
}

#[test]
fn failure_rolls_back_what_was_applied() {
    let log: Log = Default::default();
    let p = Fake {
        log: log.clone(),
        fail_on: Some("add 128.0.0.0/1"),
        traffic: Default::default(),
    };
    assert!(
        TunnelSession::up(
            &p,
            "home",
            &config(),
            Engine::Userspace,
            &SessionOptions::default()
        )
        .is_err()
    );
    assert_eq!(
        *log.lock().unwrap(),
        [
            "up",
            "fw ks=false dns=true ep=1",
            "addr 7 1",
            "+route 203.0.113.10/32",
            "+route 0.0.0.0/1",
            "-route 0.0.0.0/1",
            "-route 203.0.113.10/32",
            "clear addr 7",
            "down",
            "fw off"
        ]
    );
}

#[test]
fn reconnect_keeps_the_kill_switch_on() {
    let log: Log = Default::default();
    let p = Fake {
        log: log.clone(),
        fail_on: None,
        traffic: Default::default(),
    };
    let opts = SessionOptions {
        kill_switch: true,
        ..Default::default()
    };
    let mut s = TunnelSession::up(&p, "home", &config(), Engine::Userspace, &opts).unwrap();
    log.lock().unwrap().clear();
    s.reconnect().unwrap();
    let l = log.lock().unwrap().clone();
    assert!(
        !l.contains(&"fw off".to_string()),
        "the kill switch must stay on while reconnecting: {l:?}"
    );
    assert_eq!(l.first().map(String::as_str), Some("dns restore"));
    assert!(l.contains(&"down".to_string()) && l.contains(&"up".to_string()));
    assert!(l.contains(&"fw ks=true dns=true ep=1".to_string()));
    drop(s);
    assert_eq!(log.lock().unwrap().last().map(String::as_str), Some("fw off"));
}

fn bytes(s: &TunnelSession) -> (u64, u64) {
    let stats = s.stats().unwrap();
    assert_eq!(stats.peers.len(), 1, "one peer, not one per rebuilt engine");
    (stats.peers[0].rx_bytes, stats.peers[0].tx_bytes)
}

#[test]
fn rebuilds_keep_the_session_byte_counters() {
    let p = Fake {
        log: Default::default(),
        fail_on: None,
        traffic: Default::default(),
    };
    let mut s = TunnelSession::up(
        &p,
        "home",
        &config(),
        Engine::Userspace,
        &SessionOptions::default(),
    )
    .unwrap();
    *p.traffic.lock().unwrap() = 1000;
    assert_eq!(bytes(&s), (1000, 500));

    // A live settings change rebuilds the engine, whose counters restart from zero.
    let kill_switch = SessionOptions {
        kill_switch: true,
        ..Default::default()
    };
    assert!(s.update_options(&kill_switch).unwrap());
    assert_eq!(*p.traffic.lock().unwrap(), 0);
    assert_eq!(bytes(&s), (1000, 500));

    *p.traffic.lock().unwrap() = 300;
    s.reconnect().unwrap();
    *p.traffic.lock().unwrap() = 40;
    assert_eq!(bytes(&s), (1340, 670));

    // Only `reconnect` changed: nothing rebuilt, nothing carried twice.
    let reconnect = SessionOptions {
        reconnect: true,
        ..kill_switch
    };
    assert!(!s.update_options(&reconnect).unwrap());
    assert_eq!(bytes(&s), (1340, 670));
}
