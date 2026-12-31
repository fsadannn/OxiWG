//! The mobile tunnel against another engine on this machine. A datagram socket pair stands in
//! for the TUN: it also gives one packet per read, and needs no privileges.
#![cfg(unix)]

use std::net::{IpAddr, Ipv4Addr, UdpSocket};
use std::os::fd::{OwnedFd, RawFd};
use std::os::unix::net::UnixDatagram;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::mpsc::{Receiver, Sender, channel};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use boringtun::x25519::{PublicKey, StaticSecret};
use oxiwg_engine::{EngineOptions, UserspaceEngine};
use oxiwg_mobile::{Host, State, TunFd, Tunnel};

const TIMEOUT: Duration = Duration::from_secs(5);
const PHONE: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 2);
const SERVER: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 1);

struct TestHost {
    states: Mutex<Sender<State>>,
    protected: AtomicU32,
    allow: bool,
}

impl Host for TestHost {
    fn protect(&self, socket: RawFd) -> bool {
        assert!(socket >= 0);
        self.protected.fetch_add(1, Ordering::Relaxed);
        self.allow
    }
    fn resolve(&self, host: &str) -> Option<IpAddr> {
        (host == "server.test").then_some(Ipv4Addr::LOCALHOST.into())
    }
    fn state_changed(&self, state: State) {
        let _ = self.states.lock().unwrap().send(state);
    }
}

fn host(allow: bool) -> (Arc<TestHost>, Receiver<State>) {
    let (tx, rx) = channel();
    let host = TestHost {
        states: Mutex::new(tx),
        protected: AtomicU32::new(0),
        allow,
    };
    (Arc::new(host), rx)
}

fn keypair(seed: u8) -> (String, String) {
    let secret = StaticSecret::from([seed; 32]);
    let public = PublicKey::from(&secret);
    (
        STANDARD.encode(secret.to_bytes()),
        STANDARD.encode(public.as_bytes()),
    )
}

/// The "TUN" descriptor for the tunnel, and the end the test plays the system with.
fn tun() -> (OwnedFd, UnixDatagram) {
    let (ours, theirs) = UnixDatagram::pair().unwrap();
    ours.set_read_timeout(Some(TIMEOUT)).unwrap();
    (theirs.into(), ours)
}

fn ipv4(src: Ipv4Addr, dst: Ipv4Addr, payload: &[u8]) -> Vec<u8> {
    let total = (20 + payload.len()) as u16;
    let mut p = vec![0x45, 0, 0, 0, 0, 0, 0, 0, 64, 17, 0, 0];
    p[2..4].copy_from_slice(&total.to_be_bytes());
    p.extend_from_slice(&src.octets());
    p.extend_from_slice(&dst.octets());
    p.extend_from_slice(payload);
    p
}

fn expect(from: &UnixDatagram, packet: &[u8]) {
    let mut buf = [0u8; 2000];
    let n = from.recv(&mut buf).expect("no packet arrived");
    assert_eq!(&buf[..n], packet);
}

fn phone_conf(port: u16) -> oxiwg_config::TunnelConfig {
    let ((private, _), (_, server)) = (keypair(1), keypair(2));
    format!(
        "[Interface]\nPrivateKey = {private}\nAddress = {PHONE}/32\n\
         [Peer]\nPublicKey = {server}\nAllowedIPs = 0.0.0.0/0\nEndpoint = server.test:{port}\n"
    )
    .parse()
    .unwrap()
}

/// `port` 0: any free one.
fn start_server(port: u16) -> (UserspaceEngine, UnixDatagram) {
    let ((_, phone), (private, _)) = (keypair(1), keypair(2));
    let conf = format!(
        "[Interface]\nPrivateKey = {private}\nAddress = {SERVER}/24\nListenPort = {port}\n\
         [Peer]\nPublicKey = {phone}\nAllowedIPs = {PHONE}/32\n"
    );
    let (fd, server_side) = tun();
    let options = EngineOptions {
        bind_ip: Some(Ipv4Addr::LOCALHOST.into()),
        ..EngineOptions::default()
    };
    let device = Arc::new(TunFd::new(fd, 1280).unwrap());
    let server = UserspaceEngine::start(&conf.parse().unwrap(), device, options).unwrap();
    (server, server_side)
}

#[test]
fn connects_and_survives_a_network_change() {
    let (server, server_side) = start_server(0);

    let (host, states) = host(true);
    let (fd, phone_side) = tun();
    let port = server.local_addr().unwrap().port();
    let tunnel = Tunnel::start(fd, 1280, phone_conf(port), host.clone()).unwrap();
    // Without any traffic: the handshake is asked for on start.
    assert_eq!(states.recv_timeout(TIMEOUT), Ok(State::Connected));

    // More than one batch, in order.
    for i in 0..100u8 {
        let ping = ipv4(PHONE, SERVER, &[i; 40]);
        phone_side.send(&ping).unwrap();
        expect(&server_side, &ping);
    }
    let pong = ipv4(SERVER, PHONE, b"pong");
    server_side.send(&pong).unwrap();
    expect(&phone_side, &pong);
    let before = tunnel.status();
    assert_eq!(before.state, State::Connected);
    assert!(before.handshake_age.is_some_and(|s| s < 5));
    assert!(before.tx_bytes > 0 && before.rx_bytes > 0);

    // A thread of the app that outlives the engine, with some CPU time of its own.
    #[cfg(target_os = "linux")]
    let app_cpu = {
        std::thread::Builder::new()
            .name("oxiwg-app".into())
            .spawn(|| {
                let start = std::time::Instant::now();
                while start.elapsed() < Duration::from_millis(300) {}
                std::thread::sleep(Duration::from_secs(60));
            })
            .unwrap();
        std::thread::sleep(Duration::from_millis(500));
        tunnel.status().cpu["app"]
    };

    // boringtun rounds handshake timestamps to 2^24 ns, and the server refuses a repeated one.
    std::thread::sleep(Duration::from_millis(50));
    tunnel.network_changed();
    while tunnel.status().rebuilds == 0 {
        std::thread::sleep(Duration::from_millis(10));
    }
    let ping = ipv4(PHONE, SERVER, b"from the new network");
    phone_side.send(&ping).unwrap();
    expect(&server_side, &ping);
    server_side.send(&pong).unwrap();
    expect(&phone_side, &pong);
    let after = tunnel.status();
    assert_eq!(after.state, State::Connected);
    assert!(after.tx_bytes > before.tx_bytes, "the counters go on");
    #[cfg(any(target_os = "linux", target_os = "android"))]
    assert!(after.cpu.contains_key("udp"));
    #[cfg(target_os = "linux")]
    {
        assert!(app_cpu > 0);
        assert!(after.cpu["app"] < app_cpu * 2, "counted once after a rebuild");
    }
    assert_eq!(
        host.protected.load(Ordering::Relaxed),
        2,
        "every socket is protected"
    );

    tunnel.stop();
    assert!(phone_side.send(&ping).is_err(), "the TUN is closed");
}

#[test]
fn says_when_the_server_never_answers() {
    // Takes the handshakes and says nothing.
    let mute = UdpSocket::bind("127.0.0.1:0").unwrap();
    let (host, states) = host(true);
    let (fd, _phone_side) = tun();
    let port = mute.local_addr().unwrap().port();
    let tunnel = Tunnel::start(fd, 1280, phone_conf(port), host).unwrap();
    assert_eq!(tunnel.status().state, State::Connecting);
    assert_eq!(states.recv_timeout(Duration::from_secs(20)), Ok(State::NoAnswer));
    assert_eq!(tunnel.status().handshake_age, None);
}

#[test]
fn does_not_start_with_an_unprotected_socket() {
    let (host, _states) = host(false);
    let (fd, _phone_side) = tun();
    assert!(Tunnel::start(fd, 1280, phone_conf(9), host).is_err());
}

#[test]
fn says_when_the_server_stops_answering_and_when_it_is_back() {
    let (server, server_side) = start_server(0);
    let port = server.local_addr().unwrap().port();
    let (host, states) = host(true);
    let (fd, phone_side) = tun();
    let tunnel = Tunnel::start(fd, 1280, phone_conf(port), host).unwrap();
    assert_eq!(states.recv_timeout(TIMEOUT), Ok(State::Connected));

    server.stop();
    drop(server_side);
    phone_side.send(&ipv4(PHONE, SERVER, b"anyone there?")).unwrap();
    // WireGuard asks for a new handshake after 15 s without an answer, and that one gets 15 s
    // more: long before the session's 3 minutes are over.
    assert_eq!(
        states.recv_timeout(Duration::from_secs(45)),
        Ok(State::Reconnecting)
    );
    assert!(tunnel.status().handshake_age.is_none_or(|s| s < 60));

    let (_server, _server_side) = start_server(port);
    assert_eq!(states.recv_timeout(Duration::from_secs(20)), Ok(State::Connected));
}
