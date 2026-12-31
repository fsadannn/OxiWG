//! Full tunnel with `OsPlatform` (Userspace and Kernel engines): TUN, address, routes, kill switch and clean teardown. Needs root, iproute2 and nftables:
//!     sudo -E cargo test -p oxiwg-platform-linux -- --ignored
#![cfg(target_os = "linux")]

use std::net::UdpSocket;
use std::process::Command;
use std::sync::mpsc::{Receiver, Sender, channel};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use boringtun::x25519::{PublicKey, StaticSecret};
use oxiwg_config::TunnelConfig;
use oxiwg_engine::{EngineOptions, UserspaceEngine};
use oxiwg_manager::{SessionOptions, TunnelSession};
use oxiwg_platform::{Device, Engine, Result};
use oxiwg_platform_linux::{INTERFACE_NAME, OsPlatform};

struct MemDevice {
    rx: Mutex<Receiver<Vec<u8>>>,
    out: Mutex<Sender<Vec<u8>>>,
}

impl Device for MemDevice {
    fn read_packet(&self, buf: &mut [u8]) -> Result<usize> {
        match self.rx.lock().unwrap().recv_timeout(Duration::from_millis(100)) {
            Ok(p) => {
                buf[..p.len()].copy_from_slice(&p);
                Ok(p.len())
            }
            Err(_) => Ok(0),
        }
    }
    fn write_packet(&self, packet: &[u8]) -> Result<()> {
        let _ = self.out.lock().unwrap().send(packet.to_vec());
        Ok(())
    }
    fn mtu(&self) -> u16 {
        1420
    }
}

fn keypair(seed: u8) -> (String, String) {
    let secret = StaticSecret::from([seed; 32]);
    (
        STANDARD.encode(secret.to_bytes()),
        STANDARD.encode(PublicKey::from(&secret).as_bytes()),
    )
}

fn ip(args: &[&str]) -> String {
    String::from_utf8(Command::new("ip").args(args).output().unwrap().stdout).unwrap()
}

#[test]
#[ignore = "needs root and creates a network interface"]
fn session_configures_and_cleans_up() {
    run_session(Engine::Userspace, 11);
}

/// Interop: kernel WireGuard on one end, the Rust engine (boringtun) on the other.
/// Also needs the `wireguard` module loaded.
#[test]
#[ignore = "needs root and the wireguard kernel module"]
fn kernel_session_talks_to_userspace_peer() {
    run_session(Engine::Kernel, 21);
}

fn run_session(engine: Engine, seed: u8) {
    let (a_priv, a_pub) = keypair(seed);
    let (b_priv, b_pub) = keypair(seed + 1);

    let (_inject, rx) = channel();
    let (out, b_written) = channel();
    let b_dev = Arc::new(MemDevice {
        rx: Mutex::new(rx),
        out: Mutex::new(out),
    });
    let b_conf: TunnelConfig = format!(
        "[Interface]\nPrivateKey = {b_priv}\n[Peer]\nPublicKey = {a_pub}\nAllowedIPs = 10.78.0.2/32\n"
    )
    .parse()
    .unwrap();
    let b = UserspaceEngine::start(
        &b_conf,
        b_dev,
        EngineOptions {
            bind_ip: Some("127.0.0.1".parse().unwrap()),
            ..EngineOptions::default()
        },
    )
    .unwrap();
    let port = b.local_addr().unwrap().port();

    let a_conf: TunnelConfig = format!(
        "[Interface]\nPrivateKey = {a_priv}\nAddress = 10.78.0.2/32\n\
         [Peer]\nPublicKey = {b_pub}\nAllowedIPs = 10.78.0.0/24, 10.79.0.0/16\nEndpoint = 127.0.0.1:{port}\n"
    )
    .parse()
    .unwrap();
    let session = TunnelSession::up(
        &OsPlatform,
        "test",
        &a_conf,
        engine,
        &SessionOptions {
            kill_switch: true,
            ..Default::default()
        },
    )
    .expect("bring tunnel up (root?)");

    assert!(ip(&["-4", "addr", "show", "dev", INTERFACE_NAME]).contains("10.78.0.2/32"));
    let routes = ip(&["-4", "route", "show", "dev", INTERFACE_NAME]);
    assert!(
        routes.contains("10.78.0.0/24") && routes.contains("10.79.0.0/16"),
        "{routes}"
    );

    // Nothing set by hand: the route sends 10.79.1.1 into the tunnel and it reaches the other end.
    let sock = UdpSocket::bind("10.78.0.2:0").unwrap();
    sock.send_to(b"manager route", "10.79.1.1:9999").unwrap();
    let pkt = b_written
        .recv_timeout(Duration::from_secs(5))
        .expect("B did not receive the packet");
    assert!(pkt.ends_with(b"manager route"));

    // With the kill switch, what doesn't go through the tunnel doesn't get out.
    let out = UdpSocket::bind("0.0.0.0:0").unwrap();
    assert!(
        out.send_to(b"leak", "192.0.2.55:9").is_err(),
        "the kill switch should block"
    );

    session.down().unwrap();
    assert!(
        out.send_to(b"ok", "192.0.2.55:9").is_ok(),
        "teardown removes the firewall"
    );
    assert!(!ip(&["-4", "route", "show"]).contains("10.79.0.0/16"));
    assert!(
        ip(&["link", "show"]).find(INTERFACE_NAME).is_none(),
        "the interface should be gone"
    );
    b.stop();
}
