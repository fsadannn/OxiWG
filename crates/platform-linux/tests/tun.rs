//! Test with a real TUN interface. Needs root (CAP_NET_ADMIN) and the `ip` command:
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
use oxiwg_platform::{Device, Result};
use oxiwg_platform_linux::TunDevice;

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

#[test]
#[ignore = "needs root and creates a network interface"]
fn kernel_traffic_goes_through_tun_and_engine() {
    let (a_priv, a_pub) = keypair(7);
    let (b_priv, b_pub) = keypair(8);
    let local = || EngineOptions {
        bind_ip: Some("127.0.0.1".parse().unwrap()),
        ..EngineOptions::default()
    };

    // B: simulated remote peer, with an in-memory device.
    let (_inject, rx) = channel();
    let (out, b_written) = channel();
    let b_dev = Arc::new(MemDevice {
        rx: Mutex::new(rx),
        out: Mutex::new(out),
    });
    let b_conf: TunnelConfig = format!(
        "[Interface]\nPrivateKey = {b_priv}\n[Peer]\nPublicKey = {a_pub}\nAllowedIPs = 10.77.0.2/32\n"
    )
    .parse()
    .unwrap();
    let b = UserspaceEngine::start(&b_conf, b_dev, local()).unwrap();
    let port = b.local_addr().unwrap().port();

    // A: real TUN.
    let tun = TunDevice::create("oxiwgtest0", 1420).expect("create TUN (root?)");
    let ok = Command::new("ip")
        .args(["addr", "add", "10.77.0.2/24", "dev", tun.name()])
        .status()
        .unwrap()
        .success();
    assert!(ok, "ip addr add");
    let a_conf: TunnelConfig = format!(
        "[Interface]\nPrivateKey = {a_priv}\n[Peer]\nPublicKey = {b_pub}\nAllowedIPs = 10.77.0.0/24\nEndpoint = 127.0.0.1:{port}\n"
    )
    .parse()
    .unwrap();
    let a = UserspaceEngine::start(&a_conf, Arc::new(tun), local()).unwrap();

    // The kernel routes 10.77.0.1 through the TUN → engine A → UDP → engine B → B's device.
    let sock = UdpSocket::bind("10.77.0.2:0").unwrap();
    sock.send_to(b"through the tunnel", "10.77.0.1:9999").unwrap();
    let pkt = b_written
        .recv_timeout(Duration::from_secs(5))
        .expect("B did not receive the packet");
    assert_eq!(pkt[0] >> 4, 4);
    assert_eq!(&pkt[16..20], &[10, 77, 0, 1]);
    assert!(pkt.ends_with(b"through the tunnel"));

    a.stop();
    b.stop();
}
