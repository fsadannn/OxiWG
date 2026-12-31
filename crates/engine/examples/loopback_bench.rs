//! Engine throughput without a network adapter: two userspace engines in one process,
//! connected over UDP on 127.0.0.1, with in-memory devices. Measures encryption, the UDP
//! socket path and the engine's threads on whatever system it runs on (used to compare
//! Windows with Linux).
//!
//! ```text
//! cargo run --release -p oxiwg-engine --example loopback_bench -- [secs] [packet size] [window] [batch] [send only: 1]
//! ```
//!
//! A sends synthetic IPv4/UDP packets to B, keeping at most `window` packets in flight (sent
//! but not yet delivered), like a transport with a fixed window. `batch` is how many packets A's
//! device hands over per read, like Linux's segmentation offload (about 45) or a busy Wintun
//! ring (up to 64). With "send only", B stops after the handshake: what A alone can encrypt and
//! send, with nobody else using the CPU. Prints one JSON line.

use std::net::Ipv4Addr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use boringtun::x25519::{PublicKey, StaticSecret};
use oxiwg_config::TunnelConfig;
use oxiwg_engine::{EngineOptions, UserspaceEngine};
use oxiwg_platform::{Device, PacketBatch, Result};

#[derive(Default)]
struct Counters {
    sent: AtomicU64,
    delivered: AtomicU64,
    delivered_bytes: AtomicU64,
    stop: AtomicBool,
}

/// A's device: an endless source of packets, paced by the window.
struct Source {
    packet: Vec<u8>,
    window: u64,
    batch: u64,
    c: Arc<Counters>,
}

impl Device for Source {
    fn read_packet(&self, buf: &mut [u8]) -> Result<usize> {
        let deadline = Instant::now() + Duration::from_millis(200);
        loop {
            if self.c.stop.load(Ordering::Relaxed) || Instant::now() > deadline {
                return Ok(0);
            }
            let in_flight = self.c.sent.load(Ordering::Relaxed) - self.c.delivered.load(Ordering::Relaxed);
            if in_flight < self.window {
                break;
            }
            std::thread::yield_now();
        }
        self.c.sent.fetch_add(1, Ordering::Relaxed);
        buf[..self.packet.len()].copy_from_slice(&self.packet);
        Ok(self.packet.len())
    }
    fn read_packets(&self, batch: &mut PacketBatch) -> Result<()> {
        batch.clear();
        let room = self.packet.len().max(1500);
        for _ in 0..self.batch {
            let n = self.read_packet(batch.spare(room))?;
            if n == 0 {
                break;
            }
            batch.commit(n);
        }
        Ok(())
    }
    fn write_packet(&self, _: &[u8]) -> Result<()> {
        Ok(())
    }
    fn mtu(&self) -> u16 {
        1420
    }
}

/// B's device: counts what arrives; never produces anything.
struct Sink {
    c: Arc<Counters>,
}

impl Device for Sink {
    fn read_packet(&self, _: &mut [u8]) -> Result<usize> {
        std::thread::sleep(Duration::from_millis(100));
        Ok(0)
    }
    fn write_packet(&self, packet: &[u8]) -> Result<()> {
        self.c.delivered.fetch_add(1, Ordering::Relaxed);
        self.c
            .delivered_bytes
            .fetch_add(packet.len() as u64, Ordering::Relaxed);
        Ok(())
    }
    fn mtu(&self) -> u16 {
        1420
    }
}

fn keypair(seed: u8) -> (String, String) {
    let secret = StaticSecret::from([seed; 32]);
    let public = PublicKey::from(&secret);
    (
        STANDARD.encode(secret.to_bytes()),
        STANDARD.encode(public.as_bytes()),
    )
}

fn ipv4_udp(size: usize) -> Vec<u8> {
    let size = size.max(28);
    let mut p = vec![0u8; size];
    p[0] = 0x45;
    p[2..4].copy_from_slice(&(size as u16).to_be_bytes());
    p[8] = 64;
    p[9] = 17;
    p[12..16].copy_from_slice(&Ipv4Addr::new(10, 0, 0, 2).octets());
    p[16..20].copy_from_slice(&Ipv4Addr::new(10, 0, 0, 1).octets());
    p
}

fn main() {
    let mut args = std::env::args()
        .skip(1)
        .map(|a| a.parse::<u64>().expect("numeric arguments"));
    let secs = args.next().unwrap_or(5);
    let size = args.next().unwrap_or(1420) as usize;
    let window = args.next().unwrap_or(1024);
    let batch = args.next().unwrap_or(1);
    let send_only = args.next().unwrap_or(0) != 0;
    let local = || EngineOptions {
        bind_ip: Some("127.0.0.1".parse().unwrap()),
        ..EngineOptions::default()
    };

    let (a_priv, a_pub) = keypair(1);
    let (b_priv, b_pub) = keypair(2);
    let c = Arc::new(Counters::default());

    let b_conf: TunnelConfig = format!(
        "[Interface]\nPrivateKey = {b_priv}\nAddress = 10.0.0.1/24\n\
         [Peer]\nPublicKey = {a_pub}\nAllowedIPs = 10.0.0.2/32\n"
    )
    .parse()
    .unwrap();
    let b = UserspaceEngine::start(&b_conf, Arc::new(Sink { c: c.clone() }), local()).unwrap();
    let port = b.local_addr().unwrap().port();
    let a_conf: TunnelConfig = format!(
        "[Interface]\nPrivateKey = {a_priv}\nAddress = 10.0.0.2/24\n\
         [Peer]\nPublicKey = {b_pub}\nAllowedIPs = 10.0.0.0/24\nEndpoint = 127.0.0.1:{port}\n"
    )
    .parse()
    .unwrap();
    let source = Source {
        packet: ipv4_udp(size),
        window: if send_only { u64::MAX } else { window },
        batch,
        c: c.clone(),
    };
    let a = UserspaceEngine::start(&a_conf, Arc::new(source), local()).unwrap();

    // Warm up (handshake), then measure.
    std::thread::sleep(Duration::from_secs(1));
    if send_only {
        b.stop();
        let (tx0, t0) = (a.stats().peers[0].tx_bytes, Instant::now());
        std::thread::sleep(Duration::from_secs(secs));
        let (tx, dt) = (a.stats().peers[0].tx_bytes - tx0, t0.elapsed().as_secs_f64());
        c.stop.store(true, Ordering::Relaxed);
        a.stop();
        println!(
            "{{\"os\":\"{}\",\"send_only\":true,\"size\":{size},\"batch\":{batch},\"secs\":{dt:.2},\"mbit\":{:.1}}}",
            std::env::consts::OS,
            tx as f64 * 8.0 / dt / 1e6,
        );
        return;
    }
    // Packets lost on the way never complete the window; let the source refill it.
    let (p0, b0, t0) = (
        c.delivered.load(Ordering::Relaxed),
        c.delivered_bytes.load(Ordering::Relaxed),
        Instant::now(),
    );
    let mut stalls = 0u64;
    let mut last = p0;
    for _ in 0..secs * 10 {
        std::thread::sleep(Duration::from_millis(100));
        let now = c.delivered.load(Ordering::Relaxed);
        if now == last {
            // Lost packets: reset the window accounting so the source keeps going.
            stalls += 1;
            c.sent.store(now, Ordering::Relaxed);
        }
        last = now;
    }
    let dt = t0.elapsed().as_secs_f64();
    let (p1, b1) = (
        c.delivered.load(Ordering::Relaxed),
        c.delivered_bytes.load(Ordering::Relaxed),
    );
    c.stop.store(true, Ordering::Relaxed);
    a.stop();
    b.stop();
    println!(
        "{{\"os\":\"{}\",\"size\":{size},\"window\":{window},\"batch\":{batch},\"secs\":{dt:.2},\"pps\":{:.0},\"mbit\":{:.1},\"stalls\":{stalls}}}",
        std::env::consts::OS,
        (p1 - p0) as f64 / dt,
        (b1 - b0) as f64 * 8.0 / dt / 1e6,
    );
}
