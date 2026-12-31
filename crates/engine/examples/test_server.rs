//! A WireGuard server for testing a client on the same machine, without a network adapter or
//! any privilege: what comes out of the tunnel is answered in memory.
//!
//! ```text
//! cargo run --release -p oxiwg-engine --example test_server -- <folder for the client .conf files> [bind ip]
//! ```
//!
//! Every address behind the tunnel answers pings and echoes UDP, and its port 53 answers DNS
//! queries for names under `.test` (other names get no answer, so nothing wrong ends up in a
//! DNS cache). The server's own tunnel address belongs to no adapter, so the client's packets
//! to it do go through the tunnel even though both ends are the same computer.
//!
//! It listens on 127.0.0.2 by default. Not 127.0.0.1: the system already has a route to that
//! one, and a client pins (and later removes) a route to its server.
//!
//! Writes the client's `.conf` files and runs until it is killed. The keys are fixed and public.

use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::mpsc::{Receiver, SyncSender, sync_channel};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use boringtun::x25519::{PublicKey, StaticSecret};
use oxiwg_config::TunnelConfig;
use oxiwg_engine::{EngineOptions, UserspaceEngine};
use oxiwg_platform::{Device, Result};

const SERVER: Ipv4Addr = Ipv4Addr::new(10, 77, 0, 1);
const CLIENT: Ipv4Addr = Ipv4Addr::new(10, 77, 0, 2);
/// Replies waiting to be sent; more are dropped, like a busy network would.
const QUEUE: usize = 4096;

struct Responder {
    queue: SyncSender<Vec<u8>>,
    replies: Mutex<Receiver<Vec<u8>>>,
}

impl Device for Responder {
    fn read_packet(&self, buf: &mut [u8]) -> Result<usize> {
        let replies = self.replies.lock().unwrap();
        let Ok(p) = replies.recv_timeout(Duration::from_millis(100)) else {
            return Ok(0);
        };
        let n = p.len().min(buf.len());
        buf[..n].copy_from_slice(&p[..n]);
        Ok(n)
    }
    fn write_packet(&self, packet: &[u8]) -> Result<()> {
        if let Some(r) = reply(packet) {
            let _ = self.queue.try_send(r);
        }
        Ok(())
    }
    fn mtu(&self) -> u16 {
        1420
    }
}

/// The Internet checksum.
fn checksum(data: &[u8]) -> [u8; 2] {
    let mut sum: u32 = data
        .chunks(2)
        .map(|c| u32::from(u16::from_be_bytes([c[0], *c.get(1).unwrap_or(&0)])))
        .sum();
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    (!(sum as u16)).to_be_bytes()
}

/// The answer to an IPv4 packet, if it gets one.
fn reply(packet: &[u8]) -> Option<Vec<u8>> {
    let header = usize::from(packet.first()? & 0x0f) * 4;
    let total = usize::from(u16::from_be_bytes(packet.get(2..4)?.try_into().ok()?));
    if packet[0] >> 4 != 4 || header < 20 || total < header + 8 || packet.len() < total {
        return None;
    }
    // Fragments (more to come, or not the first) are not put back together.
    if packet[6] & 0x3f != 0 || packet[7] != 0 {
        return None;
    }
    let body = &packet[header..total];
    let answer = match packet[9] {
        1 if body[0] == 8 => {
            let mut a = body.to_vec();
            a[0] = 0;
            a[2..4].fill(0);
            let sum = checksum(&a);
            a[2..4].copy_from_slice(&sum);
            a
        }
        17 => {
            let data = if body[2..4] == 53u16.to_be_bytes() {
                dns_answer(&body[8..])?
            } else {
                body[8..].to_vec()
            };
            // Ports swapped; checksum 0 means "not computed", which IPv4 allows.
            let mut a = [&body[2..4], &body[..2]].concat();
            a.extend(((data.len() + 8) as u16).to_be_bytes());
            a.extend([0, 0]);
            a.extend(data);
            a
        }
        _ => return None,
    };
    let mut out = vec![0x45, 0, 0, 0, 0, 0, 0, 0, 64, packet[9], 0, 0];
    out[2..4].copy_from_slice(&((answer.len() + 20) as u16).to_be_bytes());
    out.extend(&packet[16..20]);
    out.extend(&packet[12..16]);
    let sum = checksum(&out);
    out[10..12].copy_from_slice(&sum);
    out.extend(answer);
    Some(out)
}

/// `SERVER` for any A query under `.test`, no records for the other types there, and nothing
/// at all for other names.
fn dns_answer(query: &[u8]) -> Option<Vec<u8>> {
    let mut end = 12;
    let mut last: &[u8] = &[];
    loop {
        let len = usize::from(*query.get(end)?);
        if len == 0 {
            break;
        }
        last = query.get(end + 1..end + 1 + len)?;
        end += 1 + len;
    }
    let question = query.get(12..end + 5)?;
    if !last.eq_ignore_ascii_case(b"test") {
        return None;
    }
    let is_a = question[question.len() - 4..] == [0, 1, 0, 1];
    let mut a = query[..2].to_vec();
    // Response, recursion available, no error; one question, one or no answers.
    a.extend([0x81, 0x80, 0, 1, 0, u8::from(is_a), 0, 0, 0, 0]);
    a.extend(question);
    if is_a {
        // The name in the question, type A, class IN, TTL 0, 4 bytes.
        a.extend([0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 0, 0, 4]);
        a.extend(SERVER.octets());
    }
    Some(a)
}

fn keypair(seed: u8) -> (String, String) {
    let secret = StaticSecret::from([seed; 32]);
    let public = PublicKey::from(&secret);
    (
        STANDARD.encode(secret.to_bytes()),
        STANDARD.encode(public.as_bytes()),
    )
}

fn main() {
    let mut args = std::env::args().skip(1);
    let dir = PathBuf::from(args.next().expect("folder for the client .conf files"));
    let ip = args.next().unwrap_or_else(|| "127.0.0.2".into());

    let (server_key, server_pub) = keypair(1);
    let (client_key, client_pub) = keypair(2);
    let config: TunnelConfig = format!(
        "[Interface]\nPrivateKey = {server_key}\nAddress = {SERVER}/24\n\
         [Peer]\nPublicKey = {client_pub}\nAllowedIPs = {CLIENT}/32\n"
    )
    .parse()
    .unwrap();
    let (queue, replies) = sync_channel(QUEUE);
    let device = Responder {
        queue,
        replies: Mutex::new(replies),
    };
    let options = EngineOptions {
        bind_ip: Some(ip.parse().expect("bind ip")),
        ..EngineOptions::default()
    };
    let engine = UserspaceEngine::start(&config, Arc::new(device), options).expect("start the server");
    let endpoint = engine.local_addr().expect("server address");

    let client = |interface: &str, allowed: &str, endpoint: &str| {
        format!(
            "[Interface]\nPrivateKey = {client_key}\nAddress = {CLIENT}/32\nDNS = {SERVER}\n{interface}\n\
             [Peer]\nPublicKey = {server_pub}\nAllowedIPs = {allowed}\nEndpoint = {endpoint}\n\
             PersistentKeepalive = 5\n"
        )
    };
    let here = endpoint.to_string();
    std::fs::create_dir_all(&dir).expect("create the folder");
    for (name, text) in [
        // All IPv4 traffic, which also means DNS protection and no IPv6 outside.
        ("full", client("", "0.0.0.0/0", &here)),
        // Only the tunnel's own network.
        ("split", client("", "10.77.0.0/24", &here)),
        ("mtu1300", client("MTU = 1300", "10.77.0.0/24", &here)),
        // Nobody answers at this address (it is reserved for documentation), but the way to
        // it is the real network.
        ("away", client("", "10.77.0.0/24", "192.0.2.1:51820")),
    ] {
        std::fs::write(dir.join(format!("{name}.conf")), text).expect("write a .conf");
    }
    println!("listening on {endpoint}");
    loop {
        std::thread::sleep(Duration::from_secs(3600));
    }
}
