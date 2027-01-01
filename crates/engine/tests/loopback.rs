//! Two engines on the same machine, connected over UDP on 127.0.0.1, with in-memory devices.

use std::net::Ipv4Addr;
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::mpsc::{Receiver, Sender, channel};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use boringtun::noise::{Tunn, TunnResult};
use boringtun::x25519::{PublicKey, StaticSecret};
use oxiwg_config::TunnelConfig;
use oxiwg_engine::{EngineOptions, UserspaceEngine};
use oxiwg_platform::{Device, Result};

/// Test device: what the engine writes comes out of `out`; what is pushed into `inject` is read by the engine.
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

fn mem_device() -> (Arc<MemDevice>, Sender<Vec<u8>>, Receiver<Vec<u8>>) {
    let (inject, rx) = channel();
    let (out, written) = channel();
    (
        Arc::new(MemDevice {
            rx: Mutex::new(rx),
            out: Mutex::new(out),
        }),
        inject,
        written,
    )
}

fn keypair(seed: u8) -> (String, String) {
    let secret = StaticSecret::from([seed; 32]);
    let public = PublicKey::from(&secret);
    (
        STANDARD.encode(secret.to_bytes()),
        STANDARD.encode(public.as_bytes()),
    )
}

/// Minimal IPv4 packet (20-byte header + data). WireGuard doesn't check the checksum.
fn ipv4(src: Ipv4Addr, dst: Ipv4Addr, payload: &[u8]) -> Vec<u8> {
    let total = (20 + payload.len()) as u16;
    let mut p = vec![0x45, 0, 0, 0, 0, 0, 0, 0, 64, 17, 0, 0];
    p[2..4].copy_from_slice(&total.to_be_bytes());
    p.extend_from_slice(&src.octets());
    p.extend_from_slice(&dst.octets());
    p.extend_from_slice(payload);
    p
}

fn local() -> EngineOptions {
    EngineOptions {
        bind_ip: Some("127.0.0.1".parse().unwrap()),
        ..EngineOptions::default()
    }
}

#[test]
fn packets_cross_the_tunnel_both_ways() {
    let (a_priv, a_pub) = keypair(1);
    let (b_priv, b_pub) = keypair(2);

    // B acts as the "server": it doesn't know A's endpoint and learns it from the handshake.
    let b_conf: TunnelConfig = format!(
        "[Interface]\nPrivateKey = {b_priv}\nAddress = 10.0.0.1/24\n\
         [Peer]\nPublicKey = {a_pub}\nAllowedIPs = 10.0.0.2/32\n"
    )
    .parse()
    .unwrap();
    let (b_dev, b_inject, b_written) = mem_device();
    let b = UserspaceEngine::start(&b_conf, b_dev, local()).unwrap();
    let b_port = b.local_addr().unwrap().port();

    let a_conf: TunnelConfig = format!(
        "[Interface]\nPrivateKey = {a_priv}\nAddress = 10.0.0.2/24\n\
         [Peer]\nPublicKey = {b_pub}\nAllowedIPs = 0.0.0.0/0\nEndpoint = 127.0.0.1:{b_port}\n"
    )
    .parse()
    .unwrap();
    let (a_dev, a_inject, a_written) = mem_device();
    let a = UserspaceEngine::start(&a_conf, a_dev, local()).unwrap();

    let a_ip = Ipv4Addr::new(10, 0, 0, 2);
    let b_ip = Ipv4Addr::new(10, 0, 0, 1);
    let timeout = Duration::from_secs(5);

    // A → B (the first packet waits in the queue until the handshake completes).
    let ping = ipv4(a_ip, b_ip, b"hello from A");
    a_inject.send(ping.clone()).unwrap();
    assert_eq!(b_written.recv_timeout(timeout).expect("B received nothing"), ping);

    // B → A over the established session.
    let pong = ipv4(b_ip, a_ip, b"hello from B");
    b_inject.send(pong.clone()).unwrap();
    assert_eq!(a_written.recv_timeout(timeout).expect("A received nothing"), pong);

    // B drops a source that isn't in A's AllowedIPs.
    a_inject
        .send(ipv4(Ipv4Addr::new(192, 168, 1, 1), b_ip, b"spoof"))
        .unwrap();
    assert!(b_written.recv_timeout(Duration::from_millis(500)).is_err());

    let stats = a.stats();
    assert!(stats.last_handshake().is_some());
    assert!(stats.peers[0].tx_bytes > 0 && stats.peers[0].rx_bytes > 0);

    a.stop();
    b.stop();
}

/// A client made of a bare tunnel and a socket, to see and forge what goes over the network.
struct RawClient {
    tunn: Tunn,
    socket: std::net::UdpSocket,
    ip: Ipv4Addr,
}

impl RawClient {
    fn connect(seed: u8, server: &str, port: u16, ip: Ipv4Addr) -> RawClient {
        let server: [u8; 32] = STANDARD.decode(server).unwrap().try_into().unwrap();
        let secret = StaticSecret::from([seed; 32]);
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        socket.connect(("127.0.0.1", port)).unwrap();
        socket.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let tunn = Tunn::new(secret, PublicKey::from(server), None, None, 0, None);
        RawClient { tunn, socket, ip }
    }

    /// Encrypts a packet, sends it and returns the datagram.
    fn send(&mut self, packet: &[u8]) -> Vec<u8> {
        let mut buf = vec![0u8; 2048];
        let TunnResult::WriteToNetwork(d) = self.tunn.encapsulate(packet, &mut buf) else {
            panic!("nothing to send");
        };
        self.socket.send(d).unwrap();
        d.to_vec()
    }

    /// The next packet from the server, answering what has to be answered.
    fn receive(&mut self) -> Vec<u8> {
        let (mut datagram, mut buf) = (vec![0u8; 2048], vec![0u8; 2048]);
        loop {
            let n = self.socket.recv(&mut datagram).expect("nothing from the server");
            let mut input = &datagram[..n];
            loop {
                match self.tunn.decapsulate(None, input, &mut buf) {
                    TunnResult::WriteToNetwork(d) => {
                        self.socket.send(d).unwrap();
                        input = &[];
                    }
                    TunnResult::WriteToTunnelV4(p, _) => return p.to_vec(),
                    TunnResult::Done => break,
                    other => panic!("{other:?}"),
                }
            }
        }
    }
}

/// Several clients of one server: each datagram finds its peer, and a forged one with a client's
/// real session identifier doesn't take that client's traffic away.
#[test]
fn many_peers_on_one_socket() {
    const CLIENTS: u8 = 5;
    let (server_priv, server_pub) = keypair(50);
    let mut conf = format!("[Interface]\nPrivateKey = {server_priv}\nAddress = 10.0.0.1/24\n");
    let ip = |i: u8| Ipv4Addr::new(10, 0, 0, 10 + i);
    for i in 0..CLIENTS {
        let (_, public) = keypair(60 + i);
        conf += &format!("[Peer]\nPublicKey = {public}\nAllowedIPs = {}/32\n", ip(i));
    }
    let (device, inject, written) = mem_device();
    let server = UserspaceEngine::start(&conf.parse().unwrap(), device, local()).unwrap();
    let port = server.local_addr().unwrap().port();
    let server_ip = Ipv4Addr::new(10, 0, 0, 1);
    let timeout = Duration::from_secs(5);

    let mut clients: Vec<_> = (0..CLIENTS)
        .map(|i| RawClient::connect(60 + i, &server_pub, port, ip(i)))
        .collect();
    for c in &mut clients {
        let hello = ipv4(c.ip, server_ip, b"hello");
        c.send(&hello); // the handshake; the packet follows when it ends
        let reply = ipv4(server_ip, c.ip, b"welcome");
        // Answers the handshake and sends "hello".
        c.socket
            .set_read_timeout(Some(Duration::from_millis(300)))
            .unwrap();
        let mut datagram = [0u8; 2048];
        let n = c.socket.recv(&mut datagram).unwrap();
        let mut buf = vec![0u8; 2048];
        let mut input = &datagram[..n];
        while let TunnResult::WriteToNetwork(d) = c.tunn.decapsulate(None, input, &mut buf) {
            c.socket.send(d).unwrap();
            input = &[];
        }
        c.socket.set_read_timeout(Some(timeout)).unwrap();
        assert_eq!(written.recv_timeout(timeout).unwrap(), hello);
        inject.send(reply.clone()).unwrap();
        assert_eq!(c.receive(), reply);
    }

    let forger = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    forger.set_read_timeout(Some(Duration::from_millis(300))).unwrap();
    for c in &mut clients {
        let up = ipv4(c.ip, server_ip, b"up");
        let mut forged = c.send(&up);
        assert_eq!(written.recv_timeout(timeout).unwrap(), up);
        forged[8] += 1; // a counter not seen yet, so only decrypting it tells
        forger.send_to(&forged, ("127.0.0.1", port)).unwrap();
    }
    std::thread::sleep(Duration::from_millis(200));
    for c in clients.iter_mut().rev() {
        let down = ipv4(server_ip, c.ip, b"down");
        inject.send(down.clone()).unwrap();
        assert_eq!(c.receive(), down);
    }
    assert!(
        forger.recv_from(&mut [0u8; 256]).is_err(),
        "the forger received traffic"
    );
    server.stop();
}

/// A client that changes network keeps its tunnel with the first thing it sends from the new one,
/// but a replay of what it sent before, from somewhere else, doesn't take its traffic away.
#[test]
fn only_an_authentic_message_moves_the_endpoint() {
    let (_, client_public) = keypair(20);
    let (b_priv, b_pub) = keypair(21);
    let conf: TunnelConfig = format!(
        "[Interface]\nPrivateKey = {b_priv}\n[Peer]\nPublicKey = {client_public}\nAllowedIPs = 10.0.0.2/32\n"
    )
    .parse()
    .unwrap();
    let (dev, inject, written) = mem_device();
    let server = UserspaceEngine::start(&conf, dev, local()).unwrap();
    let port = server.local_addr().unwrap().port();
    let (server_ip, ip) = (Ipv4Addr::new(10, 0, 0, 1), Ipv4Addr::new(10, 0, 0, 2));
    let timeout = Duration::from_secs(5);

    let mut client = RawClient::connect(20, &b_pub, port, ip);
    let hello = ipv4(client.ip, server_ip, b"hello");
    client.send(&hello);
    // The answer to the handshake; finishing it sends the packet that was waiting.
    let mut buf = [0u8; 2048];
    let n = client.socket.recv(&mut buf).unwrap();
    let (mut input, mut out) = (&buf[..n], [0u8; 2048]);
    while let TunnResult::WriteToNetwork(d) = client.tunn.decapsulate(None, input, &mut out) {
        client.socket.send(d).unwrap();
        input = &[];
    }
    assert_eq!(written.recv_timeout(timeout).unwrap(), hello);

    let datagram = client.send(&hello);
    assert_eq!(written.recv_timeout(timeout).unwrap(), hello);
    let attacker = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    attacker.send_to(&datagram, ("127.0.0.1", port)).unwrap();
    assert!(written.recv_timeout(Duration::from_millis(300)).is_err());
    let answer = ipv4(server_ip, ip, b"still here");
    inject.send(answer.clone()).unwrap();
    assert_eq!(client.receive(), answer);

    // A keepalive is enough to move.
    let moved = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    moved.connect(("127.0.0.1", port)).unwrap();
    moved.set_read_timeout(Some(timeout)).unwrap();
    client.socket = moved;
    client.send(&[]);
    std::thread::sleep(Duration::from_millis(300));
    let answer = ipv4(server_ip, ip, b"found you");
    inject.send(answer.clone()).unwrap();
    assert_eq!(client.receive(), answer);
}

#[test]
fn wrong_key_never_delivers() {
    let (a_priv, _) = keypair(3);
    let (b_priv, b_pub) = keypair(4);
    let (_, other_pub) = keypair(5);

    // B only accepts "other", not A.
    let b_conf: TunnelConfig = format!(
        "[Interface]\nPrivateKey = {b_priv}\n[Peer]\nPublicKey = {other_pub}\nAllowedIPs = 10.0.0.2/32\n"
    )
    .parse()
    .unwrap();
    let (b_dev, _b_inject, b_written) = mem_device();
    let b = UserspaceEngine::start(&b_conf, b_dev, local()).unwrap();
    let port = b.local_addr().unwrap().port();

    let a_conf: TunnelConfig = format!(
        "[Interface]\nPrivateKey = {a_priv}\n[Peer]\nPublicKey = {b_pub}\nAllowedIPs = 0.0.0.0/0\nEndpoint = 127.0.0.1:{port}\n"
    )
    .parse()
    .unwrap();
    let (a_dev, a_inject, _) = mem_device();
    let _a = UserspaceEngine::start(&a_conf, a_dev, local()).unwrap();

    a_inject
        .send(ipv4(Ipv4Addr::new(10, 0, 0, 2), Ipv4Addr::new(10, 0, 0, 1), b"x"))
        .unwrap();
    assert!(b_written.recv_timeout(Duration::from_secs(1)).is_err());
}

/// A stranger who knows our public key sends more handshakes than the limit: past it they only
/// get cookie requests, and a second later a real peer connects at the first try.
#[test]
fn handshake_flood_gets_cookies_and_passes() {
    let (a_priv, a_pub) = keypair(6);
    let (b_priv, b_pub) = keypair(7);
    let b_conf: TunnelConfig = format!(
        "[Interface]\nPrivateKey = {b_priv}\n[Peer]\nPublicKey = {a_pub}\nAllowedIPs = 10.0.0.2/32\n"
    )
    .parse()
    .unwrap();
    let (b_dev, _b_inject, b_written) = mem_device();
    let b = UserspaceEngine::start(&b_conf, b_dev, local()).unwrap();
    let port = b.local_addr().unwrap().port();

    let b_public = PublicKey::from(&StaticSecret::from([7; 32]));
    let mut stranger = Tunn::new(StaticSecret::from([8; 32]), b_public, None, None, 9, None);
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    socket.set_read_timeout(Some(Duration::from_millis(300))).unwrap();
    let mut buf = [0u8; 256];
    for _ in 0..130 {
        let TunnResult::WriteToNetwork(init) = stranger.format_handshake_initiation(&mut buf, true) else {
            panic!("no initiation");
        };
        socket.send_to(init, ("127.0.0.1", port)).unwrap();
        std::thread::sleep(Duration::from_millis(1));
    }
    let mut cookies = 0;
    while let Ok((n, _)) = socket.recv_from(&mut buf) {
        assert_eq!(
            (n, buf[0]),
            (64, 3),
            "a stranger got something else than a cookie request"
        );
        cookies += 1;
    }
    assert!((1..=30).contains(&cookies), "{cookies} cookie requests");

    std::thread::sleep(Duration::from_millis(1100));
    let a_conf: TunnelConfig = format!(
        "[Interface]\nPrivateKey = {a_priv}\n[Peer]\nPublicKey = {b_pub}\nAllowedIPs = 0.0.0.0/0\nEndpoint = 127.0.0.1:{port}\n"
    )
    .parse()
    .unwrap();
    let (a_dev, a_inject, _) = mem_device();
    let _a = UserspaceEngine::start(&a_conf, a_dev, local()).unwrap();
    let packet = ipv4(Ipv4Addr::new(10, 0, 0, 2), Ipv4Addr::new(10, 0, 0, 1), b"x");
    a_inject.send(packet.clone()).unwrap();
    // Less than the 5 s a retry takes.
    assert_eq!(b_written.recv_timeout(Duration::from_secs(2)).unwrap(), packet);
}

/// Data messages are padded to a multiple of 16 bytes without going over the device MTU, and
/// the receiver gets the original packets back. A relay between the two engines measures
/// what goes over the wire.
#[test]
fn data_is_padded_within_the_mtu() {
    use std::net::{SocketAddr, UdpSocket};
    use std::sync::atomic::{AtomicBool, Ordering};

    const MTU: usize = 1420;
    const DATA_HEADER: usize = 16;
    const TAG: usize = 16;

    let (a_priv, a_pub) = keypair(6);
    let (b_priv, b_pub) = keypair(7);

    let b_conf: TunnelConfig = format!(
        "[Interface]\nPrivateKey = {b_priv}\n[Peer]\nPublicKey = {a_pub}\nAllowedIPs = 10.0.0.2/32\n"
    )
    .parse()
    .unwrap();
    let (b_dev, _b_inject, b_written) = mem_device();
    let b = UserspaceEngine::start(&b_conf, b_dev, local()).unwrap();
    let b_addr = b.local_addr().unwrap();

    // Relay: whatever comes from B goes to the last other sender (A), the rest goes to B.
    let relay = UdpSocket::bind("127.0.0.1:0").unwrap();
    relay.set_read_timeout(Some(Duration::from_millis(100))).unwrap();
    let relay_port = relay.local_addr().unwrap().port();
    let (sizes_tx, sizes) = channel::<usize>();
    let stop = Arc::new(AtomicBool::new(false));
    let relay_thread = {
        let stop = stop.clone();
        std::thread::spawn(move || {
            let mut buf = [0u8; 65536];
            let mut a_addr: Option<SocketAddr> = None;
            while !stop.load(Ordering::Relaxed) {
                let Ok((n, from)) = relay.recv_from(&mut buf) else {
                    continue;
                };
                if from == b_addr {
                    if let Some(a) = a_addr {
                        let _ = relay.send_to(&buf[..n], a);
                    }
                } else {
                    a_addr = Some(from);
                    if buf[0] == 4 {
                        let _ = sizes_tx.send(n);
                    }
                    let _ = relay.send_to(&buf[..n], b_addr);
                }
            }
        })
    };

    let a_conf: TunnelConfig = format!(
        "[Interface]\nPrivateKey = {a_priv}\n[Peer]\nPublicKey = {b_pub}\nAllowedIPs = 0.0.0.0/0\nEndpoint = 127.0.0.1:{relay_port}\n"
    )
    .parse()
    .unwrap();
    let (a_dev, a_inject, _a_written) = mem_device();
    let a = UserspaceEngine::start(&a_conf, a_dev, local()).unwrap();

    let a_ip = Ipv4Addr::new(10, 0, 0, 2);
    let b_ip = Ipv4Addr::new(10, 0, 0, 1);
    let timeout = Duration::from_secs(5);
    // (IP packet length, expected padded length)
    let cases = [
        (21, 32),
        (32, 32),
        (33, 48),
        (1400, 1408),
        (1410, MTU),
        (1415, MTU),
        (MTU, MTU),
    ];
    for (len, padded) in cases {
        let packet = ipv4(a_ip, b_ip, &vec![0xab; len - 20]);
        a_inject.send(packet.clone()).unwrap();
        assert_eq!(
            b_written.recv_timeout(timeout).expect("B received nothing"),
            packet,
            "packet of {len} bytes"
        );
        // Skip keepalives (empty data messages) that may come in between.
        let wire = loop {
            let n = sizes.recv_timeout(timeout).expect("no data message seen");
            if n > DATA_HEADER + TAG {
                break n;
            }
        };
        assert_eq!(wire - DATA_HEADER - TAG, padded, "packet of {len} bytes");
        // A multiple of 16, or the MTU itself when the next multiple would go over it.
        assert!(padded <= MTU && (padded % 16 == 0 || padded == MTU));
    }

    a.stop();
    b.stop();
    stop.store(true, Ordering::Relaxed);
    relay_thread.join().unwrap();
}

/// Enough traffic to load the engine, in bursts of many packets and some small ones: everything
/// arrives once and in order, both with one thread and with the `parallel-crypto` helpers.
#[test]
fn heavy_traffic_stays_in_order() {
    use std::sync::atomic::{AtomicU32, Ordering};

    use oxiwg_platform::PacketBatch;

    const PACKETS: u32 = 60_000;
    const WINDOW: u32 = 600;

    struct Bursts {
        next: AtomicU32,
        received: Arc<AtomicU32>,
    }
    impl Device for Bursts {
        fn read_packet(&self, _: &mut [u8]) -> Result<usize> {
            unreachable!("the engine reads batches")
        }
        fn read_packets(&self, batch: &mut PacketBatch) -> Result<()> {
            batch.clear();
            let next = self.next.load(Ordering::Relaxed);
            // Now and then a small batch, which may take a different path.
            let burst = if next % 11 == 0 { 2 } else { 45 }.min(PACKETS - next);
            if burst == 0 || next + burst > self.received.load(Ordering::Relaxed) + WINDOW {
                std::thread::sleep(Duration::from_micros(20));
                return Ok(());
            }
            for n in next..next + burst {
                let mut payload = [0u8; 1400];
                payload[..4].copy_from_slice(&n.to_be_bytes());
                batch.push(&ipv4(
                    Ipv4Addr::new(10, 0, 0, 2),
                    Ipv4Addr::new(10, 0, 0, 1),
                    &payload,
                ));
            }
            self.next.store(next + burst, Ordering::Relaxed);
            Ok(())
        }
        fn write_packet(&self, _: &[u8]) -> Result<()> {
            Ok(())
        }
        fn mtu(&self) -> u16 {
            1420
        }
    }

    let (a_priv, a_pub) = keypair(8);
    let (b_priv, b_pub) = keypair(9);
    let b_conf: TunnelConfig = format!(
        "[Interface]\nPrivateKey = {b_priv}\n[Peer]\nPublicKey = {a_pub}\nAllowedIPs = 10.0.0.2/32\n"
    )
    .parse()
    .unwrap();
    let (b_dev, _b_inject, b_written) = mem_device();
    let b = UserspaceEngine::start(&b_conf, b_dev, local()).unwrap();
    let port = b.local_addr().unwrap().port();
    let a_conf: TunnelConfig = format!(
        "[Interface]\nPrivateKey = {a_priv}\n[Peer]\nPublicKey = {b_pub}\nAllowedIPs = 0.0.0.0/0\nEndpoint = 127.0.0.1:{port}\n"
    )
    .parse()
    .unwrap();
    let received = Arc::new(AtomicU32::new(0));
    let a_dev = Bursts {
        next: AtomicU32::new(0),
        received: received.clone(),
    };
    let a = UserspaceEngine::start(&a_conf, Arc::new(a_dev), local()).unwrap();

    // boringtun queues a limited number of packets until the handshake is done, so the first
    // ones may be missing; from there on there must be no gap.
    let mut last: Option<u32> = None;
    while last != Some(PACKETS - 1) {
        let p = b_written
            .recv_timeout(Duration::from_secs(10))
            .unwrap_or_else(|_| panic!("nothing after packet {last:?}"));
        assert_eq!(p.len(), 1420);
        let n = u32::from_be_bytes(p[20..24].try_into().unwrap());
        match last {
            Some(l) if l >= WINDOW => assert_eq!(n, l + 1),
            Some(l) => assert!(n > l, "{n} after {l}"),
            None => {}
        }
        last = Some(n);
        received.store(n + 1, Ordering::Relaxed);
    }
    assert!(b_written.try_recv().is_err(), "something arrived twice");

    let start = std::time::Instant::now();
    a.stop();
    b.stop();
    assert!(start.elapsed() < Duration::from_secs(5));
}
