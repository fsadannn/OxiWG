use std::io::ErrorKind;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime};

use boringtun::noise::errors::WireGuardError;
use boringtun::noise::handshake::parse_handshake_anon;
use boringtun::noise::rate_limiter::RateLimiter;
use boringtun::noise::{Packet, Tunn, TunnResult};
use boringtun::x25519::{PublicKey, StaticSecret};
use oxiwg_config::{Key, TunnelConfig};
use oxiwg_platform::{Device, PacketBatch, PeerStats, PlatformError, Result, TunnelStats};
use tracing::{debug, info, trace, warn};

use crate::AllowedIps;

/// Extra space WireGuard adds to each packet, and the minimum for a handshake.
const OVERHEAD: usize = 32;
const MIN_BUF: usize = 148;
/// boringtun's timers want a call every 250 ms while anything is going on (handshake
/// retries, rekeys); an idle tunnel only has keepalives and session expiry, measured in
/// seconds, so it ticks once a second.
const TIMER_TICK: Duration = Duration::from_millis(250);
const IDLE_TIMER_TICK: Duration = Duration::from_secs(1);
/// No packet in either direction for this long: the tunnel counts as idle.
const IDLE_AFTER: Duration = Duration::from_secs(3);
/// Safety net only: stopping wakes the UDP thread with a datagram to itself.
const SOCKET_TIMEOUT: Duration = Duration::from_secs(2);
/// Handshakes per second before asking for cookies (boringtun's limit).
const HANDSHAKE_RATE_LIMIT: u64 = 100;
/// WireGuard message types (first byte).
const MSG_COOKIE_REPLY: u8 = 3;
const MSG_DATA: u8 = 4;

/// Prepares the engine's UDP socket before anything is sent through it.
pub type SocketHook = Arc<dyn Fn(&UdpSocket) -> std::io::Result<()> + Send + Sync>;

#[derive(Clone, Default)]
pub struct EngineOptions {
    /// Local IP for the UDP socket. Defaults to all (`0.0.0.0` or `::` depending on the endpoint).
    pub bind_ip: Option<IpAddr>,
    /// Android has to keep the socket out of the VPN here (`VpnService.protect`), or the
    /// encrypted packets would go back into the tunnel. If it fails, the engine doesn't start.
    pub socket_hook: Option<SocketHook>,
}

impl std::fmt::Debug for EngineOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EngineOptions")
            .field("bind_ip", &self.bind_ip)
            .field("socket_hook", &self.socket_hook.is_some())
            .finish()
    }
}

struct Peer {
    public_key: Key,
    tunn: Tunn,
    endpoint: Option<SocketAddr>,
}

struct Shared {
    device: Arc<dyn Device>,
    socket: UdpSocket,
    peers: Vec<Mutex<Peer>>,
    allowed: AllowedIps,
    private: StaticSecret,
    public: PublicKey,
    buf_len: usize,
    stop: AtomicBool,
    /// When the engine started; `last_activity` counts milliseconds from it.
    epoch: Instant,
    last_activity: AtomicU64,
    /// UDP segmentation offload works on this socket (Linux and Android); turned off at the first failure.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    gso: AtomicBool,
}

/// A running tunnel. Dropping it (or calling [`stop`](Self::stop)) stops its threads.
pub struct UserspaceEngine {
    shared: Arc<Shared>,
    threads: Vec<JoinHandle<()>>,
}

impl std::fmt::Debug for UserspaceEngine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UserspaceEngine")
            .field("peers", &self.shared.peers.len())
            .field("local_addr", &self.shared.socket.local_addr().ok())
            .finish()
    }
}

fn lock(m: &Mutex<Peer>) -> MutexGuard<'_, Peer> {
    // A panic in another thread must not bring the whole tunnel down.
    m.lock().unwrap_or_else(|e| e.into_inner())
}

fn resolve(host: &str, port: u16) -> Option<SocketAddr> {
    match (host, port).to_socket_addrs() {
        Ok(mut addrs) => addrs.next(),
        Err(e) => {
            warn!(%host, error = %e, "could not resolve the endpoint");
            None
        }
    }
}

impl UserspaceEngine {
    pub fn start(config: &TunnelConfig, device: Arc<dyn Device>, options: EngineOptions) -> Result<Self> {
        let private = StaticSecret::from(*config.interface.private_key.as_bytes());
        let public = PublicKey::from(&private);
        let limiter = Arc::new(RateLimiter::new(&public, HANDSHAKE_RATE_LIMIT));

        // Pad outgoing packets to a multiple of 16 bytes (WireGuard whitepaper 5.4.6), never
        // past the interface MTU, so their exact length doesn't show on the wire. The device
        // was created with the effective MTU (the config's `MTU`, or the platform default),
        // and its packets never exceed it, so neither do padded ones. The MTU only changes
        // with a new device, and a new device means a new engine.
        let mtu = device.mtu();
        let mut allowed = AllowedIps::default();
        let mut peers = Vec::with_capacity(config.peers.len());
        for (i, p) in config.peers.iter().enumerate() {
            for net in &p.allowed_ips {
                allowed.insert(*net, i);
            }
            let endpoint = p.endpoint.as_ref().and_then(|e| resolve(&e.host, e.port));
            let index = u32::try_from(i).map_err(|_| PlatformError::Other("too many peers".into()))?;
            let mut tunn = Tunn::new(
                private.clone(),
                PublicKey::from(p.public_key.0),
                p.preshared_key.map(|k| k.0),
                p.persistent_keepalive,
                index,
                Some(limiter.clone()),
            );
            tunn.set_mtu((mtu > 0).then_some(mtu));
            peers.push(Mutex::new(Peer {
                public_key: p.public_key,
                tunn,
                endpoint,
            }));
        }

        let first_v6 = peers
            .iter()
            .find_map(|p| lock(p).endpoint)
            .is_some_and(|a| a.is_ipv6());
        let bind_ip = options.bind_ip.unwrap_or(if first_v6 {
            IpAddr::V6(Ipv6Addr::UNSPECIFIED)
        } else {
            IpAddr::V4(Ipv4Addr::UNSPECIFIED)
        });
        let socket = UdpSocket::bind((bind_ip, config.interface.listen_port.unwrap_or(0)))?;
        if let Some(hook) = &options.socket_hook {
            hook(&socket)?;
        }
        socket.set_read_timeout(Some(SOCKET_TIMEOUT))?;
        grow_buffers(&socket);
        info!(local = %socket.local_addr()?, peers = peers.len(), mtu, "userspace engine running");

        let buf_len = (usize::from(mtu) + OVERHEAD).max(MIN_BUF) + 64;
        #[cfg(any(target_os = "linux", target_os = "android"))]
        let gso = crate::batch::gso_supported(&socket);
        let shared = Arc::new(Shared {
            device,
            socket,
            peers,
            allowed,
            private,
            public,
            buf_len,
            stop: AtomicBool::new(false),
            epoch: Instant::now(),
            last_activity: AtomicU64::new(0),
            #[cfg(any(target_os = "linux", target_os = "android"))]
            gso: AtomicBool::new(gso),
        });

        let spawn = |name: &str, f: fn(&Shared)| {
            let s = shared.clone();
            thread::Builder::new()
                .name(format!("oxiwg-{name}"))
                .spawn(move || f(&s))
        };
        let threads = vec![
            spawn("device", device_loop)?,
            spawn("udp", network_loop)?,
            spawn("timers", timer_loop)?,
        ];
        Ok(Self { shared, threads })
    }

    pub fn local_addr(&self) -> Result<SocketAddr> {
        Ok(self.shared.socket.local_addr()?)
    }

    pub fn stats(&self) -> TunnelStats {
        let now = SystemTime::now();
        let peers = self
            .shared
            .peers
            .iter()
            .map(|p| {
                let p = lock(p);
                let (since, tx, rx, _, _) = p.tunn.stats();
                let mut s = PeerStats::new(&p.public_key);
                s.tx_bytes = tx as u64;
                s.rx_bytes = rx as u64;
                s.last_handshake = since.and_then(|d| now.checked_sub(d));
                s
            })
            .collect();
        TunnelStats { peers }
    }

    /// Starts a handshake with every peer that has an endpoint, instead of waiting for the first
    /// packet or keepalive: the tunnel is known to work (or not) right away.
    pub fn start_handshakes(&self) {
        let mut dst = vec![0u8; self.shared.buf_len];
        for p in &self.shared.peers {
            let mut peer = lock(p);
            if peer.endpoint.is_none() {
                continue;
            }
            let endpoint = peer.endpoint;
            if let TunnResult::WriteToNetwork(out) = peer.tunn.format_handshake_initiation(&mut dst, false) {
                self.shared.send(out, endpoint);
            }
        }
    }

    pub fn stop(mut self) {
        self.shutdown();
    }

    fn shutdown(&mut self) {
        self.shared.stop.store(true, Ordering::Relaxed);
        // Wake each thread from its wait instead of letting it time out.
        self.shared.device.interrupt();
        self.shared.wake_socket();
        for t in &self.threads {
            t.thread().unpark();
        }
        for t in self.threads.drain(..) {
            let _ = t.join();
        }
    }
}

impl Drop for UserspaceEngine {
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// Socket buffers big enough for bursts at gigabit speeds (the defaults, ~200 KB on Linux,
/// overflow and drop packets, which TCP inside the tunnel sees as loss). wireguard-go uses
/// the same size.
const SOCKET_BUFFER: usize = 7 << 20;

fn grow_buffers(socket: &UdpSocket) {
    // Linux caps the plain options at net.core.[rw]mem_max; the service has CAP_NET_ADMIN,
    // which the FORCE variants need.
    #[cfg(target_os = "linux")]
    if crate::sockopt::force_buffers(socket, SOCKET_BUFFER) {
        return;
    }
    let s = socket2::SockRef::from(socket);
    if let Err(e) = s.set_recv_buffer_size(SOCKET_BUFFER) {
        debug!(error = %e, "could not grow the UDP receive buffer");
    }
    if let Err(e) = s.set_send_buffer_size(SOCKET_BUFFER) {
        debug!(error = %e, "could not grow the UDP send buffer");
    }
}

impl Shared {
    fn stopped(&self) -> bool {
        self.stop.load(Ordering::Relaxed)
    }

    fn touch(&self) {
        let ms = self.epoch.elapsed().as_millis() as u64;
        // Relaxed and only when it moved by a few ms: the hot path stays a plain load.
        if ms > self.last_activity.load(Ordering::Relaxed) + 50 {
            self.last_activity.store(ms, Ordering::Relaxed);
        }
    }

    fn idle(&self) -> bool {
        let last = Duration::from_millis(self.last_activity.load(Ordering::Relaxed));
        self.epoch.elapsed().saturating_sub(last) >= IDLE_AFTER
    }

    /// Sends an empty datagram to our own socket so a waiting `recv_from` returns.
    fn wake_socket(&self) {
        let Ok(mut addr) = self.socket.local_addr() else {
            return;
        };
        if addr.ip().is_unspecified() {
            addr.set_ip(match addr.ip() {
                IpAddr::V4(_) => Ipv4Addr::LOCALHOST.into(),
                IpAddr::V6(_) => Ipv6Addr::LOCALHOST.into(),
            });
        }
        let _ = self.socket.send_to(&[], addr);
    }

    fn send(&self, data: &[u8], to: Option<SocketAddr>) {
        match to {
            Some(addr) => {
                if let Err(e) = self.socket.send_to(data, addr) {
                    debug!(%addr, error = %e, "UDP send failed");
                }
            }
            None => trace!("peer has no known endpoint; packet dropped"),
        }
    }

    /// Finds the peer of an incoming datagram.
    fn peer_for(&self, packet: &Packet<'_>) -> Option<usize> {
        let idx = match packet {
            Packet::HandshakeInit(init) => {
                let half = parse_handshake_anon(&self.private, &self.public, init).ok()?;
                return self
                    .peers
                    .iter()
                    .position(|p| lock(p).public_key.0 == half.peer_static_public);
            }
            Packet::HandshakeResponse(p) => p.receiver_idx,
            Packet::PacketCookieReply(p) => p.receiver_idx,
            Packet::PacketData(p) => p.receiver_idx,
        };
        let i = (idx >> 8) as usize;
        (i < self.peers.len()).then_some(i)
    }
}

/// Most bytes in one UDP GSO send (the kernel's limit is a 64 KiB UDP datagram).
const GSO_MAX_BYTES: usize = 65000;

/// Encrypted datagrams waiting to be sent: runs of equal-sized datagrams for one endpoint go
/// out with a single UDP GSO send on Linux. Packets are encrypted straight into the buffer.
struct Outbox {
    buf: Vec<u8>,
    used: usize,
    to: Option<SocketAddr>,
    segment: usize,
    count: usize,
}

impl Outbox {
    fn new(buf_len: usize) -> Self {
        Self {
            buf: vec![0; GSO_MAX_BYTES + buf_len],
            used: 0,
            to: None,
            segment: 0,
            count: 0,
        }
    }

    /// Room for the next datagram; it must fit within `buf_len` bytes.
    fn spare(&mut self) -> &mut [u8] {
        &mut self.buf[self.used..]
    }

    /// Takes the `len` bytes just written to [`spare`](Self::spare) as a datagram for `to`.
    fn commit(&mut self, s: &Shared, len: usize, to: Option<SocketAddr>) {
        let fits = self.count > 0
            && to == self.to
            && len <= self.segment
            && self.used + len <= GSO_MAX_BYTES
            && self.count < crate::MAX_GSO_SEGMENTS;
        if self.count > 0 && !fits {
            // Send what came before, then move this datagram to the front.
            let (start, end) = (self.used, self.used + len);
            self.flush(s);
            self.buf.copy_within(start..end, 0);
        }
        if self.count == 0 {
            self.to = to;
            self.segment = len;
        }
        self.used += len;
        self.count += 1;
        if len < self.segment {
            self.flush(s); // a shorter datagram ends a GSO run
        }
    }

    fn flush(&mut self, s: &Shared) {
        if self.count == 0 {
            return;
        }
        let data = &self.buf[..self.used];
        match self.to {
            None => trace!("peer has no known endpoint; packet dropped"),
            Some(to) => {
                #[cfg(any(target_os = "linux", target_os = "android"))]
                if self.count > 1 && s.gso.load(Ordering::Relaxed) {
                    match crate::batch::send_segments(&s.socket, data, self.segment, to) {
                        Ok(()) => {
                            self.reset();
                            return;
                        }
                        Err(e)
                            if matches!(
                                e.raw_os_error(),
                                Some(libc::EIO | libc::EINVAL | libc::ENOPROTOOPT)
                            ) =>
                        {
                            debug!(error = %e, "UDP GSO unavailable; sending datagrams one by one");
                            s.gso.store(false, Ordering::Relaxed);
                        }
                        Err(e) => {
                            debug!(%to, error = %e, "UDP send failed");
                            self.reset();
                            return;
                        }
                    }
                }
                for d in data.chunks(self.segment) {
                    s.send(d, Some(to));
                }
            }
        }
        self.reset();
    }

    fn reset(&mut self) {
        self.used = 0;
        self.count = 0;
    }
}

/// Device → network: encrypts each packet for its peer.
fn device_loop(s: &Shared) {
    let mut batch = PacketBatch::default();
    let mut out = Outbox::new(s.buf_len);
    while !s.stopped() {
        if let Err(e) = s.device.read_packets(&mut batch) {
            warn!(error = %e, "error reading from the device; stopping the tunnel");
            s.stop.store(true, Ordering::Relaxed);
            break;
        }
        if batch.is_empty() {
            continue;
        }
        s.touch();
        for packet in batch.iter() {
            let Some(dst_ip) = Tunn::dst_address(packet) else {
                continue;
            };
            let Some(i) = s.allowed.lookup(dst_ip) else {
                trace!(%dst_ip, "no peer for destination");
                continue;
            };
            let mut peer = lock(&s.peers[i]);
            let endpoint = peer.endpoint;
            match peer.tunn.encapsulate(packet, out.spare()) {
                TunnResult::WriteToNetwork(d) => {
                    let len = d.len();
                    drop(peer);
                    out.commit(s, len, endpoint);
                }
                TunnResult::Err(e) => debug!(?e, "encryption failed"),
                _ => {}
            }
        }
        out.flush(s);
    }
}

/// Decrypted batches waiting for the device writer; a small queue keeps latency low.
const WRITE_QUEUE: usize = 4;
/// Batches of up to this many packets are written on the receiving thread when the writer is
/// idle (more measured slower for small packets on Linux).
const INLINE_WRITE: usize = 1;

/// Network → device: decrypts and delivers only what comes from the peer's AllowedIPs.
///
/// Writing to the device is the most expensive step (the system's network stack processes
/// the packet in the writer's time), so it runs on its own thread: this one receives and
/// decrypts the next batch while the writer delivers the previous one. One FIFO queue
/// between them keeps packets in order.
fn network_loop(s: &Shared) {
    let (to_writer, batches) = std::sync::mpsc::sync_channel::<PacketBatch>(WRITE_QUEUE);
    let (recycle, recycled) = std::sync::mpsc::channel::<PacketBatch>();
    // Batches handed over and not yet written.
    let queued = AtomicUsize::new(0);
    let queued = &queued;
    thread::scope(|scope| {
        let writer = thread::Builder::new()
            .name("oxiwg-write".into())
            .spawn_scoped(scope, move || {
                for batch in batches {
                    for packet in batch.iter() {
                        if let Err(e) = s.device.write_packet(packet) {
                            debug!(error = %e, "failed to write to the device");
                        }
                    }
                    let _ = recycle.send(batch);
                    queued.fetch_sub(1, Ordering::Release);
                }
            });
        if let Err(e) = writer {
            warn!(error = %e, "could not start the device writer; stopping the tunnel");
            s.stop.store(true, Ordering::Relaxed);
            return;
        }
        let mut out = PacketBatch::default();
        let mut hand_over = move |out: &mut PacketBatch| {
            if out.is_empty() {
                return;
            }
            // A small batch while the writer is idle is written right here: waking another
            // thread costs more than the write (several times more on Windows, where a
            // receive returns one datagram). Only when the queue is empty, so order holds.
            if out.len() <= INLINE_WRITE && queued.load(Ordering::Acquire) == 0 {
                for packet in out.iter() {
                    if let Err(e) = s.device.write_packet(packet) {
                        debug!(error = %e, "failed to write to the device");
                    }
                }
                out.clear();
                return;
            }
            queued.fetch_add(1, Ordering::Release);
            let next = recycled.try_recv().unwrap_or_default();
            let full = std::mem::replace(out, next);
            let _ = to_writer.send(full);
            out.clear();
        };
        receive_loop(s, &mut out, &mut hand_over);
        // Dropping the queue's sender (inside hand_over) ends the writer once it has drained
        // the queue; the scope then waits for it.
        drop(hand_over);
    });
}

fn receive_loop(s: &Shared, out: &mut PacketBatch, hand_over: &mut impl FnMut(&mut PacketBatch)) {
    let mut dst = vec![0u8; 65536];
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        if crate::batch::enable_gro(&s.socket) {
            debug!("UDP GRO enabled");
        }
        let mut batch = crate::batch::RecvBatch::default();
        while !s.stopped() {
            match batch.recv(&s.socket) {
                Ok(_) => {
                    batch.for_each(|datagram, from| handle_datagram(s, datagram, from, &mut dst, out));
                    hand_over(out);
                }
                Err(e) if is_transient(&e) => continue,
                Err(e) => {
                    warn!(error = %e, "UDP socket error");
                    continue;
                }
            }
        }
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        let mut src = vec![0u8; 65536];
        while !s.stopped() {
            match s.socket.recv_from(&mut src) {
                Ok((n, from)) => {
                    handle_datagram(s, &src[..n], from, &mut dst, out);
                    hand_over(out);
                }
                Err(e) if is_transient(&e) => continue,
                Err(e) => {
                    warn!(error = %e, "UDP socket error");
                    continue;
                }
            }
        }
    }
}

fn is_transient(e: &std::io::Error) -> bool {
    // On Windows, an earlier ICMP "port unreachable" shows up as ConnectionReset.
    matches!(
        e.kind(),
        ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted | ErrorKind::ConnectionReset
    )
}

fn handle_datagram(s: &Shared, datagram: &[u8], from: SocketAddr, dst: &mut [u8], out: &mut PacketBatch) {
    if datagram.is_empty() {
        return; // our own wake-up (or an empty datagram)
    }
    s.touch();
    let Some(i) = Tunn::parse_incoming_packet(datagram)
        .ok()
        .and_then(|p| s.peer_for(&p))
    else {
        trace!(%from, "datagram from unknown peer");
        return;
    };
    let mut peer = lock(&s.peers[i]);
    let mut input: &[u8] = datagram;
    // Whether the datagram proved to come from the peer (it decrypted, or was a valid
    // handshake message); only then may it move the peer's endpoint.
    let mut authentic = false;
    let is_data = datagram.first() == Some(&MSG_DATA);
    loop {
        let first = !input.is_empty();
        match peer.tunn.decapsulate(Some(from.ip()), input, dst) {
            TunnResult::Done => {
                // For a data message, Done is a keepalive that decrypted.
                authentic |= first && is_data;
                break;
            }
            TunnResult::Err(WireGuardError::DuplicateCounter) => break,
            TunnResult::Err(e) => {
                debug!(?e, %from, "datagram rejected");
                break;
            }
            TunnResult::WriteToNetwork(out) => {
                // A handshake answer is only produced for an authentic message; a cookie
                // reply (the rate limiter under load) is sent before any check.
                authentic |= first && out.first() != Some(&MSG_COOKIE_REPLY);
                s.send(out, Some(from));
                input = &[]; // drain the queue of pending packets
                continue;
            }
            TunnResult::WriteToTunnelV4(pkt, src_ip) => {
                authentic = true;
                deliver(s, i, pkt, src_ip.into(), out);
            }
            TunnResult::WriteToTunnelV6(pkt, src_ip) => {
                authentic = true;
                deliver(s, i, pkt, src_ip.into(), out);
            }
        }
        break;
    }
    // Roaming: the peer may change IP/port; reply to where it last spoke from. Only
    // authenticated datagrams count, or anyone could redirect the tunnel's traffic by
    // spoofing a packet with a valid-looking header.
    if authentic && peer.endpoint != Some(from) {
        debug!(%from, "peer endpoint changed");
        peer.endpoint = Some(from);
    }
}

/// Queues a decrypted packet for the device writer.
fn deliver(s: &Shared, peer: usize, packet: &[u8], src: IpAddr, out: &mut PacketBatch) {
    if packet.is_empty() {
        return; // keepalive
    }
    if !s.allowed.allows(peer, src) {
        debug!(%src, "source outside the peer's AllowedIPs; dropped");
        return;
    }
    out.push(packet);
}

/// Handshakes, rekeys and keepalives.
fn timer_loop(s: &Shared) {
    let mut dst = vec![0u8; s.buf_len];
    while !s.stopped() {
        // Parked rather than slept, so stopping (which unparks it) doesn't wait a tick.
        thread::park_timeout(if s.idle() { IDLE_TIMER_TICK } else { TIMER_TICK });
        if s.stopped() {
            break;
        }
        for p in &s.peers {
            let mut peer = lock(p);
            let endpoint = peer.endpoint;
            match peer.tunn.update_timers(&mut dst) {
                TunnResult::WriteToNetwork(out) => s.send(out, endpoint),
                TunnResult::Err(WireGuardError::ConnectionExpired) => {}
                TunnResult::Err(e) => debug!(?e, "timer error"),
                _ => {}
            }
        }
    }
}
