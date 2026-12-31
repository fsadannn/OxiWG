use std::io::ErrorKind;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::{Receiver, SyncSender, channel, sync_channel};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime};

use boringtun::noise::errors::WireGuardError;
use boringtun::noise::handshake::parse_handshake_anon;
use boringtun::noise::rate_limiter::RateLimiter;
use boringtun::noise::{IndexTable, Packet, Tunn, TunnResult};
use boringtun::x25519::{PublicKey, StaticSecret};
use oxiwg_config::{Key, TunnelConfig};
use oxiwg_platform::{Device, PacketBatch, PeerStats, PlatformError, Result, TunnelStats};
use tracing::{debug, info, trace, warn};

use crate::AllowedIps;

/// Extra space WireGuard adds to each packet, and the minimum for a handshake.
const OVERHEAD: usize = 32;
const MIN_BUF: usize = 148;
/// Least bytes in a batch worth waking the helpers for.
#[cfg(feature = "parallel-crypto")]
const MIN_PARALLEL: usize = 16 * 1024;
/// Encrypted batches waiting to be sent.
#[cfg(feature = "parallel-crypto")]
const SEND_QUEUE: usize = 8;
/// Most bytes padding adds to a packet.
const MAX_PADDING: usize = 15;
/// boringtun's timers want a call every 250 ms while anything is going on (handshake
/// retries, rekeys); an idle tunnel only has keepalives and session expiry, measured in
/// seconds, so it ticks once a second.
const TIMER_TICK: Duration = Duration::from_millis(250);
const IDLE_TIMER_TICK: Duration = Duration::from_secs(1);
/// No packet in either direction for this long: the tunnel counts as idle.
const IDLE_AFTER: Duration = Duration::from_secs(3);
/// Safety net only: stopping wakes the UDP thread with a datagram to itself.
const SOCKET_TIMEOUT: Duration = Duration::from_secs(2);
/// Before reading again after an error of the UDP socket.
const SOCKET_ERROR_PAUSE: Duration = Duration::from_millis(100);
/// Handshakes per second before asking for cookies (boringtun's limit).
const HANDSHAKE_RATE_LIMIT: u64 = 100;
/// WireGuard drops a session this long after its handshake (`Reject-After-Time`).
const SESSION_LIFE: Duration = Duration::from_secs(180);
/// WireGuard message types (first byte).
const MSG_HANDSHAKE_INIT: u8 = 1;
const MSG_DATA: u8 = 4;
const COOKIE_REPLY_LEN: usize = 64;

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
    /// When the first handshake request was sent since the peer last proved to be there.
    asked: Option<Instant>,
}

impl Peer {
    /// Call it with every message the tunnel wants sent.
    fn note_sent(&mut self, message: &[u8]) {
        if message.first() == Some(&MSG_HANDSHAKE_INIT) && self.asked.is_none() {
            self.asked = Some(Instant::now());
        }
    }
}

struct Shared {
    device: Arc<dyn Device>,
    socket: UdpSocket,
    peers: Vec<Mutex<Peer>>,
    allowed: AllowedIps,
    private: StaticSecret,
    public: PublicKey,
    /// Shared by all the peers; checks handshake messages before anything else looks at them.
    limiter: Arc<RateLimiter>,
    /// Which peer each handshake and session belongs to: their identifiers are random.
    indexes: Arc<IndexTable>,
    buf_len: usize,
    stop: AtomicBool,
    /// When the engine started; `last_activity` counts milliseconds from it.
    epoch: Instant,
    last_activity: AtomicU64,
    /// The last send failed, so the next failure isn't news.
    send_failing: AtomicBool,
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
        let indexes = Arc::new(IndexTable::new());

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
            )
            .with_index_table(indexes.clone());
            tunn.set_mtu((mtu > 0).then_some(mtu));
            peers.push(Mutex::new(Peer {
                public_key: p.public_key,
                tunn,
                endpoint,
                asked: None,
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
        let gso = {
            // Never on Android: some phones' kernels accept every batch and lose it, without
            // an error to fall back on. A phone needs far less speed
            // than GSO gives.
            let supported = crate::batch::gso_supported(&socket);
            let used = supported && cfg!(target_os = "linux");
            info!(supported, used, "UDP GSO");
            used
        };
        let shared = Arc::new(Shared {
            device,
            socket,
            peers,
            allowed,
            private,
            public,
            limiter,
            indexes,
            buf_len,
            stop: AtomicBool::new(false),
            epoch: Instant::now(),
            last_activity: AtomicU64::new(0),
            send_failing: AtomicBool::new(false),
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
                peer.note_sent(out);
                self.shared.send(out, endpoint);
            }
        }
    }

    /// Since when the tunnel waits for an answer to a handshake request. `None` if no peer owes
    /// one, or if another peer still has a valid session: then the tunnel isn't cut off.
    pub fn unanswered_since(&self) -> Option<Instant> {
        let mut last = None;
        for p in &self.shared.peers {
            let peer = lock(p);
            match peer.asked {
                Some(asked) => last = last.max(Some(asked)),
                None if peer.tunn.stats().0.is_some_and(|age| age < SESSION_LIFE) => return None,
                None => {}
            }
        }
        last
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

    /// Logs when sending starts to fail (no network, for one) and when it works again; not
    /// every packet in between.
    fn note_send(&self, to: SocketAddr, error: Option<std::io::Error>) {
        match error {
            Some(e) => {
                if !self.send_failing.swap(true, Ordering::Relaxed) {
                    warn!(%to, error = %e, "UDP sends are failing");
                }
            }
            // A plain load on the hot path.
            None if self.send_failing.load(Ordering::Relaxed) => {
                self.send_failing.store(false, Ordering::Relaxed);
                info!("UDP sends work again");
            }
            None => {}
        }
    }

    fn send(&self, data: &[u8], to: Option<SocketAddr>) {
        match to {
            Some(addr) => {
                let sent = self.socket.send_to(data, addr);
                self.note_send(addr, sent.err());
            }
            None => trace!("peer has no known endpoint; packet dropped"),
        }
    }

    fn write(&self, packet: &[u8]) {
        if let Err(e) = self.device.write_packet(packet) {
            debug!(error = %e, "failed to write to the device");
        }
    }

    /// The peer a `receiver_idx` belongs to.
    fn peer_with_index(&self, index: u32) -> Option<usize> {
        let i = usize::try_from(self.indexes.peer(index)?).ok()?;
        (i < self.peers.len()).then_some(i)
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
        self.peer_with_index(idx)
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn gso_unavailable(e: &std::io::Error) -> bool {
    matches!(
        e.raw_os_error(),
        Some(libc::EIO | libc::EINVAL | libc::ENOPROTOOPT)
    )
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
                            s.note_send(to, None);
                            self.reset();
                            return;
                        }
                        Err(e) if gso_unavailable(&e) => {
                            debug!(error = %e, "UDP GSO unavailable; sending datagrams one by one");
                            s.gso.store(false, Ordering::Relaxed);
                        }
                        Err(e) => {
                            s.note_send(to, Some(e));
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
#[cfg(not(feature = "parallel-crypto"))]
fn device_loop(s: &Shared) {
    read_loop(s, |_, _| false);
}

/// Device → network. While there is a lot to send, batches are encrypted by the helpers and
/// sent, in order, by a thread of their own; otherwise everything happens on this one.
#[cfg(feature = "parallel-crypto")]
fn device_loop(s: &Shared) {
    use crate::parallel::{Crew, Load, Processed};

    let mut crew = Crew::new("seal");
    let mut load = Load::new(Instant::now());
    let (to_sender, sealed) = sync_channel::<(usize, Receiver<Processed>)>(SEND_QUEUE);
    let (recycle, recycled) = channel::<Processed>();
    // Batches handed over and not yet sent.
    let queued = AtomicUsize::new(0);
    let queued = &queued;
    thread::scope(|scope| {
        let sender = thread::Builder::new()
            .name("oxiwg-send".into())
            .spawn_scoped(scope, move || {
                for (i, result) in sealed {
                    if let Ok(work) = result.recv() {
                        send_sealed(s, i, &work);
                        let _ = recycle.send(work);
                    }
                    queued.fetch_sub(1, Ordering::Release);
                }
            });
        if let Err(e) = sender {
            debug!(error = %e, "could not start the sender thread; encrypting on one thread");
            return read_loop(s, |_, _| false);
        }
        read_loop(s, move |batch, spent| {
            let busy = queued.load(Ordering::Acquire) > 0;
            // Before the size check: every batch counts.
            let loaded = load.parallel(Instant::now(), batch.bytes(), spent);
            // While batches are on their way, small ones follow them rather than wait.
            if !crew.is_useful() || !loaded || (!busy && batch.bytes() < MIN_PARALLEL) {
                return wait_for(s, queued);
            }
            let Some(i) = one_peer(s, batch) else {
                return wait_for(s, queued);
            };
            // No session yet (or any more): encapsulate queues the packets and starts a handshake.
            let Some(session) = lock(&s.peers[i]).tunn.sending_session() else {
                return wait_for(s, queued);
            };
            let mut work = recycled.try_recv().unwrap_or_default();
            std::mem::swap(&mut work.input, batch);
            let result = crew.submit(work, move |packet, out| {
                let dst = out.packets.spare(packet.len() + OVERHEAD + MAX_PADDING);
                // None only if the session ran out just now; the next batch won't get it.
                if let Some(n) = session.seal(packet, dst).map(|d| d.len()) {
                    out.packets.commit(n);
                    out.bytes += packet.len();
                    out.authentic += 1;
                }
            });
            queued.fetch_add(1, Ordering::Release);
            let _ = to_sender.send((i, result));
            true
        });
    });
}

/// Waits until everything handed over is out, so what this thread does next can't overtake it.
#[cfg(feature = "parallel-crypto")]
fn wait_for(s: &Shared, queued: &AtomicUsize) -> bool {
    while queued.load(Ordering::Acquire) > 0 && !s.stopped() {
        thread::yield_now();
    }
    false
}

/// Reads batches from the device. `offload` takes a batch and returns `true`, or leaves it for
/// this thread to encrypt and send; it also gets how long the last batch took on this thread.
fn read_loop(s: &Shared, mut offload: impl FnMut(&mut PacketBatch, Duration) -> bool) {
    let mut spent = Duration::ZERO;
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
        if offload(&mut batch, std::mem::take(&mut spent)) {
            continue;
        }
        let start = cfg!(feature = "parallel-crypto").then(Instant::now);
        for packet in batch.iter() {
            let Some(dst_ip) = Tunn::dst_address(packet) else {
                continue;
            };
            let Some(i) = s.allowed.lookup(dst_ip) else {
                trace!(%dst_ip, "no peer for destination");
                continue;
            };
            // Only one larger than the MTU, if someone raised the adapter's, doesn't fit yet.
            let needed = packet.len() + OVERHEAD + MAX_PADDING;
            if out.spare().len() < needed {
                out.flush(s);
                if out.spare().len() < needed {
                    debug!(len = packet.len(), "packet too big; dropped");
                    continue;
                }
            }
            let mut peer = lock(&s.peers[i]);
            let endpoint = peer.endpoint;
            match peer.tunn.encapsulate(packet, out.spare()) {
                TunnResult::WriteToNetwork(d) => {
                    let len = d.len();
                    peer.note_sent(d);
                    drop(peer);
                    out.commit(s, len, endpoint);
                }
                TunnResult::Err(e) => debug!(?e, "encryption failed"),
                _ => {}
            }
        }
        out.flush(s);
        spent = start.map_or(Duration::ZERO, |t| t.elapsed());
    }
}

/// The peer of every packet in the batch; `None` if they are for different ones.
#[cfg(feature = "parallel-crypto")]
fn one_peer(s: &Shared, batch: &PacketBatch) -> Option<usize> {
    let mut peers = batch
        .iter()
        .map(|p| Tunn::dst_address(p).and_then(|ip| s.allowed.lookup(ip)));
    let first = peers.next()??;
    peers.all(|p| p == Some(first)).then_some(first)
}
#[cfg(feature = "parallel-crypto")]
fn send_sealed(s: &Shared, i: usize, work: &crate::parallel::Processed) {
    if work.authentic == 0 {
        return;
    }
    let endpoint = lock(&s.peers[i]).endpoint;
    match endpoint {
        Some(to) => send_run(s, work.packets.iter(), to),
        None => trace!("peer has no known endpoint; packets dropped"),
    }
    lock(&s.peers[i]).tunn.note_sent(work.bytes);
}

/// Sends datagrams in order, runs of equal-sized ones with one UDP GSO call on Linux.
#[cfg(feature = "parallel-crypto")]
fn send_run<'a>(s: &Shared, datagrams: impl Iterator<Item = &'a [u8]>, to: SocketAddr) {
    #[cfg(target_os = "linux")]
    {
        let mut run: Vec<std::io::IoSlice<'_>> = Vec::with_capacity(crate::MAX_GSO_SEGMENTS);
        let mut used = 0;
        for d in datagrams {
            let segment = run.first().map_or(d.len(), |f| f.len());
            let ended = run.last().is_some_and(|l| l.len() < segment);
            if ended
                || d.len() > segment
                || used + d.len() > GSO_MAX_BYTES
                || run.len() == crate::MAX_GSO_SEGMENTS
            {
                flush_run(s, &run, to);
                run.clear();
                used = 0;
            }
            used += d.len();
            run.push(std::io::IoSlice::new(d));
        }
        flush_run(s, &run, to);
    }
    #[cfg(not(target_os = "linux"))]
    for d in datagrams {
        s.send(d, Some(to));
    }
}

#[cfg(all(feature = "parallel-crypto", target_os = "linux"))]
fn flush_run(s: &Shared, run: &[std::io::IoSlice<'_>], to: SocketAddr) {
    if run.len() > 1 && s.gso.load(Ordering::Relaxed) {
        match crate::batch::send_pieces(&s.socket, run, run[0].len(), to) {
            Ok(()) => {
                s.note_send(to, None);
                return;
            }
            Err(e) if gso_unavailable(&e) => {
                debug!(error = %e, "UDP GSO unavailable; sending datagrams one by one");
                s.gso.store(false, Ordering::Relaxed);
            }
            Err(e) => {
                s.note_send(to, Some(e));
                return;
            }
        }
    }
    for d in run {
        s.send(d, Some(to));
    }
}

/// What the device writer gets, in the order it was received.
enum Incoming {
    Decrypted(PacketBatch),
    /// Being decrypted by a helper: data messages of one session, all from one address.
    #[cfg(all(feature = "parallel-crypto", target_os = "linux"))]
    Decrypting {
        result: Receiver<crate::parallel::Processed>,
        peer: usize,
        session: u32,
        from: SocketAddr,
    },
}

/// Decrypted batches waiting for the device writer; a small queue keeps latency low.
const WRITE_QUEUE: usize = 4;
/// Most packets per batch given to a helper. Helpers may finish out of order, and all that can be
/// on its way at once (the queue, one being written and one waiting to get in) has to fit in
/// boringtun's replay window of 1024 packets, or late ones would be refused.
#[cfg(all(feature = "parallel-crypto", target_os = "linux"))]
const MAX_OPEN_PACKETS: usize = 1024 / (WRITE_QUEUE + 2) * 3 / 4;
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
    let (to_writer, incoming) = sync_channel::<Incoming>(WRITE_QUEUE);
    let (recycle, recycled) = channel::<PacketBatch>();
    #[cfg(all(feature = "parallel-crypto", target_os = "linux"))]
    let (reuse, reusable) = channel();
    // Batches handed over and not yet written.
    let queued = AtomicUsize::new(0);
    let queued = &queued;
    thread::scope(|scope| {
        let writer = thread::Builder::new()
            .name("oxiwg-write".into())
            .spawn_scoped(scope, move || {
                for batch in incoming {
                    match batch {
                        Incoming::Decrypted(batch) => {
                            for packet in batch.iter() {
                                s.write(packet);
                            }
                            let _ = recycle.send(batch);
                        }
                        #[cfg(all(feature = "parallel-crypto", target_os = "linux"))]
                        Incoming::Decrypting {
                            result,
                            peer,
                            session,
                            from,
                        } => {
                            if let Ok(work) = result.recv() {
                                write_opened(s, peer, session, from, &work);
                                let _ = reuse.send(work);
                            }
                        }
                    }
                    queued.fetch_sub(1, Ordering::Release);
                }
            });
        if let Err(e) = writer {
            warn!(error = %e, "could not start the device writer; stopping the tunnel");
            s.stop.store(true, Ordering::Relaxed);
            return;
        }
        // Dropping it, with the queue's sender, ends the writer once it has drained the queue;
        // the scope then waits for it.
        receive_loop(
            s,
            Writer {
                s,
                queue: to_writer,
                queued,
                recycled,
                #[cfg(all(feature = "parallel-crypto", target_os = "linux"))]
                crew: crate::parallel::Crew::new("open"),
                #[cfg(all(feature = "parallel-crypto", target_os = "linux"))]
                reusable,
                #[cfg(all(feature = "parallel-crypto", target_os = "linux"))]
                load: crate::parallel::Load::new(Instant::now()),
                #[cfg(all(feature = "parallel-crypto", target_os = "linux"))]
                spent: Duration::ZERO,
            },
        );
    });
}

/// The receiving thread's side of the queue to the device writer.
struct Writer<'a> {
    s: &'a Shared,
    queue: SyncSender<Incoming>,
    queued: &'a AtomicUsize,
    recycled: Receiver<PacketBatch>,
    #[cfg(all(feature = "parallel-crypto", target_os = "linux"))]
    crew: crate::parallel::Crew,
    #[cfg(all(feature = "parallel-crypto", target_os = "linux"))]
    reusable: Receiver<crate::parallel::Processed>,
    #[cfg(all(feature = "parallel-crypto", target_os = "linux"))]
    load: crate::parallel::Load,
    /// How long the last batch took to decrypt on this thread.
    #[cfg(all(feature = "parallel-crypto", target_os = "linux"))]
    spent: Duration,
}

impl Writer<'_> {
    fn push(&self, batch: Incoming) {
        self.queued.fetch_add(1, Ordering::Release);
        let _ = self.queue.send(batch);
    }

    /// Delivers the decrypted packets in `out`, leaving it empty.
    fn hand_over(&self, out: &mut PacketBatch) {
        if out.is_empty() {
            return;
        }
        // A small batch while the writer is idle is written right here: waking another
        // thread costs more than the write (several times more on Windows, where a
        // receive returns one datagram). Only when the queue is empty, so order holds.
        if out.len() <= INLINE_WRITE && self.queued.load(Ordering::Acquire) == 0 {
            for packet in out.iter() {
                self.s.write(packet);
            }
            out.clear();
            return;
        }
        let next = self.recycled.try_recv().unwrap_or_default();
        self.push(Incoming::Decrypted(std::mem::replace(out, next)));
        out.clear();
    }

    /// Hands what was received together to the helpers, if it is a lot and all of it is data
    /// of one session from one address. Returns `false`, with nothing done, otherwise.
    #[cfg(all(feature = "parallel-crypto", target_os = "linux"))]
    fn decrypt_in_parallel(&mut self, received: &crate::batch::RecvBatch) -> bool {
        let bytes = received.bytes();
        let spent = std::mem::take(&mut self.spent);
        let loaded = self.load.parallel(Instant::now(), bytes, spent);
        if !loaded || !self.crew.is_useful() || bytes < MIN_PARALLEL {
            return false;
        }
        let mut origin = None;
        let mut same = true;
        received.for_each(|d, from| {
            // Message type (with its reserved zeros) and receiver index.
            let key = d.first_chunk::<8>().map(|h| (*h, from));
            same = same && key.is_some() && *origin.get_or_insert(key) == key;
        });
        let Some(Some((header, from))) = origin else {
            return false;
        };
        if !same || header[..4] != [MSG_DATA, 0, 0, 0] {
            return false;
        }
        let index = u32::from_le_bytes([header[4], header[5], header[6], header[7]]);
        let Some(i) = self.s.peer_with_index(index) else {
            return false;
        };
        let peer = &self.s.peers[i];
        if lock(peer).tunn.receiving_session(index).is_none() {
            return false;
        }
        self.s.touch();
        let mut work: crate::parallel::Processed = self.reusable.try_recv().unwrap_or_default();
        work.input.clear();
        received.for_each(|d, _| {
            work.input.push(d);
            if work.input.len() == MAX_OPEN_PACKETS {
                let next = self.reusable.try_recv().unwrap_or_default();
                self.submit(std::mem::replace(&mut work, next), i, index, from);
                work.input.clear();
            }
        });
        if !work.input.is_empty() {
            self.submit(work, i, index, from);
        }
        true
    }

    #[cfg(all(feature = "parallel-crypto", target_os = "linux"))]
    fn submit(&mut self, work: crate::parallel::Processed, peer: usize, index: u32, from: SocketAddr) {
        // Gone only if a handshake replaced it just now: those packets are lost, as they would
        // be a moment later.
        let Some(session) = lock(&self.s.peers[peer]).tunn.receiving_session(index) else {
            return;
        };
        let result = self.crew.submit(work, move |datagram, out| {
            let Ok(Packet::PacketData(data)) = Tunn::parse_incoming_packet(datagram) else {
                return;
            };
            let (n, src): (usize, Option<IpAddr>) =
                match session.open(data, out.packets.spare(datagram.len())) {
                    TunnResult::WriteToTunnelV4(p, src) => (p.len(), Some(src.into())),
                    TunnResult::WriteToTunnelV6(p, src) => (p.len(), Some(src.into())),
                    TunnResult::Done => (0, None), // keepalive
                    TunnResult::Err(e) => return debug!(?e, "datagram rejected"),
                    TunnResult::WriteToNetwork(_) => return,
                };
            out.packets.commit(n);
            out.sources.extend(src);
            out.bytes += n;
            out.authentic += 1;
        });
        self.push(Incoming::Decrypting {
            result,
            peer,
            session: index,
            from,
        });
    }
}

/// Delivers what a helper decrypted and tells the peer about it.
#[cfg(all(feature = "parallel-crypto", target_os = "linux"))]
fn write_opened(s: &Shared, i: usize, session: u32, from: SocketAddr, work: &crate::parallel::Processed) {
    if work.authentic > 0 {
        let mut peer = lock(&s.peers[i]);
        peer.tunn.note_received(session, work.bytes);
        peer.asked = None;
        if peer.endpoint != Some(from) {
            debug!(%from, "peer endpoint changed");
            peer.endpoint = Some(from);
        }
    }
    for (packet, src) in work.packets.iter().zip(&work.sources) {
        if s.allowed.allows(i, *src) {
            s.write(packet);
        } else {
            debug!(%src, "source outside the peer's AllowedIPs; dropped");
        }
    }
}

fn receive_loop(s: &Shared, #[allow(unused_mut)] mut writer: Writer<'_>) {
    let mut out = PacketBatch::default();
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
                    #[cfg(feature = "parallel-crypto")]
                    if writer.decrypt_in_parallel(&batch) {
                        continue;
                    }
                    #[cfg(feature = "parallel-crypto")]
                    let start = Instant::now();
                    batch.for_each(|datagram, from| handle_datagram(s, datagram, from, &mut dst, &mut out));
                    #[cfg(feature = "parallel-crypto")]
                    {
                        writer.spent = start.elapsed();
                    }
                    writer.hand_over(&mut out);
                }
                Err(e) if is_transient(&e) => continue,
                Err(e) => {
                    warn!(error = %e, "UDP socket error");
                    // It may not go away: don't spin or fill the log.
                    thread::park_timeout(SOCKET_ERROR_PAUSE);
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
                    handle_datagram(s, &src[..n], from, &mut dst, &mut out);
                    writer.hand_over(&mut out);
                }
                Err(e) if is_transient(&e) => continue,
                Err(e) => {
                    warn!(error = %e, "UDP socket error");
                    // It may not go away: don't spin or fill the log.
                    thread::park_timeout(SOCKET_ERROR_PAUSE);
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
    // Before `peer_for`, which costs a Diffie-Hellman for a handshake initiation: anyone could
    // keep the CPU busy with garbage.
    let mut cookie = [0u8; COOKIE_REPLY_LEN];
    let packet = match s.limiter.verify_packet(Some(from.ip()), datagram, &mut cookie) {
        Ok(packet) => packet,
        Err(TunnResult::WriteToNetwork(cookie)) => {
            trace!(%from, "too many handshakes; asking for a cookie");
            return s.send(cookie, Some(from));
        }
        Err(e) => return trace!(?e, %from, "datagram rejected"),
    };
    s.touch();
    let Some(i) = s.peer_for(&packet) else {
        trace!(%from, "datagram from unknown peer");
        return;
    };
    let mut peer = lock(&s.peers[i]);
    // Whether the datagram proved to come from the peer (it decrypted, or was a valid
    // handshake message); only then may it move the peer's endpoint.
    let mut authentic = false;
    let is_data = datagram.first() == Some(&MSG_DATA);
    let mut packet = Some(packet);
    loop {
        let first = packet.is_some();
        let result = match packet.take() {
            Some(packet) => peer.tunn.handle_verified_packet(packet, dst),
            None => peer.tunn.decapsulate(None, &[], dst), // the queue of pending packets
        };
        match result {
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
                // Only an authentic message gets an answer.
                authentic |= first;
                s.send(out, Some(from));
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
    if authentic {
        peer.asked = None;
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
                TunnResult::WriteToNetwork(out) => {
                    peer.note_sent(out);
                    s.send(out, endpoint);
                }
                TunnResult::Err(WireGuardError::ConnectionExpired) => {}
                TunnResult::Err(e) => debug!(?e, "timer error"),
                _ => {}
            }
        }
    }
}
