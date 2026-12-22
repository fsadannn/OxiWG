//! The tunnel's MTU: the biggest packet that, once encrypted, fits on the way to the server.
//!
//! Too big, and big packets are fragmented or silently dropped: pages that half load, transfers
//! that hang. The usual 1420 fits a 1500-byte network, but not every phone hotspot, PPPoE line
//! or VPN inside a VPN. So unless the `.conf` says one, it is measured on every connect with
//! pings of different sizes that can't be fragmented. One round trip when 1420 fits.
//!
//! It is never raised above 1420: the server's side doesn't know what was measured here, and
//! 1420 is what servers use.

use std::collections::HashMap;
use std::net::IpAddr;
use std::time::Duration;

use oxiwg_config::TunnelConfig;
use oxiwg_platform::{MtuSource, PathProbe, Result, Route, TunnelMtu};
use tracing::{debug, warn};

/// WireGuard's usual MTU, and the most that is ever chosen.
const DEFAULT: u16 = 1420;
/// The least IPv6 works with, so the least that is ever chosen.
const MIN: u16 = 1280;
/// Longest wait for an answer.
const TIMEOUT: Duration = Duration::from_secs(1);
/// Any path carries this; tells a host that doesn't answer pings from one that is far.
const SMALL: u16 = 100;

/// The biggest tunnel MTU that fits in `room` bytes, or [`MIN`].
///
/// Only multiples of 16 below 1420: the server pads what it sends to one, up to *its* MTU
/// (1420). With 1316 here, its full packets would leave with 1328 and not fit.
fn fitting(room: u16) -> u16 {
    if room >= DEFAULT {
        DEFAULT
    } else {
        (room / 16 * 16).max(MIN)
    }
}

/// Every MTU [`fitting`] can give, ascending.
fn candidates() -> impl Iterator<Item = u16> {
    (MIN..DEFAULT).step_by(16).chain([DEFAULT])
}

/// What WireGuard adds: the outer IP header, UDP (8), and its own header and tag (32).
fn overhead(server: IpAddr) -> u16 {
    if server.is_ipv4() { 60 } else { 80 }
}

pub(crate) struct MtuFinder {
    probe: Box<dyn PathProbe>,
    /// What was measured per server, and over which network. A reconnect often can't measure
    /// (the kill switch blocks pings), and a live settings change needn't.
    known: HashMap<IpAddr, (Route, u16)>,
}

impl MtuFinder {
    pub fn new(probe: Box<dyn PathProbe>) -> Self {
        MtuFinder {
            probe,
            known: HashMap::new(),
        }
    }

    /// `config` has its endpoints' names already resolved. `refresh`: measure again even if
    /// the way to the server is known.
    pub fn find(
        &mut self,
        config: &TunnelConfig,
        refresh: bool,
        route_to: impl Fn(IpAddr) -> Result<Route>,
    ) -> TunnelMtu {
        if let Some(value) = config.interface.mtu {
            return TunnelMtu {
                value,
                source: MtuSource::Config,
            };
        }
        let mut servers: Vec<IpAddr> = Vec::new();
        for ip in config.peers.iter().filter_map(|p| p.endpoint.as_ref()?.ip()) {
            if !servers.contains(&ip) {
                servers.push(ip);
            }
        }
        // The tunnel has one MTU for all its peers: the one that fits everywhere.
        let found = servers.into_iter().filter_map(|server| {
            let route = route_to(server).ok()?;
            self.for_server(server, route, refresh)
        });
        found.min_by_key(|m| m.value).unwrap_or(TunnelMtu {
            value: DEFAULT,
            source: MtuSource::Default,
        })
    }

    fn for_server(&mut self, server: IpAddr, route: Route, refresh: bool) -> Option<TunnelMtu> {
        let mtu = |value, source| Some(TunnelMtu { value, source });
        let known = self.known.get(&server).filter(|(r, _)| *r == route).map(|k| k.1);
        if let Some(value) = known.filter(|_| !refresh) {
            return mtu(value, MtuSource::Measured);
        }
        let link = self.probe.link_mtu(route.interface_index, server.is_ipv6());
        let top = link.map_or(DEFAULT, |l| {
            fitting(
                u16::try_from(l)
                    .unwrap_or(u16::MAX)
                    .saturating_sub(overhead(server)),
            )
        });
        if let Some(value) = measure(&*self.probe, server, top) {
            self.known.insert(server, (route, value));
            return mtu(value, MtuSource::Measured);
        }
        debug!(%server, ?link, "the server doesn't answer pings; can't measure the MTU");
        match (known, link) {
            (Some(value), _) => mtu(value, MtuSource::Measured),
            (None, Some(_)) => mtu(top, MtuSource::Adapter),
            (None, None) => None,
        }
    }
}

/// The biggest tunnel MTU up to `top` whose encrypted packets reach `server` and come back;
/// [`MIN`] is assumed to fit. `None` if the server doesn't answer pings.
fn measure(probe: &dyn PathProbe, server: IpAddr, top: u16) -> Option<u16> {
    let overhead = overhead(server);
    let mut rtts = echoes(probe, server, &[top + overhead, SMALL], TIMEOUT, 1);
    let small = rtts.pop()?;
    if rtts.pop()?.is_some() {
        return Some(top);
    }
    // Enough for a slow answer, without waiting a second for every size that doesn't fit.
    let timeout = (small? * 2 + Duration::from_millis(200)).min(TIMEOUT);
    // `top` gets another chance: it may just have been lost.
    let mtus: Vec<u16> = candidates().filter(|m| *m <= top).collect();
    let sizes: Vec<u16> = mtus.iter().map(|m| m + overhead).collect();
    let answers = echoes(probe, server, &sizes, timeout, 2);
    let biggest = answers.iter().rposition(Option::is_some);
    if biggest.is_none() {
        warn!(%server, "packets of {} bytes don't reach the server; the tunnel may not carry much", MIN + overhead);
    }
    Some(biggest.map_or(MIN, |i| mtus[i]))
}

/// Pings with every size at the same time, each up to `tries` times.
fn echoes(
    probe: &dyn PathProbe,
    server: IpAddr,
    sizes: &[u16],
    timeout: Duration,
    tries: u32,
) -> Vec<Option<Duration>> {
    std::thread::scope(|s| {
        let threads: Vec<_> = sizes
            .iter()
            .map(|&size| s.spawn(move || (0..tries).find_map(|_| probe.echo(server, size, timeout).ok())))
            .collect();
        threads.into_iter().map(|t| t.join().ok().flatten()).collect()
    })
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU16, AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};

    use oxiwg_platform::PlatformError;

    use super::*;

    /// A path that carries packets of up to `path` bytes (0: no answer to pings at all).
    #[derive(Clone)]
    struct Net {
        path: Arc<AtomicU16>,
        link: Option<u32>,
        sent: Arc<AtomicUsize>,
        /// Loses the first ping of this size.
        lose: Arc<Mutex<Option<u16>>>,
    }

    fn net(path: u16) -> Net {
        Net {
            path: Arc::new(path.into()),
            link: Some(1500),
            sent: Arc::default(),
            lose: Arc::default(),
        }
    }

    impl PathProbe for Net {
        fn link_mtu(&self, _: u64, _: bool) -> Option<u32> {
            self.link
        }
        fn echo(&self, _: IpAddr, size: u16, _: Duration) -> Result<Duration> {
            self.sent.fetch_add(1, Ordering::Relaxed);
            if self.lose.lock().unwrap().take_if(|s| *s == size).is_some()
                || size > self.path.load(Ordering::Relaxed)
            {
                return Err(PlatformError::Other("no reply".into()));
            }
            Ok(Duration::from_millis(1))
        }
    }

    fn config(mtu: &str, endpoint: &str) -> TunnelConfig {
        let k = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
        format!(
            "[Interface]\nPrivateKey={k}\n{mtu}\n[Peer]\nPublicKey={k}\nAllowedIPs=0.0.0.0/0\n{endpoint}\n"
        )
        .parse()
        .unwrap()
    }

    const V4: &str = "Endpoint=203.0.113.10:51820";

    fn route(interface: u64) -> impl Fn(IpAddr) -> Result<Route> {
        move |ip| {
            Ok(Route {
                destination: ip.into(),
                gateway: None,
                interface_index: interface,
                metric: None,
            })
        }
    }

    fn found(n: &Net, c: &TunnelConfig) -> (u16, MtuSource) {
        let m = MtuFinder::new(Box::new(n.clone())).find(c, true, route(2));
        (m.value, m.source)
    }

    #[test]
    fn keeps_1420_with_two_pings_when_it_fits() {
        let n = net(1500);
        assert_eq!(found(&n, &config("", V4)), (1420, MtuSource::Measured));
        assert_eq!(n.sent.load(Ordering::Relaxed), 2);
        // PPPoE: 1420 + 60 still fits over IPv4, not the 80 of IPv6.
        assert_eq!(found(&net(1492), &config("", V4)).0, 1420);
        let v6 = found(&net(1492), &config("", "Endpoint=[2001:db8::1]:51820")).0;
        assert_eq!(v6, 1408);
    }

    #[test]
    fn finds_every_smaller_path_without_going_over() {
        for path in 1340..1500 {
            let (mtu, source) = found(&net(path), &config("", V4));
            assert_eq!(source, MtuSource::Measured);
            // What the server sends back is padded to 16 bytes, up to its own 1420.
            let padded = mtu.next_multiple_of(16).min(1420);
            assert!(
                padded + 60 <= path && (mtu == 1420 || mtu + 60 + 16 > path),
                "{path}: {mtu}"
            );
        }
        assert_eq!(found(&net(900), &config("", V4)).0, MIN);
    }

    #[test]
    fn one_lost_ping_does_not_shrink_the_tunnel() {
        let n = net(1500);
        *n.lose.lock().unwrap() = Some(1480);
        assert_eq!(found(&n, &config("", V4)).0, 1420);
    }

    #[test]
    fn falls_back_to_the_adapter_and_respects_the_conf() {
        let mut n = net(0);
        assert_eq!(found(&n, &config("", V4)), (1420, MtuSource::Adapter));
        n.link = Some(1400);
        assert_eq!(found(&n, &config("", V4)), (1328, MtuSource::Adapter));
        n.link = None;
        assert_eq!(found(&n, &config("", V4)), (1420, MtuSource::Default));

        let n = net(1400);
        assert_eq!(found(&n, &config("MTU=1200", V4)), (1200, MtuSource::Config));
        assert_eq!(found(&n, &config("", "")), (1420, MtuSource::Default));
        assert_eq!(n.sent.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn remembers_the_way_while_pings_are_blocked() {
        let n = net(1400);
        let c = config("", V4);
        let mut f = MtuFinder::new(Box::new(n.clone()));
        let first = f.find(&c, true, route(2));
        assert_eq!(first.value, 1328);
        let sent = n.sent.load(Ordering::Relaxed);
        assert_eq!(f.find(&c, false, route(2)), first);
        assert_eq!(
            n.sent.load(Ordering::Relaxed),
            sent,
            "a settings change doesn't measure"
        );

        n.path.store(0, Ordering::Relaxed);
        assert_eq!(f.find(&c, true, route(2)), first);
        // Another network: what was measured says nothing about it.
        assert_eq!(f.find(&c, true, route(3)).source, MtuSource::Adapter);
    }
}
