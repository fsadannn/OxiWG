//! Latency and loss probes: what to probe and how, and turning the answers into what is shown.

use std::collections::VecDeque;
use std::io;
use std::net::{IpAddr, SocketAddr, ToSocketAddrs};
use std::time::{Duration, Instant};

use ipnet::IpNet;
use oxiwg_ipc::{HopResult, Latency, LatencyProbe, TunnelSummary};
use oxiwg_platform::Platform;

/// Probes the loss percentage covers.
const LOSS_WINDOW: usize = 20;
/// The display says "no reply" only after this many lost probes in a row.
const SHOW_NO_REPLY_AFTER: usize = 3;
/// TCP's first SYN retransmission comes about one second after the SYN (Windows and Linux).
/// A connect that took this long, on a path whose round trip is well below it, lost its
/// first SYN: that is packet loss, not latency.
const SYN_RETRANSMIT: Duration = Duration::from_millis(900);

/// Automatic target: the tunnel's first DNS server (it answers through the tunnel), else
/// 1.1.1.1 for a full tunnel, else the first host of the first IPv4 AllowedIPs network.
pub fn auto_target(s: &TunnelSummary) -> Option<IpAddr> {
    if let Some(ip) = s.dns.iter().find_map(|d| d.parse::<IpAddr>().ok()) {
        return Some(ip);
    }
    let nets: Vec<IpNet> = s.allowed_ips.iter().filter_map(|n| n.parse().ok()).collect();
    if nets.iter().any(|n| n.prefix_len() == 0) {
        return Some(IpAddr::from([1, 1, 1, 1]));
    }
    nets.iter().find(|n| n.addr().is_ipv4()).map(|n| match n {
        IpNet::V4(v4) if v4.prefix_len() < 31 => IpAddr::V4(v4.hosts().next().unwrap_or(v4.addr())),
        n => n.addr(),
    })
}

/// A target typed by the user: an IP address or a host name.
pub fn resolve(target: &str) -> Option<IpAddr> {
    let t = target.trim();
    t.parse().ok().or_else(|| {
        (t, 0)
            .to_socket_addrs()
            .ok()
            .and_then(|mut a| a.next())
            .map(|a| a.ip())
    })
}

/// The probes to try, best first. ICMP is the real "ping", but many VPN servers (and some
/// paths) drop it while TCP goes through, so TCP connects follow: port 53 first for a DNS
/// server, 443 first for anything else. `last` (the probe that answered last time) goes first,
/// alone: falling back when it gets no answer would hide the loss. The others are tried again
/// once it has failed a few times in a row (the caller then passes `None`).
pub fn probe_order(is_dns: bool, last: Option<LatencyProbe>) -> Vec<LatencyProbe> {
    use LatencyProbe::{Icmp, Tcp};
    let order = if is_dns {
        vec![Icmp, Tcp(53), Tcp(443)]
    } else {
        vec![Icmp, Tcp(443), Tcp(53)]
    };
    match last {
        Some(last) => vec![last],
        None => order,
    }
}

/// Time to open a TCP connection to `target:port`. A refused connection still came back from
/// the target (a RST), so it counts as a round trip.
pub fn tcp_rtt(
    platform: &dyn Platform,
    target: IpAddr,
    port: u16,
    timeout: Duration,
) -> io::Result<Duration> {
    let start = Instant::now();
    match platform.tcp_connect(SocketAddr::new(target, port), timeout) {
        Ok(()) => Ok(start.elapsed()),
        Err(e) if e.kind() == io::ErrorKind::ConnectionRefused => Ok(start.elapsed()),
        Err(e) if is_access_denied(&e) => Err(io::Error::new(
            e.kind(),
            format!("{e}; a local firewall (such as simplewall) probably blocks OxiWG's service"),
        )),
        Err(e) => Err(e),
    }
}

/// WSAEACCES (10013) on Windows, EACCES/EPERM elsewhere: the system refused to send, which is
/// what a local firewall's block looks like to the program.
fn is_access_denied(e: &io::Error) -> bool {
    match e.raw_os_error() {
        Some(code) if cfg!(windows) => code == 10013,
        Some(code) => code == 1 || code == 13,
        None => false,
    }
}

/// How long a probe of a section of the path may take. Under a TCP retransmission, so a lost
/// SYN counts as lost.
const HOP_TIMEOUT: Duration = Duration::from_millis(900);
/// Lost probes in a row after which the other kinds are tried again.
const HOP_RETRY_AFTER: u32 = 5;
/// Rounds in which every kind is tried on a host that never answered, before only trying
/// again once every [`HOP_REST`] rounds.
const HOP_FIRST_ROUNDS: u32 = 3;
const HOP_REST: u32 = 12;

/// Kinds of probe for the router and for the VPN server, best first. Any answer will do, and
/// a refused connection is one.
pub const ROUTER_PROBES: [LatencyProbe; 3] =
    [LatencyProbe::Icmp, LatencyProbe::Tcp(53), LatencyProbe::Tcp(80)];
pub const SERVER_PROBES: [LatencyProbe; 4] = [
    LatencyProbe::Icmp,
    LatencyProbe::Tcp(443),
    LatencyProbe::Tcp(22),
    LatencyProbe::Tcp(80),
];

/// The recent probes of one section of the path (the router or the server).
#[derive(Debug, Clone, Default)]
pub struct HopTracker {
    target: Option<IpAddr>,
    /// The kind that answered last.
    answered: Option<LatencyProbe>,
    /// `true` for a lost probe, newest last; empty until the first answer.
    recent: VecDeque<bool>,
    last_good: Option<u32>,
    lost_in_a_row: u32,
    rounds: u32,
}

impl HopTracker {
    /// The probes to try this round, in turn until one answers. Another target starts over.
    pub fn plan(&mut self, target: IpAddr, kinds: &[LatencyProbe]) -> Vec<LatencyProbe> {
        if self.target != Some(target) {
            *self = HopTracker {
                target: Some(target),
                ..Default::default()
            };
        }
        self.rounds += 1;
        match self.answered {
            // Only the kind that works: falling back would hide the loss.
            Some(k) if self.lost_in_a_row < HOP_RETRY_AFTER => vec![k],
            None if self.rounds > HOP_FIRST_ROUNDS && self.rounds % HOP_REST != 0 => Vec::new(),
            _ => kinds.to_vec(),
        }
    }

    /// Records a round: the kind that answered and its round trip in microseconds.
    pub fn record(&mut self, answer: Option<(LatencyProbe, u32)>) {
        match answer {
            Some((kind, us)) => {
                self.answered = Some(kind);
                self.last_good = Some(us);
                self.lost_in_a_row = 0;
            }
            // A host that never answered isn't losing packets.
            None if self.answered.is_none() => return,
            None => self.lost_in_a_row = self.lost_in_a_row.saturating_add(1),
        }
        if self.recent.len() == LOSS_WINDOW {
            self.recent.pop_front();
        }
        self.recent.push_back(answer.is_none());
    }

    #[cfg(feature = "usage-log")]
    pub fn target(&self) -> Option<IpAddr> {
        self.target
    }

    pub fn result(&self) -> HopResult {
        let Some(target) = self.target.map(|t| t.to_string()) else {
            return HopResult::Unknown;
        };
        let Some(probe) = self.answered else {
            return HopResult::NoAnswer { target };
        };
        let lost = self.recent.iter().filter(|&&l| l).count();
        HopResult::Measured {
            target,
            rtt_us: self
                .last_good
                .filter(|_| self.lost_in_a_row < SHOW_NO_REPLY_AFTER as u32),
            loss_pct: u8::try_from(lost * 100 / self.recent.len().max(1)).unwrap_or(100),
            probe,
        }
    }
}

/// What one round did to a section of the path.
#[derive(Debug, Clone)]
pub struct HopRound {
    pub tracker: HopTracker,
    /// The probe sent and its round trip (`None`: lost), if this round measured anything.
    #[cfg_attr(
        not(any(test, feature = "usage-log")),
        expect(dead_code, reason = "for the usage log")
    )]
    pub sample: Option<(Option<u32>, LatencyProbe)>,
}

/// Runs one round of probes of a section of the path.
pub fn probe_hop(
    platform: &dyn Platform,
    mut t: HopTracker,
    target: IpAddr,
    kinds: &[LatencyProbe],
) -> HopRound {
    let planned = t.plan(target, kinds);
    let answer = planned.iter().find_map(|&kind| {
        let rtt = match kind {
            LatencyProbe::Icmp => platform.ping(target, HOP_TIMEOUT).ok(),
            LatencyProbe::Tcp(port) => tcp_rtt(platform, target, port, HOP_TIMEOUT).ok(),
        }?;
        Some((kind, u32::try_from(rtt.as_micros()).unwrap_or(u32::MAX)))
    });
    if !planned.is_empty() {
        t.record(answer);
    }
    let sample = (!planned.is_empty())
        .then_some(t.answered)
        .flatten()
        .map(|kind| (answer.map(|(_, us)| us), kind));
    HopRound { tracker: t, sample }
}

/// One probe's outcome, as the daemon measured it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Probe {
    pub target: IpAddr,
    pub auto: bool,
    pub probe: LatencyProbe,
    /// `Err` with the reasons when no probe answered.
    pub rtt: Result<Duration, String>,
}

/// Recent probes of the active tunnel: turns each raw probe into the [`Latency`] shown, with
/// the loss percentage, and tells the usage log whether it was lost.
#[derive(Debug, Default)]
pub struct Tracker {
    /// `true` for a lost probe, newest last.
    recent: VecDeque<bool>,
    last_good: Option<u32>,
}

impl Tracker {
    /// Records `p`; returns what to show and the probe's own round trip (`None`: lost).
    pub fn record(&mut self, p: Probe) -> (Latency, Option<u32>) {
        let us = |d: Duration| u32::try_from(d.as_micros()).unwrap_or(u32::MAX);
        let (sample, error) = match p.rtt {
            // A late TCP connect whose path normally answers well below the retransmission
            // time: the first SYN was lost.
            Ok(d)
                if matches!(p.probe, LatencyProbe::Tcp(_))
                    && d >= SYN_RETRANSMIT
                    && self.last_good.is_some_and(|g| g < us(SYN_RETRANSMIT) / 2) =>
            {
                (
                    None,
                    Some(format!("{}: the first SYN was lost and sent again", p.probe)),
                )
            }
            Ok(d) => (Some(us(d)), None),
            Err(e) => (None, Some(e)),
        };
        if self.recent.len() == LOSS_WINDOW {
            self.recent.pop_front();
        }
        self.recent.push_back(sample.is_none());
        if sample.is_some() {
            self.last_good = sample;
        }
        let lost = self.recent.iter().filter(|&&l| l).count();
        let all_lost_lately = self.recent.iter().rev().take(SHOW_NO_REPLY_AFTER).all(|&l| l);
        let latency = Latency {
            target: p.target.to_string(),
            auto: p.auto,
            rtt_us: sample.or(if all_lost_lately { None } else { self.last_good }),
            loss_pct: u8::try_from(lost * 100 / self.recent.len()).unwrap_or(100),
            probe: p.probe,
            error,
        };
        (latency, sample)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn summary(dns: &[&str], allowed: &[&str]) -> TunnelSummary {
        TunnelSummary {
            dns: dns.iter().map(|s| (*s).to_owned()).collect(),
            allowed_ips: allowed.iter().map(|s| (*s).to_owned()).collect(),
            ..Default::default()
        }
    }

    #[test]
    fn picks_dns_then_full_tunnel_then_first_host() {
        assert_eq!(
            auto_target(&summary(&["corp.lan", "10.66.0.1"], &["10.66.0.0/16"])),
            Some("10.66.0.1".parse().unwrap())
        );
        assert_eq!(
            auto_target(&summary(&[], &["::/0", "0.0.0.0/0"])),
            Some("1.1.1.1".parse().unwrap())
        );
        assert_eq!(
            auto_target(&summary(&[], &["fd00::/64", "10.50.0.0/24"])),
            Some("10.50.0.1".parse().unwrap())
        );
        assert_eq!(
            auto_target(&summary(&[], &["10.9.8.7/32"])),
            Some("10.9.8.7".parse().unwrap())
        );
        assert_eq!(auto_target(&summary(&[], &[])), None);
    }

    #[test]
    fn probe_order_sticks_to_the_last_working_probe() {
        use LatencyProbe::{Icmp, Tcp};
        assert_eq!(probe_order(false, None), [Icmp, Tcp(443), Tcp(53)]);
        assert_eq!(probe_order(true, None), [Icmp, Tcp(53), Tcp(443)]);
        assert_eq!(probe_order(false, Some(Tcp(53))), [Tcp(53)]);
    }

    /// Only what the trait does by itself: TCP works, ICMP doesn't.
    struct Net;
    impl Platform for Net {
        fn engines(&self) -> &'static [oxiwg_platform::Engine] {
            &[]
        }
        fn backend(
            &self,
            e: oxiwg_platform::Engine,
        ) -> oxiwg_platform::Result<Box<dyn oxiwg_platform::TunnelBackend>> {
            Err(oxiwg_platform::PlatformError::EngineUnavailable(e))
        }
        fn routes(&self) -> Box<dyn oxiwg_platform::Routes> {
            Box::new(oxiwg_platform::stub::Unimplemented)
        }
        fn dns(&self) -> Box<dyn oxiwg_platform::Dns> {
            Box::new(oxiwg_platform::stub::Unimplemented)
        }
        fn firewall(&self) -> Box<dyn oxiwg_platform::Firewall> {
            Box::new(oxiwg_platform::stub::Unimplemented)
        }
        /// Windows takes about two seconds to report a refusal unless told otherwise, as its real
        /// platform does (and tests).
        fn tcp_connect(&self, target: SocketAddr, timeout: Duration) -> io::Result<()> {
            let timeout = if cfg!(windows) {
                Duration::from_secs(10)
            } else {
                timeout
            };
            std::net::TcpStream::connect_timeout(&target, timeout).map(drop)
        }
    }

    #[test]
    fn a_hop_counts_loss_only_once_it_answered() {
        use LatencyProbe::{Icmp, Tcp};
        let kinds = [Icmp, Tcp(80)];
        let ip: IpAddr = "192.168.1.1".parse().unwrap();
        let mut t = HopTracker::default();
        assert_eq!(t.result(), HopResult::Unknown);
        for _ in 0..HOP_FIRST_ROUNDS {
            assert_eq!(t.plan(ip, &kinds), kinds);
            t.record(None);
        }
        assert!(t.plan(ip, &kinds).is_empty(), "rests");
        assert_eq!(
            t.result(),
            HopResult::NoAnswer {
                target: ip.to_string()
            }
        );

        t.record(Some((Tcp(80), 3000)));
        let shown = |t: &HopTracker| match t.result() {
            HopResult::Measured { rtt_us, loss_pct, .. } => (rtt_us, loss_pct),
            other => panic!("{other:?}"),
        };
        assert_eq!(shown(&t), (Some(3000), 0));
        // Now only the kind that answered, until it fails several times in a row.
        assert_eq!(t.plan(ip, &kinds), [Tcp(80)]);
        t.record(None);
        assert_eq!(shown(&t), (Some(3000), 50));
        for _ in 1..HOP_RETRY_AFTER {
            t.record(None);
        }
        assert_eq!(shown(&t).0, None);
        assert_eq!(t.plan(ip, &kinds), kinds);
        // Another network, another router: start over.
        assert_eq!(t.plan("10.0.0.1".parse().unwrap(), &kinds), kinds);
        assert!(matches!(t.result(), HopResult::NoAnswer { .. }));
    }

    #[test]
    fn a_refused_connection_answers_a_hop_probe() {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        drop(l);
        let kinds = [LatencyProbe::Icmp, LatencyProbe::Tcp(port)];
        let r = probe_hop(&Net, HopTracker::default(), "127.0.0.1".parse().unwrap(), &kinds);
        assert!(matches!(r.sample, Some((Some(_), LatencyProbe::Tcp(p))) if p == port));
    }

    #[test]
    fn tcp_rtt_counts_accepts_and_refusals() {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let lo: IpAddr = "127.0.0.1".parse().unwrap();
        assert!(tcp_rtt(&Net, lo, port, Duration::from_secs(1)).is_ok());
        drop(l);
        // Nothing listens any more: the refusal is still an answer.
        assert!(tcp_rtt(&Net, lo, port, Duration::from_secs(1)).is_ok());
    }

    fn probe(probe: LatencyProbe, ms: Option<u64>) -> Probe {
        Probe {
            target: "1.1.1.1".parse().unwrap(),
            auto: true,
            probe,
            rtt: ms
                .map(Duration::from_millis)
                .ok_or_else(|| "timed out".to_owned()),
        }
    }

    #[test]
    fn late_tcp_connect_is_a_lost_syn() {
        use LatencyProbe::{Icmp, Tcp};
        let mut t = Tracker::default();
        let (l, s) = t.record(probe(Tcp(53), Some(123)));
        assert_eq!((l.rtt_us, s, l.loss_pct), (Some(123_000), Some(123_000), 0));
        // 1 s + RTT: lost, but the card keeps the last round trip.
        let (l, s) = t.record(probe(Tcp(53), Some(1130)));
        assert_eq!((l.rtt_us, s, l.loss_pct), (Some(123_000), None, 50));
        assert!(l.error.unwrap().contains("SYN"));
        // ICMP has no retransmission: a slow reply is a slow reply.
        let (l, s) = t.record(probe(Icmp, Some(1130)));
        assert_eq!((l.rtt_us, s), (Some(1_130_000), Some(1_130_000)));
        // Without a fast reply before, a slow path is not mistaken for loss.
        let mut t = Tracker::default();
        assert_eq!(t.record(probe(Tcp(443), Some(1200))).1, Some(1_200_000));
    }

    #[test]
    fn no_reply_only_after_several_losses() {
        let mut t = Tracker::default();
        t.record(probe(LatencyProbe::Icmp, Some(20)));
        assert_eq!(t.record(probe(LatencyProbe::Icmp, None)).0.rtt_us, Some(20_000));
        assert_eq!(t.record(probe(LatencyProbe::Icmp, None)).0.rtt_us, Some(20_000));
        let (l, _) = t.record(probe(LatencyProbe::Icmp, None));
        assert_eq!((l.rtt_us, l.loss_pct), (None, 75));
        // The very first probe lost: nothing to show.
        assert_eq!(
            Tracker::default()
                .record(probe(LatencyProbe::Icmp, None))
                .0
                .rtt_us,
            None
        );
    }

    #[test]
    fn resolves_ips_and_names() {
        assert_eq!(resolve(" 8.8.8.8 "), Some("8.8.8.8".parse().unwrap()));
        assert!(resolve("localhost").is_some());
    }
}
