//! Choosing the address the latency probe pings.

use std::collections::VecDeque;
use std::io;
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs};
use std::time::{Duration, Instant};

use ipnet::IpNet;
use oxiwg_ipc::{Latency, LatencyProbe, TunnelSummary};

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
/// so a tunnel that drops ICMP does not wait for its timeout every round.
pub fn probe_order(is_dns: bool, last: Option<LatencyProbe>) -> Vec<LatencyProbe> {
    let mut order = vec![LatencyProbe::Icmp];
    if is_dns {
        order.extend([LatencyProbe::Tcp(53), LatencyProbe::Tcp(443)]);
    } else {
        order.extend([LatencyProbe::Tcp(443), LatencyProbe::Tcp(53)]);
    }
    if let Some(last) = last
        && let Some(i) = order.iter().position(|p| *p == last)
    {
        order.remove(i);
        order.insert(0, last);
    }
    order
}

/// Time to open a TCP connection to `target:port`. A refused connection still came back from
/// the target (a RST), so it counts as a round trip.
pub fn tcp_rtt(target: IpAddr, port: u16, timeout: Duration) -> io::Result<Duration> {
    let start = Instant::now();
    match TcpStream::connect_timeout(&SocketAddr::new(target, port), timeout) {
        Ok(_) => Ok(start.elapsed()),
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
    fn probe_order_prefers_last_working_probe() {
        use LatencyProbe::{Icmp, Tcp};
        assert_eq!(probe_order(false, None), [Icmp, Tcp(443), Tcp(53)]);
        assert_eq!(probe_order(true, None), [Icmp, Tcp(53), Tcp(443)]);
        assert_eq!(probe_order(false, Some(Tcp(53))), [Tcp(53), Icmp, Tcp(443)]);
    }

    #[test]
    fn tcp_rtt_counts_accepts_and_refusals() {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let lo: IpAddr = "127.0.0.1".parse().unwrap();
        assert!(tcp_rtt(lo, port, Duration::from_secs(1)).is_ok());
        drop(l);
        // Nothing listens any more: the refusal is still an answer.
        assert!(tcp_rtt(lo, port, Duration::from_secs(1)).is_ok());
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
