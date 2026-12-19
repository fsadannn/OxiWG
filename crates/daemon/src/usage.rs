//! Usage-log build: what the per-minute `minute` event summarizes.

use std::net::IpAddr;
use std::time::{Duration, Instant};

use oxiwg_ipc::LatencyProbe;
use serde_json::{Value, json};

/// How often the active tunnel's usage is summarized.
pub const USAGE_SUMMARY_INTERVAL: Duration = Duration::from_secs(60);

/// Traffic and latency since the last summary.
#[derive(Debug)]
pub struct Window {
    start: Instant,
    /// Byte counters at the start; `None` before the first summary.
    counters: Option<(u64, u64)>,
    /// Round trips in microseconds; `None` for a lost probe.
    samples: Vec<Option<u32>>,
    /// The probe of the last sample (ICMP or TCP to a port).
    probe: Option<LatencyProbe>,
    /// The same for the LAN's router, outside the tunnel, to tell Wi-Fi loss from loss on
    /// the way to the server.
    lan: Lan,
}

/// Probes of the LAN's router (the default gateway outside the tunnel).
#[derive(Debug, Default)]
struct Lan {
    gateway: Option<IpAddr>,
    samples: Vec<Option<u32>>,
    probe: Option<LatencyProbe>,
    /// Why the router was not probed (no gateway, the kill switch blocks the LAN).
    skipped: Option<&'static str>,
}

impl Default for Window {
    fn default() -> Self {
        Window::starting_at(0, 0)
    }
}

#[derive(Debug)]
pub struct Summary {
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    /// Average rate over the window, in kbit/s.
    pub rx_kbit_s: u64,
    pub tx_kbit_s: u64,
    /// `{"probe","samples","lost","loss_pct","min_ms","avg_ms","max_ms"}`, or null without
    /// probes. A TCP probe whose first SYN was lost counts in `lost`, not in the round trips.
    pub latency: Value,
    /// The same for the LAN's router, plus `"gateway"`; or `{"skipped": why}`; or null.
    pub lan_latency: Value,
}

/// `{"probe","samples","lost","loss_pct","min_ms","avg_ms","max_ms"}`, or null without samples.
fn stats(samples: &[Option<u32>], probe: Option<LatencyProbe>) -> Value {
    if samples.is_empty() {
        return Value::Null;
    }
    let ok: Vec<u32> = samples.iter().flatten().copied().collect();
    let ms = |us: u32| (f64::from(us) / 100.0).round() / 10.0;
    let avg = if ok.is_empty() {
        Value::Null
    } else {
        json!(ms(
            (ok.iter().map(|&u| u64::from(u)).sum::<u64>() / ok.len() as u64) as u32
        ))
    };
    let lost = samples.len() - ok.len();
    json!({
        "probe": probe.map(|p| p.to_string()),
        "samples": samples.len(),
        "lost": lost,
        "loss_pct": lost * 100 / samples.len(),
        "min_ms": ok.iter().min().map(|&u| ms(u)),
        "avg_ms": avg,
        "max_ms": ok.iter().max().map(|&u| ms(u)),
    })
}

impl Window {
    /// One probe: its round trip (`None`: lost) and how it was measured; `None` when there
    /// was no target to probe (nothing to count).
    pub fn latency(&mut self, sample: Option<(Option<u32>, LatencyProbe)>) {
        if let Some((rtt, probe)) = sample {
            self.samples.push(rtt);
            self.probe = Some(probe);
        }
    }

    /// One probe of the LAN's router: its round trip (`None`: lost) and how it was measured.
    pub fn lan_latency(&mut self, gateway: IpAddr, rtt: Option<u32>, probe: LatencyProbe) {
        self.lan.gateway = Some(gateway);
        self.lan.samples.push(rtt);
        self.lan.probe = Some(probe);
    }

    /// Notes that the router was not probed, and why.
    pub fn lan_skipped(&mut self, why: &'static str) {
        self.lan.skipped = Some(why);
    }

    /// A new window from now, counting traffic from these counters.
    pub fn starting_at(rx: u64, tx: u64) -> Self {
        Window {
            start: Instant::now(),
            counters: Some((rx, tx)),
            samples: Vec::new(),
            probe: None,
            lan: Lan::default(),
        }
    }

    /// The summary since the last call, given the current byte counters; starts a new window.
    pub fn take(&mut self, rx: u64, tx: u64) -> Summary {
        let secs = self.start.elapsed().as_secs_f64().max(1.0);
        let (rx0, tx0) = self.counters.unwrap_or((rx, tx));
        // The session keeps its counters across reconnects; this only guards against a
        // backend that reports less than before.
        let rx_bytes = rx.checked_sub(rx0).unwrap_or(rx);
        let tx_bytes = tx.checked_sub(tx0).unwrap_or(tx);
        let kbps = |b: u64| (b as f64 * 8.0 / 1000.0 / secs).round() as u64;
        let lan_latency = match (stats(&self.lan.samples, self.lan.probe), self.lan.skipped) {
            (Value::Object(mut m), _) => {
                m.insert("gateway".into(), json!(self.lan.gateway.map(|g| g.to_string())));
                Value::Object(m)
            }
            (_, Some(why)) => json!({ "skipped": why }),
            _ => Value::Null,
        };
        let summary = Summary {
            rx_bytes,
            tx_bytes,
            rx_kbit_s: kbps(rx_bytes),
            tx_kbit_s: kbps(tx_bytes),
            latency: stats(&self.samples, self.probe),
            lan_latency,
        };
        *self = Window::starting_at(rx, tx);
        summary
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn summarizes_a_window() {
        let mut w = Window::default();
        w.latency(Some((Some(12_000), LatencyProbe::Icmp)));
        w.latency(Some((None, LatencyProbe::Tcp(53))));
        w.latency(Some((Some(20_000), LatencyProbe::Tcp(53))));
        w.latency(None);
        let s = w.take(1000, 500);
        assert_eq!((s.rx_bytes, s.tx_bytes), (1000, 500));
        assert_eq!(s.latency["samples"], 3);
        assert_eq!(s.latency["lost"], 1);
        assert_eq!(s.latency["loss_pct"], 33);
        assert_eq!(s.latency["probe"], "tcp 53");
        assert_eq!(s.latency["avg_ms"], 16.0);
        assert_eq!(s.latency["max_ms"], 20.0);
        // Next window counts from here; a reset counter counts from zero.
        assert_eq!(w.take(1600, 500).rx_bytes, 600);
        assert_eq!(w.take(100, 0).rx_bytes, 100);
        assert!(w.take(100, 0).latency.is_null());
    }

    #[test]
    fn summarizes_the_lan_router_apart() {
        let gw: IpAddr = "192.168.1.1".parse().unwrap();
        let mut w = Window::starting_at(5000, 100);
        w.lan_latency(gw, Some(3_000), LatencyProbe::Tcp(53));
        w.lan_latency(gw, None, LatencyProbe::Tcp(53));
        let s = w.take(6000, 100);
        // Counted from the counters it started at, not from zero.
        assert_eq!(s.rx_bytes, 1000);
        assert!(s.latency.is_null());
        assert_eq!(s.lan_latency["gateway"], "192.168.1.1");
        assert_eq!(s.lan_latency["loss_pct"], 50);
        assert_eq!(s.lan_latency["min_ms"], 3.0);
        w.lan_skipped("kill switch blocks the LAN");
        assert_eq!(
            w.take(6000, 100).lan_latency["skipped"],
            "kill switch blocks the LAN"
        );
        assert!(w.take(6000, 100).lan_latency.is_null());
    }
}
