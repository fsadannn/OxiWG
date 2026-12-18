//! Tunnel health check, like WireGuide's "Check connection and reconnect": with no
//! handshake for 180 s the tunnel is considered dead and must reconnect. Right after the
//! machine wakes up it waits 90 s, because the handshake is necessarily old.

use std::time::{Duration, Instant, SystemTime};

use oxiwg_platform::TunnelStats;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HealthPolicy {
    /// Maximum age of the last handshake.
    pub stale_after: Duration,
    /// Grace period after waking before checking again.
    pub wake_grace: Duration,
    /// Wall-clock jump relative to the monotonic clock that is treated as sleep.
    pub sleep_jump: Duration,
}

impl Default for HealthPolicy {
    fn default() -> Self {
        Self {
            stale_after: Duration::from_secs(180),
            wake_grace: Duration::from_secs(90),
            sleep_jump: Duration::from_secs(30),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Health {
    Healthy,
    /// Just woke up: not judged yet.
    Grace,
    /// No recent handshake: must reconnect.
    Stale {
        age: Duration,
    },
}

#[derive(Debug, Clone)]
pub struct HealthMonitor {
    policy: HealthPolicy,
    /// When the current tunnel started counting (bring-up or last reconnect).
    since: SystemTime,
    last_wake: Option<SystemTime>,
    last_tick: Option<(SystemTime, Instant)>,
}

impl HealthMonitor {
    pub fn new(policy: HealthPolicy, now: SystemTime) -> Self {
        Self {
            policy,
            since: now,
            last_wake: None,
            last_tick: None,
        }
    }

    /// Signals that the machine just woke up (if the OS reports it).
    pub fn note_wake(&mut self, now: SystemTime) {
        self.last_wake = Some(now);
    }

    /// After reconnecting, the timer starts over.
    pub fn reset(&mut self, now: SystemTime) {
        self.since = now;
    }

    /// Detects sleep without OS help: the wall clock advances much more than the
    /// monotonic one (which doesn't count time asleep on Linux or macOS).
    fn detect_sleep(&mut self, wall: SystemTime, mono: Instant) {
        if let Some((last_wall, last_mono)) = self.last_tick {
            let wall_elapsed = wall.duration_since(last_wall).unwrap_or_default();
            let mono_elapsed = mono.duration_since(last_mono);
            if wall_elapsed.saturating_sub(mono_elapsed) > self.policy.sleep_jump {
                self.last_wake = Some(wall);
            }
        }
        self.last_tick = Some((wall, mono));
    }

    pub fn check(&mut self, wall: SystemTime, mono: Instant, stats: &TunnelStats) -> Health {
        self.detect_sleep(wall, mono);
        if let Some(w) = self.last_wake
            && wall.duration_since(w).unwrap_or_default() < self.policy.wake_grace
        {
            return Health::Grace;
        }
        // Measured from the most recent of: last handshake, tunnel bring-up or last wake.
        let reference = [stats.last_handshake(), Some(self.since), self.last_wake]
            .into_iter()
            .flatten()
            .max()
            .unwrap_or(self.since);
        let age = wall.duration_since(reference).unwrap_or_default();
        if age > self.policy.stale_after {
            Health::Stale { age }
        } else {
            Health::Healthy
        }
    }
}

/// Wait between reconnect attempts: 5 s, 10 s, 20 s… up to 60 s.
pub fn backoff(attempt: u32) -> Duration {
    Duration::from_secs((5u64 << attempt.min(4)).min(60))
}

#[cfg(test)]
mod tests {
    use super::*;
    use oxiwg_platform::PeerStats;

    const T0: u64 = 1_000_000;

    fn at(s: u64) -> SystemTime {
        SystemTime::UNIX_EPOCH + Duration::from_secs(T0 + s)
    }

    fn stats(handshake: Option<u64>) -> TunnelStats {
        let mut p = PeerStats::new(&oxiwg_config::Key([0; 32]));
        p.last_handshake = handshake.map(at);
        TunnelStats { peers: vec![p] }
    }

    /// Monotonic clock that advances like the wall clock (no sleep).
    struct Clock(Instant);
    impl Clock {
        fn mono(&self, s: u64) -> Instant {
            self.0 + Duration::from_secs(s)
        }
    }

    #[test]
    fn recent_handshake_is_healthy_and_old_one_is_stale() {
        let c = Clock(Instant::now());
        let mut m = HealthMonitor::new(HealthPolicy::default(), at(0));
        assert_eq!(m.check(at(100), c.mono(100), &stats(Some(50))), Health::Healthy);
        assert_eq!(
            m.check(at(300), c.mono(300), &stats(Some(50))),
            Health::Stale {
                age: Duration::from_secs(250)
            }
        );
    }

    #[test]
    fn never_handshaking_counts_from_tunnel_start() {
        let c = Clock(Instant::now());
        let mut m = HealthMonitor::new(HealthPolicy::default(), at(0));
        assert_eq!(m.check(at(170), c.mono(170), &stats(None)), Health::Healthy);
        assert!(matches!(
            m.check(at(200), c.mono(200), &stats(None)),
            Health::Stale { .. }
        ));
        m.reset(at(200));
        assert_eq!(m.check(at(210), c.mono(210), &stats(None)), Health::Healthy);
    }

    #[test]
    fn sleep_is_detected_and_gets_grace() {
        let c = Clock(Instant::now());
        let mut m = HealthMonitor::new(HealthPolicy::default(), at(0));
        assert_eq!(m.check(at(30), c.mono(30), &stats(Some(20))), Health::Healthy);
        // One wall-clock hour but only 30 s of monotonic time: the machine slept.
        assert_eq!(m.check(at(3630), c.mono(60), &stats(Some(20))), Health::Grace);
        assert_eq!(m.check(at(3700), c.mono(130), &stats(Some(20))), Health::Grace);
        // After the grace period, time asleep doesn't count: measured from the wake.
        assert_eq!(m.check(at(3730), c.mono(160), &stats(Some(20))), Health::Healthy);
        assert!(matches!(
            m.check(at(3900), c.mono(330), &stats(Some(20))),
            Health::Stale { .. }
        ));
    }

    #[test]
    fn backoff_grows_and_caps() {
        let secs: Vec<u64> = (0..7).map(|a| backoff(a).as_secs()).collect();
        assert_eq!(secs, [5, 10, 20, 40, 60, 60, 60]);
    }
}
