//! Telling a dead tunnel from an idle one after its handshake went stale.
//!
//! An old handshake alone says little: without `PersistentKeepalive`, a tunnel nobody uses
//! has none either. So when the health check finds one, the tunnel is watched: it is dead if
//! no new handshake comes although it sent something, or should have (keepalives).

use std::time::{Duration, Instant, SystemTime};

/// How long a handshake may take before the server counts as not answering. WireGuard retries
/// every 5 s.
pub const PATIENCE: Duration = Duration::from_secs(15);

#[derive(Debug, Clone, Copy)]
pub struct Silence {
    since: Instant,
    since_wall: SystemTime,
    /// Bytes sent when it started.
    tx: u64,
    keepalive: bool,
    /// The server isn't answering.
    pub dead: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Change {
    Died,
    /// A new handshake. `was_dead`: after [`Change::Died`].
    Answered {
        was_dead: bool,
    },
}

impl Silence {
    /// `since_wall`: just before the rebuild, so its first handshake counts as new.
    pub fn new(now: Instant, since_wall: SystemTime, tx: u64, keepalive: bool, dead: bool) -> Self {
        Silence {
            since: now,
            since_wall,
            tx,
            keepalive,
            dead,
        }
    }

    pub fn check(&mut self, now: Instant, handshake: Option<SystemTime>, tx: u64) -> Option<Change> {
        if handshake.is_some_and(|h| h > self.since_wall) {
            return Some(Change::Answered { was_dead: self.dead });
        }
        if !self.dead
            && now.saturating_duration_since(self.since) >= PATIENCE
            && (self.keepalive || tx > self.tx)
        {
            self.dead = true;
            return Some(Change::Died);
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dead_only_when_it_should_have_shaken_hands() {
        let (t0, w0) = (Instant::now(), SystemTime::now());
        let later = t0 + PATIENCE;
        // Idle, no keepalive: silence is normal.
        let mut idle = Silence::new(t0, w0, 100, false, false);
        assert_eq!(idle.check(later, None, 100), None);
        // Then it sends something and gets nothing back.
        assert_eq!(idle.check(later, None, 150), Some(Change::Died));
        assert_eq!(idle.check(later, None, 200), None, "said once");
        let new = Some(w0 + Duration::from_secs(60));
        assert_eq!(
            idle.check(later, new, 200),
            Some(Change::Answered { was_dead: true })
        );

        let mut kept = Silence::new(t0, w0, 100, true, false);
        let old = Some(w0 - Duration::from_secs(200));
        assert_eq!(kept.check(t0, old, 100), None, "give it time");
        assert_eq!(kept.check(later, old, 100), Some(Change::Died));
    }
}
