//! When each device was last seen. WireGuard forgets it every time the interface starts, so it is
//! written down whenever someone looks at the devices.

use std::collections::BTreeMap;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::live::LivePeer;

const DAY: u64 = 86_400;
/// If the interface started again and nobody had looked for longer than this, a device could have
/// used it without a trace, and counting starts over.
const LONGEST_GAP: u64 = 7 * DAY;
/// Less than this is not worth a write to the disk.
const COARSE: u64 = 3_600;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct History {
    /// Which start of the interface the last look was at.
    run: String,
    looked: u64,
    /// Since when nothing could have been missed.
    since: u64,
    /// By public key.
    devices: BTreeMap<String, Entry>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Entry {
    /// First look that found these keys.
    known: u64,
    /// Since when it could connect: it doesn't count as unused while it is paused.
    allowed: u64,
    seen: Option<u64>,
}

fn secs(time: SystemTime) -> u64 {
    time.duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

impl History {
    /// Adds what the running interface knows now. `devices` are the keys in the file and whether
    /// they are paused. Returns whether it is worth saving.
    pub fn look(&mut self, now: u64, run: &str, live: &[LivePeer], devices: &[(String, bool)]) -> bool {
        let mut save = now.saturating_sub(self.looked) >= COARSE;
        if self.run != run {
            if now.saturating_sub(self.looked) > LONGEST_GAP {
                self.since = now;
            }
            run.clone_into(&mut self.run);
            save = true;
        }
        self.looked = now;
        let before = self.devices.len();
        self.devices
            .retain(|key, _| devices.iter().any(|(k, _)| k == key));
        save |= self.devices.len() != before;
        for (key, paused) in devices {
            let entry = self.devices.entry(key.clone()).or_insert_with(|| {
                save = true;
                Entry {
                    known: now,
                    allowed: now,
                    seen: None,
                }
            });
            if *paused {
                entry.allowed = now;
            }
            let live = live.iter().find(|l| l.public_key.to_string() == *key);
            if let Some(seen) = live.and_then(|l| l.last_handshake).map(secs) {
                let old = entry.seen.unwrap_or(0);
                save |= seen >= old + COARSE;
                entry.seen = Some(seen.max(old));
            }
        }
        save
    }

    pub fn seen(&self, key: &str) -> Option<SystemTime> {
        let seen = self.devices.get(key)?.seen?;
        Some(UNIX_EPOCH + std::time::Duration::from_secs(seen))
    }

    /// Days it could have connected and didn't.
    pub fn unused_days(&self, key: &str, now: u64) -> u64 {
        self.devices.get(key).map_or(0, |e| {
            let last = self.since.max(e.allowed).max(e.seen.unwrap_or(0));
            now.saturating_sub(last) / DAY
        })
    }

    /// For how many days these keys have been here, at least.
    pub fn known_days(&self, key: &str, now: u64) -> u64 {
        self.devices
            .get(key)
            .map_or(0, |e| now.saturating_sub(e.known) / DAY)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use oxiwg_config::Key;

    const T: u64 = 1_800_000_000;

    fn peer(seen: Option<u64>) -> (LivePeer, String) {
        let key = Key([1; 32]);
        let peer = LivePeer {
            public_key: key,
            allowed_ips: Vec::new(),
            endpoint: None,
            last_handshake: seen.map(|s| UNIX_EPOCH + std::time::Duration::from_secs(s)),
            received: 0,
            sent: 0,
        };
        (peer, key.to_string())
    }

    #[test]
    fn remembers_after_a_restart() {
        let mut h = History::default();
        let (seen, key) = peer(Some(T - 60));
        let (unseen, _) = peer(None);
        let active = [(key.clone(), false)];
        assert!(h.look(T, "a", std::slice::from_ref(&seen), &active));
        assert!(!h.look(T + 5, "a", &[seen], &active), "nothing new");
        // Restarted soon after a look: what was known still counts.
        h.look(T + 5 * DAY, "b", std::slice::from_ref(&unseen), &active);
        assert_eq!(h.seen(&key).map(secs), Some(T - 60));
        assert_eq!(h.unused_days(&key, T + 40 * DAY), 40);
        // Not looking is no problem while the interface goes on.
        h.look(T + 100 * DAY, "b", std::slice::from_ref(&unseen), &active);
        assert_eq!(h.unused_days(&key, T + 100 * DAY), 100);
        // Restarted and nobody had looked in a while: it could have connected in between.
        h.look(T + 120 * DAY, "c", &[unseen], &active);
        assert_eq!(h.unused_days(&key, T + 121 * DAY), 1);
        assert_eq!(h.known_days(&key, T + 121 * DAY), 121);
    }

    #[test]
    fn a_paused_device_is_not_unused() {
        let mut h = History::default();
        let (unseen, key) = peer(None);
        h.look(T, "a", &[], &[(key.clone(), true)]);
        h.look(T + 90 * DAY, "a", &[], &[(key.clone(), true)]);
        h.look(T + 91 * DAY, "a", &[unseen], &[(key.clone(), false)]);
        assert_eq!(h.unused_days(&key, T + 91 * DAY), 1);
        // Gone from the file, gone from here.
        assert!(h.look(T + 91 * DAY, "a", &[], &[]));
        assert_eq!((h.seen(&key), h.unused_days(&key, T + 200 * DAY)), (None, 0));
    }
}
