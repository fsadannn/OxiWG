//! Connection history: one entry per connection (or failed attempt), kept in a small JSON file
//! next to the tunnels folder. Newest first, at most [`MAX_ENTRIES`].

use std::path::{Path, PathBuf};

use oxiwg_ipc::HistoryEntry;
use tracing::warn;

pub const MAX_ENTRIES: usize = 200;

#[derive(Debug)]
pub struct History {
    path: PathBuf,
    entries: Vec<HistoryEntry>,
}

impl History {
    /// Loads `history.json` from `dir`; a missing or unreadable file starts an empty history.
    pub fn open(dir: &Path) -> Self {
        let path = dir.join("history.json");
        let entries = match std::fs::read(&path) {
            Ok(b) => serde_json::from_slice(&b).unwrap_or_else(|e| {
                warn!(path = %path.display(), error = %e, "unreadable history; starting a new one");
                Vec::new()
            }),
            Err(_) => Vec::new(),
        };
        History { path, entries }
    }

    pub fn entries(&self) -> &[HistoryEntry] {
        &self.entries
    }

    pub fn add(&mut self, entry: HistoryEntry) {
        self.entries.insert(0, entry);
        self.entries.truncate(MAX_ENTRIES);
        self.save();
    }

    pub fn clear(&mut self) {
        self.entries.clear();
        self.save();
    }

    fn save(&self) {
        let result = serde_json::to_vec(&self.entries)
            .map_err(std::io::Error::other)
            .and_then(|json| {
                if let Some(dir) = self.path.parent() {
                    std::fs::create_dir_all(dir)?;
                }
                std::fs::write(&self.path, json)
            });
        if let Err(e) = result {
            warn!(path = %self.path.display(), error = %e, "could not save the history");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use oxiwg_ipc::Outcome;
    use std::time::SystemTime;

    fn entry(n: usize) -> HistoryEntry {
        HistoryEntry {
            tunnel: format!("t{n}"),
            engine: None,
            started: SystemTime::UNIX_EPOCH,
            ended: SystemTime::UNIX_EPOCH,
            rx_bytes: 0,
            tx_bytes: 0,
            reconnects: 0,
            outcome: Outcome::Disconnected,
        }
    }

    #[test]
    fn newest_first_capped_and_persisted() {
        let dir = std::env::temp_dir().join(format!("oxiwg-history-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let mut h = History::open(&dir);
        for n in 0..(MAX_ENTRIES + 5) {
            h.add(entry(n));
        }
        let again = History::open(&dir);
        assert_eq!(again.entries().len(), MAX_ENTRIES);
        assert_eq!(again.entries()[0].tunnel, format!("t{}", MAX_ENTRIES + 4));
        let mut again = again;
        again.clear();
        assert!(History::open(&dir).entries().is_empty());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
