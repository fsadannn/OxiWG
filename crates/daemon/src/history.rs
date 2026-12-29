//! Connection history: one entry per connection (or failed attempt), kept in a small JSON file
//! next to the tunnels folder. Newest first, at most [`MAX_ENTRIES`].
//!
//! The tunnel that is up is kept apart, in `active.json`: if the service finds one there when
//! it starts, the last run ended without closing it, and it goes into the history as
//! [`Outcome::Interrupted`](oxiwg_ipc::Outcome::Interrupted).

use std::path::{Path, PathBuf};

use oxiwg_ipc::HistoryEntry;
use tracing::warn;

pub const MAX_ENTRIES: usize = 200;

#[derive(Debug)]
pub struct History {
    path: PathBuf,
    active: PathBuf,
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
        let active = dir.join("active.json");
        let mut history = History {
            path,
            active,
            entries,
        };
        match std::fs::read(&history.active).map(|b| serde_json::from_slice::<HistoryEntry>(&b)) {
            Ok(Ok(entry)) => {
                warn!(name = %entry.tunnel, engine = ?entry.engine, "the last run ended with this tunnel up");
                history.add(entry);
            }
            Ok(Err(_)) => history.remove_active(),
            Err(_) => {}
        }
        history
    }

    pub fn entries(&self) -> &[HistoryEntry] {
        &self.entries
    }

    /// Adds a connection that ended (or never started); no tunnel is up any more.
    pub fn add(&mut self, entry: HistoryEntry) {
        self.entries.insert(0, entry);
        self.entries.truncate(MAX_ENTRIES);
        self.save();
        self.remove_active();
    }

    /// Notes the tunnel that is up, as it should appear if the service never gets to close it.
    pub fn set_active(&self, entry: &HistoryEntry) {
        if let Err(e) = write(&self.active, entry) {
            warn!(path = %self.active.display(), error = %e, "could not note the active tunnel");
        }
    }

    fn remove_active(&self) {
        let _ = std::fs::remove_file(&self.active);
    }

    pub fn clear(&mut self) {
        self.entries.clear();
        self.save();
    }

    fn save(&self) {
        if let Err(e) = write(&self.path, &self.entries) {
            warn!(path = %self.path.display(), error = %e, "could not save the history");
        }
    }
}

/// Writes `value` as JSON through a temporary file, so a power cut can't leave half a file.
fn write(path: &Path, value: &impl serde::Serialize) -> std::io::Result<()> {
    use std::io::Write;
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let tmp = path.with_extension("json.tmp");
    let mut file = std::fs::File::create(&tmp)?;
    file.write_all(&serde_json::to_vec(value).map_err(std::io::Error::other)?)?;
    file.sync_all()?;
    drop(file);
    std::fs::rename(&tmp, path)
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
    fn a_tunnel_left_up_shows_as_interrupted() {
        let dir = std::env::temp_dir().join(format!("oxiwg-history-active-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let mut left = entry(1);
        left.outcome = Outcome::Interrupted;
        History::open(&dir).set_active(&left);
        assert_eq!(History::open(&dir).entries(), [left.clone()]);
        assert_eq!(History::open(&dir).entries().len(), 1, "only once");
        // Closed normally: nothing left over.
        let mut h = History::open(&dir);
        h.set_active(&left);
        h.add(entry(2));
        assert_eq!(History::open(&dir).entries().len(), 2);
        std::fs::remove_dir_all(&dir).unwrap();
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
