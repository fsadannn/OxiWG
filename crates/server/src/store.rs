//! Files: the `.conf`, the settings and the backups taken before every change.

use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::Write as _;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt, fchown};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::error::{Error, Result};
use crate::history::History;
use crate::settings::Settings;

/// Automatic backups kept for each interface.
const KEEP: usize = 50;

/// A change that can be undone.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct Change {
    /// Seconds since 1970.
    pub time: u64,
    /// What was done, like `add ana-phone`.
    pub action: String,
    /// SHA-256 of the file as the change left it, to notice edits made by hand later.
    pub result: String,
    /// It wasn't asked for: it was due.
    #[serde(default)]
    pub automatic: bool,
}

/// A copy of the `.conf`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Backup {
    /// What to restore it with: a number, or the name it was saved with.
    pub id: String,
    /// Seconds since 1970.
    pub time: u64,
    /// For automatic copies, the change that came right after.
    pub before: Option<String>,
}

pub(crate) struct Store {
    dir: PathBuf,
}

/// Released when dropped.
pub(crate) struct Lock {
    _file: File,
}

pub(crate) fn digest(text: &str) -> String {
    Sha256::digest(text).iter().map(|b| format!("{b:02x}")).collect()
}

pub(crate) fn read(path: &Path) -> Result<String> {
    fs::read_to_string(path).map_err(Error::file(path))
}

/// Replaces a file in one step, so a power cut leaves either the old one or the new one. Keeps
/// the owner and permissions; new files are only for their owner.
pub(crate) fn write(path: &Path, text: &str) -> Result<()> {
    write_as(path, text, 0o600)
}

/// Like [`write`], for new files that anyone can read.
pub(crate) fn write_public(path: &Path, text: &str) -> Result<()> {
    write_as(path, text, 0o644)
}

fn write_as(path: &Path, text: &str, mode: u32) -> Result<()> {
    // Through a symlink, replace the file it points to and not the link.
    let path = &fs::canonicalize(path).unwrap_or_else(|_| path.to_owned());
    let mut temp = path.clone().into_os_string();
    temp.push(".oxiwg-tmp");
    let temp = PathBuf::from(temp);
    let write = || {
        let _ = fs::remove_file(&temp);
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(mode)
            .open(&temp)?;
        if let Ok(old) = fs::metadata(path) {
            fchown(&file, Some(old.uid()), Some(old.gid()))?;
            file.set_permissions(fs::Permissions::from_mode(old.mode() & 0o7777))?;
        }
        file.write_all(text.as_bytes())?;
        file.sync_all()?;
        fs::rename(&temp, path)?;
        match path.parent() {
            Some(dir) => File::open(dir)?.sync_all(),
            None => Ok(()),
        }
    };
    write().map_err(|e| {
        let _ = fs::remove_file(&temp);
        Error::file(path)(e)
    })
}

impl Store {
    pub fn new(dir: PathBuf) -> Self {
        Self { dir }
    }

    fn automatic(&self) -> PathBuf {
        self.dir.join("backups")
    }

    /// Path of a backup saved by name.
    fn named(&self, name: &str) -> Result<PathBuf> {
        let valid = |c: char| c.is_alphanumeric() || "_-.".contains(c);
        if name.is_empty()
            || name.len() > 100
            || !name.chars().all(valid)
            || name.starts_with(['.', '-'])
            || name.chars().all(|c| c.is_ascii_digit())
        {
            return Err(Error::refused(format!(
                "`{name}` can't be the name of a backup: use letters, numbers, - and _, and not only numbers"
            )));
        }
        Ok(self.dir.join("saved").join(format!("{name}.conf")))
    }

    fn existing(&self, name: &str) -> Result<PathBuf> {
        let missing = || Error::refused(format!("there is no backup `{name}`"));
        let path = self.named(name)?;
        if path.is_file() { Ok(path) } else { Err(missing()) }
    }

    pub fn save_named(&self, name: &str, text: &str) -> Result<()> {
        let path = self.named(name)?;
        if path.exists() {
            return Err(Error::refused(format!("there is already a backup called {name}")));
        }
        write(&path, text)
    }

    pub fn delete_named(&self, name: &str) -> Result<()> {
        let path = self.existing(name)?;
        fs::remove_file(&path).map_err(Error::file(&path))
    }

    pub fn read_backup(&self, id: &str) -> Result<String> {
        if let Ok(number) = id.parse::<u64>() {
            let (conf, _) = self.paths(number);
            if !conf.is_file() {
                return Err(Error::refused(format!("there is no backup {number}")));
            }
            return read(&conf);
        }
        read(&self.existing(id)?)
    }

    pub fn backups(&self) -> Result<Vec<Backup>> {
        let mut all = Vec::new();
        for number in self.numbers()? {
            let change = self.change(number)?;
            all.push(Backup {
                id: number.to_string(),
                time: change.time,
                before: Some(change.action),
            });
        }
        let dir = self.dir.join("saved");
        let entries = match fs::read_dir(&dir) {
            Ok(entries) => entries,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(all),
            Err(e) => return Err(Error::file(&dir)(e)),
        };
        let mut saved: Vec<Backup> = entries
            .filter_map(|e| {
                let e = e.ok()?;
                Some(Backup {
                    id: e.file_name().to_str()?.strip_suffix(".conf")?.to_owned(),
                    time: e.metadata().ok()?.mtime().try_into().ok()?,
                    before: None,
                })
            })
            .collect();
        saved.sort_by_key(|b| b.time);
        all.extend(saved);
        Ok(all)
    }

    /// Where the file goes when a change is undone, so that isn't lost either.
    pub fn undone(&self) -> PathBuf {
        self.dir.join("undone.conf")
    }

    fn create(&self) -> Result<()> {
        // The backups hold the server's private key.
        for dir in [self.automatic(), self.dir.join("saved")] {
            let mut builder = DirBuilder::new();
            builder
                .recursive(true)
                .mode(0o700)
                .create(&dir)
                .map_err(Error::file(&dir))?;
        }
        Ok(())
    }

    /// Waits for any other `oxiwg-server` that is changing the same interface.
    pub fn lock(&self) -> Result<Lock> {
        self.create()?;
        let path = self.dir.join("lock");
        let open = || {
            let file = OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(false)
                .mode(0o600)
                .open(&path)?;
            rustix::fs::flock(&file, rustix::fs::FlockOperation::LockExclusive)?;
            Ok(Lock { _file: file })
        };
        open().map_err(Error::file(&path))
    }

    fn held_path(&self) -> PathBuf {
        self.dir.join("held.json")
    }

    /// Changes that happen on their own but someone undid, so they don't happen again.
    pub fn held(&self) -> Result<Vec<String>> {
        let path = self.held_path();
        if !path.try_exists().map_err(Error::file(&path))? {
            return Ok(Vec::new());
        }
        serde_json::from_str(&read(&path)?).map_err(|e| Error::file(&path)(e.into()))
    }

    pub fn hold(&self, held: &[String]) -> Result<()> {
        write(
            &self.held_path(),
            &serde_json::to_string(held).expect("plain data"),
        )
    }

    fn history_path(&self) -> PathBuf {
        self.dir.join("history.json")
    }

    /// Starts over if it can't be read: it is only for warnings.
    pub fn history(&self) -> History {
        let text = read(&self.history_path()).unwrap_or_default();
        serde_json::from_str(&text).unwrap_or_default()
    }

    pub fn save_history(&self, history: &History) -> Result<()> {
        self.create()?;
        write(
            &self.history_path(),
            &serde_json::to_string(history).expect("plain data"),
        )
    }

    fn settings_path(&self) -> PathBuf {
        self.dir.join("settings.json")
    }

    pub fn settings(&self) -> Result<Settings> {
        let path = self.settings_path();
        if !path.try_exists().map_err(Error::file(&path))? {
            return Ok(Settings::default());
        }
        serde_json::from_str(&read(&path)?).map_err(|e| Error::file(&path)(e.into()))
    }

    pub fn save_settings(&self, settings: &Settings) -> Result<()> {
        self.create()?;
        let text = serde_json::to_string_pretty(settings).expect("settings are plain data");
        write(&self.settings_path(), &(text + "\n"))
    }

    /// Numbers of the saved changes, oldest first.
    fn numbers(&self) -> Result<Vec<u64>> {
        let dir = self.automatic();
        let entries = match fs::read_dir(&dir) {
            Ok(entries) => entries,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(Error::file(&dir)(e)),
        };
        let mut numbers: Vec<u64> = entries
            .filter_map(|e| e.ok()?.file_name().to_str()?.strip_suffix(".json")?.parse().ok())
            .collect();
        numbers.sort_unstable();
        Ok(numbers)
    }

    fn paths(&self, number: u64) -> (PathBuf, PathBuf) {
        let dir = self.automatic();
        (
            dir.join(format!("{number:06}.conf")),
            dir.join(format!("{number:06}.json")),
        )
    }

    fn change(&self, number: u64) -> Result<Change> {
        let (_, path) = self.paths(number);
        serde_json::from_str(&read(&path)?).map_err(|e| Error::file(&path)(e.into()))
    }

    /// The last change and the file as it was before it.
    pub fn last(&self) -> Result<Option<(Change, String)>> {
        let Some(number) = self.numbers()?.pop() else {
            return Ok(None);
        };
        Ok(Some((self.change(number)?, read(&self.paths(number).0)?)))
    }

    pub fn push(&self, before: &str, change: &Change) -> Result<()> {
        self.create()?;
        let numbers = self.numbers()?;
        let (conf, json) = self.paths(numbers.last().map_or(1, |n| n + 1));
        write(&conf, before)?;
        write(
            &json,
            &serde_json::to_string(change).expect("changes are plain data"),
        )?;
        for old in numbers.iter().rev().skip(KEEP - 1) {
            self.forget(*old);
        }
        Ok(())
    }

    /// Drops the last change from the list.
    pub fn pop(&self) -> Result<()> {
        if let Some(number) = self.numbers()?.pop() {
            self.forget(number);
        }
        Ok(())
    }

    fn forget(&self, number: u64) {
        let (conf, json) = self.paths(number);
        let _ = fs::remove_file(json);
        let _ = fs::remove_file(conf);
    }
}

pub(crate) fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// `YYYY-MM-DD` in UTC.
pub fn utc_date(secs: u64) -> String {
    // Days to a calendar date (Howard Hinnant's algorithm), with years that start in March.
    let days = secs / 86_400 + 719_468;
    let era = days / 146_097;
    let day = days % 146_097;
    let year = (day - day / 1_460 + day / 36_524 - day / 146_096) / 365;
    let day = day - (365 * year + year / 4 - year / 100);
    let month = (5 * day + 2) / 153;
    let date = day - (153 * month + 2) / 5 + 1;
    let (year, month) = if month < 10 {
        (year + era * 400, month + 3)
    } else {
        (year + era * 400 + 1, month - 9)
    };
    format!("{year:04}-{month:02}-{date:02}")
}

/// When a `YYYY-MM-DD` starts in UTC. `None` if there is no such day.
pub(crate) fn date_secs(date: &str) -> Option<u64> {
    let mut parts = date.splitn(3, '-').map(|p| p.parse::<u64>().ok());
    let (year, month, day) = (parts.next()??, parts.next()??, parts.next()??);
    if !(1970..=9999).contains(&year) || !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    // The inverse of `utc_date`.
    let (y, m) = if month > 2 {
        (year, month - 3)
    } else {
        (year - 1, month + 9)
    };
    let days = y * 365 + y / 4 - y / 100 + y / 400 + (153 * m + 2) / 5 + day;
    let secs = days.checked_sub(719_469)?.checked_mul(86_400)?;
    (utc_date(secs) == date).then_some(secs)
}

/// `YYYY-MM-DD HH:MM` in UTC.
pub fn utc_time(secs: u64) -> String {
    let minutes = secs / 60 % 1_440;
    format!("{} {:02}:{:02}", utc_date(secs), minutes / 60, minutes % 60)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dates() {
        for (secs, date) in [
            (0, "1970-01-01"),
            (951_782_400, "2000-02-29"),
            (951_868_800, "2000-03-01"),
            (1_798_588_799, "2026-12-29"),
            (1_798_675_200, "2026-12-31"),
        ] {
            assert_eq!(utc_date(secs), date);
            assert_eq!(date_secs(date), Some(secs / 86_400 * 86_400));
        }
        for bad in [
            "",
            "2027",
            "2027-02-29",
            "2027-13-01",
            "2027-1-01",
            "27-01-01",
            "2027-01-00",
            "x-y-z",
            "2027-01-18446744073709551615",
            "2027-01-99999999999999999999",
        ] {
            assert_eq!(date_secs(bad), None, "{bad}");
        }
        assert_eq!(utc_time(1_798_588_799), "2026-12-29 23:59");
    }
}
