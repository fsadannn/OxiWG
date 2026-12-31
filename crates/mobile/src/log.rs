//! The log of the phone app, in a file: a phone has no console to look at, and a log in memory
//! would be gone just when the system killed the app. It never leaves the phone by itself.

use std::fmt::{self, Write as _};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};
use std::time::{SystemTime, UNIX_EPOCH};

use tracing::field::{Field, Visit};
use tracing::{Event, Level, Subscriber};
use tracing_subscriber::filter::{LevelFilter, Targets};
use tracing_subscriber::layer::{Context, Layer, SubscriberExt};
use tracing_subscriber::util::SubscriberInitExt;

/// Past this, the file becomes the old one and a new one starts, so the log takes at most twice
/// as much. Days of use.
const MAX_BYTES: u64 = 4 << 20;

struct LogFile {
    path: PathBuf,
    file: File,
    bytes: u64,
}

static FILE: Mutex<Option<LogFile>> = Mutex::new(None);

fn current() -> MutexGuard<'static, Option<LogFile>> {
    FILE.lock().unwrap_or_else(|e| e.into_inner())
}

fn old(path: &Path) -> PathBuf {
    path.with_extension("old.log")
}

impl LogFile {
    fn open(path: &Path) -> io::Result<Self> {
        let file = OpenOptions::new().create(true).append(true).open(path)?;
        let bytes = file.metadata()?.len();
        Ok(LogFile {
            path: path.to_owned(),
            file,
            bytes,
        })
    }

    fn write(&mut self, line: &str) -> io::Result<()> {
        if self.bytes >= MAX_BYTES {
            fs::rename(&self.path, old(&self.path))?;
            *self = Self::open(&self.path)?;
        }
        self.file.write_all(line.as_bytes())?;
        self.bytes += line.len() as u64;
        Ok(())
    }
}

/// `15:04:05.123`, UTC.
fn clock(now: SystemTime) -> String {
    let t = now.duration_since(UNIX_EPOCH).unwrap_or_default();
    let s = t.as_secs() % 86400;
    format!(
        "{:02}:{:02}:{:02}.{:03}",
        s / 3600,
        s / 60 % 60,
        s % 60,
        t.subsec_millis()
    )
}

struct ToFile;

struct Fields<'a>(&'a mut String);

impl Visit for Fields<'_> {
    fn record_str(&mut self, field: &Field, value: &str) {
        self.record_debug(field, &format_args!("{value}"));
    }

    fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
        let _ = match field.name() {
            "message" => write!(self.0, " {value:?}"),
            // `log` crate records carry where they come from as fields.
            name if name.starts_with("log.") => Ok(()),
            name => write!(self.0, " {name}={value:?}"),
        };
    }
}

impl<S: Subscriber> Layer<S> for ToFile {
    fn on_event(&self, event: &Event<'_>, _: Context<'_, S>) {
        let mut line = format!("{} {:5}", clock(SystemTime::now()), event.metadata().level());
        event.record(&mut Fields(&mut line));
        line.push('\n');
        if let Some(file) = current().as_mut() {
            // Nowhere to report a full disk to.
            let _ = file.write(&line);
        }
    }
}

/// Starts writing the log to `path`, after what is already there. More calls do nothing.
pub fn init_logging(path: &Path) -> io::Result<()> {
    let mut file = current();
    if file.is_some() {
        return Ok(());
    }
    *file = Some(LogFile::open(path)?);
    drop(file);
    let filter = Targets::new()
        .with_default(LevelFilter::from_level(Level::WARN))
        .with_target("oxiwg", Level::INFO)
        // Every handshake message and keepalive, a few a minute; nothing per packet.
        .with_target("boringtun", Level::DEBUG);
    let _ = tracing_subscriber::registry()
        .with(ToFile.with_filter(filter))
        .try_init();
    Ok(())
}

/// Adds a line of the app's own.
pub fn app_log(text: &str) {
    tracing::info!("app: {text}");
}

/// The whole log, oldest line first.
pub fn read_log() -> String {
    let Some(path) = current().as_ref().map(|f| f.path.clone()) else {
        return String::new();
    };
    let read =
        |p: &Path| fs::read(p).map_or_else(|_| String::new(), |b| String::from_utf8_lossy(&b).into_owned());
    read(&old(&path)) + &read(&path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn a_full_file_becomes_the_old_one() {
        let dir = std::env::temp_dir().join(format!("oxiwg-log-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("app.log");
        let mut log = LogFile::open(&path).unwrap();
        log.write("first\n").unwrap();
        log.bytes = MAX_BYTES;
        log.write("second\n").unwrap();
        assert_eq!(fs::read_to_string(old(&path)).unwrap(), "first\n");
        assert_eq!(fs::read_to_string(&path).unwrap(), "second\n");
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn clock_is_the_time_of_day() {
        let t = UNIX_EPOCH + Duration::from_millis(86_400_000 * 3 + 3_723_004);
        assert_eq!(clock(t), "01:02:03.004");
    }
}
