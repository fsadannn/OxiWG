//! Crash reports: a panic hook that saves the message, where it happened and a backtrace to
//! `crash-<YYYYMMDD-HHMMSS>-<program>.txt` in a folder of the program's own, then lets the
//! default hook run as before. Only the newest [`KEEP`] reports are kept.
//!
//! The service keeps them next to its data (`<data folder>/crashes`), the tray in the user's
//! config folder; the tray lists both on its next start. Release builds are stripped, so
//! their backtraces are mostly addresses: the message and the source location (always there)
//! are what counts. Development builds keep line tables, so theirs have file and line.

use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use oxiwg_ipc::CrashReport;

/// Reports kept per folder; older ones are deleted when a new one is saved.
pub const KEEP: usize = 20;

const PREFIX: &str = "crash-";
const SUFFIX: &str = ".txt";
/// Longest panic message kept in [`CrashReport::message`].
const SUMMARY_LEN: usize = 300;

/// Folder and program name the hook saves to.
static TARGET: OnceLock<(PathBuf, &'static str)> = OnceLock::new();

/// Installs the panic hook. Call once, early in `main`. The folder is created when a report
/// is saved, not before.
pub fn install(dir: PathBuf, program: &'static str) {
    if TARGET.set((dir, program)).is_err() {
        return;
    }
    let default = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        if let Some((dir, program)) = TARGET.get() {
            // Never panic inside the panic hook: errors are only printed.
            if let Err(e) = save(dir, program, info) {
                eprintln!("could not save the crash report in {}: {e}", dir.display());
            }
        }
        default(info);
    }));
}

fn save(dir: &Path, program: &str, info: &std::panic::PanicHookInfo<'_>) -> std::io::Result<PathBuf> {
    let message = payload(info);
    let location = info.location().map_or_else(
        || "unknown".to_owned(),
        |l| format!("{}:{}:{}", l.file(), l.line(), l.column()),
    );
    let thread = std::thread::current();
    let backtrace = std::backtrace::Backtrace::force_capture();
    let now = SystemTime::now();
    let secs = now.duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());

    let mut text = String::new();
    let _ = writeln!(text, "OxiWG crash report");
    let _ = writeln!(text, "program: {program}");
    let _ = writeln!(text, "version: {}", env!("CARGO_PKG_VERSION"));
    let _ = writeln!(text, "time: {}", oxiwg_ipc::utc_time(secs));
    let _ = writeln!(text, "unix time: {secs}");
    let _ = writeln!(
        text,
        "system: {} {}",
        std::env::consts::OS,
        std::env::consts::ARCH
    );
    let _ = writeln!(text, "thread: {}", thread.name().unwrap_or("<unnamed>"));
    let _ = writeln!(text, "location: {location}");
    let _ = writeln!(text, "message: {message}");
    let _ = writeln!(text, "\nbacktrace:\n{backtrace}");

    fs::create_dir_all(dir)?;
    let path = dir.join(format!(
        "{PREFIX}{}-{program}{SUFFIX}",
        oxiwg_ipc::utc_time(secs).compact()
    ));
    fs::write(&path, text)?;
    prune(dir, KEEP);
    Ok(path)
}

/// `release` or `usage-log`, for the report header.
pub fn build_kind() -> &'static str {
    if cfg!(feature = "usage-log") {
        "usage-log build"
    } else {
        "release build"
    }
}

fn payload(info: &std::panic::PanicHookInfo<'_>) -> String {
    let p = info.payload();
    if let Some(s) = p.downcast_ref::<&str>() {
        (*s).to_owned()
    } else if let Some(s) = p.downcast_ref::<String>() {
        s.clone()
    } else {
        "(no message)".to_owned()
    }
}

/// Report files in `dir`, newest first (by the time in their name).
fn files(dir: &Path) -> Vec<PathBuf> {
    let Ok(entries) = fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut files: Vec<PathBuf> = entries
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .filter(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with(PREFIX) && n.ends_with(SUFFIX))
        })
        .collect();
    files.sort();
    files.reverse();
    files
}

/// Deletes all but the newest `keep` reports.
fn prune(dir: &Path, keep: usize) {
    for old in files(dir).into_iter().skip(keep) {
        let _ = fs::remove_file(old);
    }
}

/// The reports in `dir`, newest first. Unreadable files are skipped.
pub fn list(dir: &Path) -> Vec<CrashReport> {
    files(dir).iter().filter_map(|p| read(p)).collect()
}

/// Reads a report's header.
pub fn read(path: &Path) -> Option<CrashReport> {
    let text = fs::read_to_string(path).ok()?;
    let field = |key: &str| {
        text.lines()
            .find_map(|l| l.strip_prefix(key).map(str::trim))
            .map(str::to_owned)
    };
    let secs: u64 = field("unix time:")?.parse().ok()?;
    let mut message = field("message:").unwrap_or_default();
    if message.len() > SUMMARY_LEN {
        let mut cut = SUMMARY_LEN;
        while !message.is_char_boundary(cut) {
            cut -= 1;
        }
        message.truncate(cut);
        message.push('…');
    }
    Some(CrashReport {
        path: path.display().to_string(),
        program: field("program:").unwrap_or_default(),
        time: UNIX_EPOCH + Duration::from_secs(secs),
        message,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(name: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        std::env::temp_dir().join(format!("oxiwg-crash-{name}-{}-{nanos}", std::process::id()))
    }

    #[test]
    fn saves_lists_and_prunes() {
        let dir = temp_dir("hook");
        fs::create_dir_all(&dir).unwrap();
        for i in 0..(KEEP + 3) {
            let text = format!(
                "OxiWG crash report\nprogram: oxiwg-test\nunix time: {}\nmessage: boom {i}\n",
                1_800_000_000 + i
            );
            fs::write(dir.join(format!("crash-2027{i:04}-000000-oxiwg-test.txt")), text).unwrap();
        }
        fs::write(dir.join("other.txt"), "not a report").unwrap();
        prune(&dir, KEEP);
        let reports = list(&dir);
        assert_eq!(reports.len(), KEEP);
        assert_eq!(reports[0].message, format!("boom {}", KEEP + 2));
        assert_eq!(reports[0].program, "oxiwg-test");
        assert!(dir.join("other.txt").exists());
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn hook_writes_a_report() {
        let dir = temp_dir("panic");
        install(dir.clone(), "oxiwg-test");
        let r = std::thread::Builder::new()
            .name("crasher".into())
            .spawn(|| panic!("something broke: {}", 42))
            .unwrap()
            .join();
        assert!(r.is_err());
        let reports = list(&dir);
        assert_eq!(reports.len(), 1);
        assert_eq!(reports[0].message, "something broke: 42");
        let text = fs::read_to_string(&reports[0].path).unwrap();
        assert!(text.contains("thread: crasher"));
        assert!(text.contains("location: crates"));
        assert!(text.contains("backtrace:"));
        let _ = fs::remove_dir_all(dir);
    }
}
