//! Crash reports shown on the next start, and opening files and folders in the system's file
//! manager.

use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

use oxiwg_ipc::CrashReport;

/// The tray's own crash reports, in the user's config folder.
pub fn crash_dir() -> Option<PathBuf> {
    crate::prefs::dir().map(|d| d.join("crashes"))
}

fn secs(r: &CrashReport) -> u64 {
    r.time.duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

/// Adds `new` to `current`, keeping only reports newer than the last dismissed one, newest
/// first, without duplicates.
pub fn merge_unseen(current: &mut Vec<CrashReport>, new: Vec<CrashReport>) {
    let seen = crate::prefs::crash_seen();
    for r in new {
        if secs(&r) > seen && !current.iter().any(|c| c.path == r.path) {
            current.push(r);
        }
    }
    current.sort_by_key(|r| std::cmp::Reverse(r.time));
}

/// Remembers that every report in `reports` was seen.
pub fn dismiss(reports: &[CrashReport]) -> Result<(), String> {
    match reports.iter().map(secs).max() {
        Some(newest) => crate::prefs::set_crash_seen(newest),
        None => Ok(()),
    }
}

/// Opens a file or folder with the system's default app (Explorer, Finder, the desktop's
/// file manager).
pub fn open_path(path: &Path) -> Result<(), String> {
    let program = if cfg!(windows) {
        "explorer"
    } else if cfg!(target_os = "macos") {
        "open"
    } else {
        "xdg-open"
    };
    let mut cmd = std::process::Command::new(program);
    cmd.arg(path)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    match cmd.spawn() {
        // Reap it in the background; Explorer's exit code means nothing.
        Ok(mut child) => {
            std::thread::spawn(move || child.wait());
            Ok(())
        }
        Err(e) => Err(format!("can't open {}: {e}", path.display())),
    }
}
