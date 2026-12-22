//! Per-user window preferences, kept in the user's config directory (no administrator rights):
//! `%APPDATA%\OxiWG` on Windows, `~/Library/Application Support/OxiWG` on macOS and
//! `$XDG_CONFIG_HOME/oxiwg` (or `~/.config/oxiwg`) elsewhere.

use std::path::PathBuf;

/// Present when the light (CPU) renderer is on.
const LIGHT_RENDERER: &str = "light-renderer";

pub fn dir() -> Option<PathBuf> {
    let env = |k: &str| std::env::var_os(k).filter(|v| !v.is_empty()).map(PathBuf::from);
    if cfg!(windows) {
        env("APPDATA").map(|d| d.join("OxiWG"))
    } else if cfg!(target_os = "macos") {
        env("HOME").map(|h| h.join("Library/Application Support/OxiWG"))
    } else {
        env("XDG_CONFIG_HOME")
            .or_else(|| env("HOME").map(|h| h.join(".config")))
            .map(|d| d.join("oxiwg"))
    }
}

/// Unix time of the newest crash report the user dismissed.
const CRASH_SEEN: &str = "crash-seen";

/// Crash reports up to this time were dismissed.
pub fn crash_seen() -> u64 {
    dir()
        .and_then(|d| std::fs::read_to_string(d.join(CRASH_SEEN)).ok())
        .and_then(|s| s.trim().parse().ok())
        .unwrap_or(0)
}

pub fn set_crash_seen(secs: u64) -> Result<(), String> {
    let dir = dir().ok_or("no user config directory")?;
    std::fs::create_dir_all(&dir)
        .and_then(|()| std::fs::write(dir.join(CRASH_SEEN), secs.to_string()))
        .map_err(|e| format!("can't save the setting in {}: {e}", dir.display()))
}

fn flag(name: &str) -> bool {
    dir().is_some_and(|d| d.join(name).exists())
}

fn set_flag(name: &str, on: bool) -> Result<(), String> {
    let dir = dir().ok_or("no user config directory")?;
    let path = dir.join(name);
    let result = if on {
        std::fs::create_dir_all(&dir).and_then(|()| std::fs::write(&path, b""))
    } else {
        match std::fs::remove_file(&path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            r => r,
        }
    };
    result.map_err(|e| format!("can't save the setting in {}: {e}", dir.display()))
}

/// Whether the window draws on the CPU (tiny-skia) instead of the GPU.
pub fn light_renderer() -> bool {
    flag(LIGHT_RENDERER)
}

pub fn set_light_renderer(on: bool) -> Result<(), String> {
    set_flag(LIGHT_RENDERER, on)
}

/// Present when desktop notifications are off.
const NO_NOTIFICATIONS: &str = "no-notifications";

/// Whether desktop notifications are shown (the default).
pub fn notifications() -> bool {
    !flag(NO_NOTIFICATIONS)
}

pub fn set_notifications(on: bool) -> Result<(), String> {
    set_flag(NO_NOTIFICATIONS, !on)
}

/// Holds the animation level ("full", "reduced" or "none"); missing means the default.
const ANIMATIONS: &str = "animations";

pub fn animations() -> crate::motion::Animations {
    dir()
        .and_then(|d| std::fs::read_to_string(d.join(ANIMATIONS)).ok())
        .and_then(|s| crate::motion::Animations::from_key(&s))
        .unwrap_or_default()
}

pub fn set_animations(a: crate::motion::Animations) -> Result<(), String> {
    let dir = dir().ok_or("no user config directory")?;
    std::fs::create_dir_all(&dir)
        .and_then(|()| std::fs::write(dir.join(ANIMATIONS), a.key()))
        .map_err(|e| format!("can't save the setting in {}: {e}", dir.display()))
}
