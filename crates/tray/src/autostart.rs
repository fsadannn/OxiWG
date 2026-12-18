//! Starting the tray when the user logs in: the `Run` registry key on Windows, an XDG
//! autostart entry on Linux and a LaunchAgent on macOS. Per user; no administrator rights.

use std::path::PathBuf;

fn exe() -> Result<PathBuf, String> {
    std::env::current_exe().map_err(|e| format!("can't find this program's path: {e}"))
}

pub use sys::{is_enabled, set};

#[cfg(windows)]
#[allow(unsafe_code)]
mod sys {
    use std::ptr::null_mut;

    use windows_sys::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_SUCCESS};
    use windows_sys::Win32::System::Registry::{
        HKEY_CURRENT_USER, REG_SZ, RRF_RT_REG_SZ, RegDeleteKeyValueW, RegGetValueW, RegSetKeyValueW,
    };

    const KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
    const VALUE: &str = "OxiWG";

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(Some(0)).collect()
    }

    pub fn is_enabled() -> bool {
        let (key, value) = (wide(KEY), wide(VALUE));
        // SAFETY: valid NUL-terminated strings; only checks that the value exists.
        unsafe {
            RegGetValueW(
                HKEY_CURRENT_USER,
                key.as_ptr(),
                value.as_ptr(),
                RRF_RT_REG_SZ,
                null_mut(),
                null_mut(),
                null_mut(),
            ) == ERROR_SUCCESS
        }
    }

    pub fn set(on: bool) -> Result<(), String> {
        let (key, value) = (wide(KEY), wide(VALUE));
        let code = if on {
            let data = wide(&format!("\"{}\"", super::exe()?.display()));
            // SAFETY: valid strings; `data` is a NUL-terminated REG_SZ of the given byte size.
            unsafe {
                RegSetKeyValueW(
                    HKEY_CURRENT_USER,
                    key.as_ptr(),
                    value.as_ptr(),
                    REG_SZ,
                    data.as_ptr().cast(),
                    (data.len() * 2) as u32,
                )
            }
        } else {
            // SAFETY: valid NUL-terminated strings.
            match unsafe { RegDeleteKeyValueW(HKEY_CURRENT_USER, key.as_ptr(), value.as_ptr()) } {
                ERROR_FILE_NOT_FOUND => ERROR_SUCCESS,
                c => c,
            }
        };
        if code == ERROR_SUCCESS {
            Ok(())
        } else {
            Err(format!(
                "registry: {}",
                std::io::Error::from_raw_os_error(code as i32)
            ))
        }
    }
}

#[cfg(unix)]
mod sys {
    use std::path::PathBuf;

    fn home() -> Option<PathBuf> {
        std::env::var_os("HOME").map(PathBuf::from)
    }

    #[cfg(target_os = "linux")]
    fn entry() -> Option<PathBuf> {
        let config = std::env::var_os("XDG_CONFIG_HOME")
            .map(PathBuf::from)
            .or_else(|| home().map(|h| h.join(".config")))?;
        Some(config.join("autostart").join("oxiwg-tray.desktop"))
    }

    #[cfg(target_os = "linux")]
    pub fn contents(exe: &std::path::Path) -> String {
        format!(
            "[Desktop Entry]\n\
             Type=Application\n\
             Name=OxiWG\n\
             Comment=WireGuard tunnels in the system tray\n\
             Exec=\"{}\"\n\
             Icon=oxiwg\n\
             Terminal=false\n\
             X-GNOME-Autostart-enabled=true\n",
            exe.display()
        )
    }

    #[cfg(target_os = "macos")]
    fn entry() -> Option<PathBuf> {
        Some(home()?.join("Library/LaunchAgents/com.oxiwg.tray.plist"))
    }

    #[cfg(target_os = "macos")]
    pub fn contents(exe: &std::path::Path) -> String {
        let exe = exe
            .to_string_lossy()
            .replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;");
        format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>com.oxiwg.tray</string>
    <key>ProgramArguments</key>
    <array>
        <string>{exe}</string>
    </array>
    <key>RunAtLoad</key>
    <true/>
    <key>LimitLoadToSessionType</key>
    <string>Aqua</string>
</dict>
</plist>
"#
        )
    }

    pub fn is_enabled() -> bool {
        entry().is_some_and(|p| p.exists())
    }

    pub fn set(on: bool) -> Result<(), String> {
        let path = entry().ok_or("HOME is not set")?;
        let r = if on {
            let text = contents(&super::exe()?);
            path.parent()
                .map_or(Ok(()), std::fs::create_dir_all)
                .and_then(|()| std::fs::write(&path, text))
        } else {
            match std::fs::remove_file(&path) {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
                r => r,
            }
        };
        r.map_err(|e| format!("{}: {e}", path.display()))
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    #[test]
    fn desktop_entry_runs_the_tray() {
        let text = super::sys::contents(std::path::Path::new("/opt/OxiWG/oxiwg-tray"));
        assert!(text.starts_with("[Desktop Entry]\n"));
        assert!(text.contains("Exec=\"/opt/OxiWG/oxiwg-tray\"\n"));
    }
}
