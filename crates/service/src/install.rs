//! Registering the service with the system, so it starts at boot and the tray never needs
//! administrator rights: a Windows service, a launchd daemon or a systemd unit. Both commands
//! need administrator rights; the tray runs them elevated.
//!
//! Without it, the tray starts `oxiwg-service run --helper` on demand instead.

use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use oxiwg_ipc::transport::{OWNER_OPTION, Owner, connect, default_endpoint};
use oxiwg_ipc::{Request, Response, ServiceMode};
use tracing::info;

fn exe() -> Result<PathBuf, String> {
    std::env::current_exe().map_err(|e| format!("can't find this program's path: {e}"))
}

/// Stops a running helper so the installed service can take the endpoint over. Its tunnel
/// goes down; the service brings back any tunnel marked "connect at startup".
fn stop_helper() -> Result<(), String> {
    let endpoint = default_endpoint();
    let Ok(mut c) = connect(&endpoint) else {
        return Ok(());
    };
    if !matches!(
        c.request(&Request::Info),
        Ok(Response::Info {
            mode: ServiceMode::Helper,
            ..
        })
    ) {
        return Ok(());
    }
    info!("stopping the on-demand helper");
    let _ = c.request(&Request::Shutdown);
    drop(c);
    let deadline = Instant::now() + Duration::from_secs(15);
    while connect(&endpoint).is_ok() {
        if Instant::now() > deadline {
            return Err("the running helper did not stop".into());
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    Ok(())
}

/// `owner` (Windows): the only user, besides administrators, who may use the service; `None`
/// keeps what an earlier registration said, or lets every interactive user in.
pub fn install(owner: Option<Owner>) -> Result<(), String> {
    let exe = exe()?;
    // Before stopping the helper, which would take its tunnel down for nothing.
    sys::check(&exe)?;
    stop_helper()?;
    #[cfg(windows)]
    sys::install(&exe, owner)?;
    #[cfg(unix)]
    {
        if owner.is_some() {
            return Err(format!(
                "{OWNER_OPTION} is only for a helper: the service lets a group in"
            ));
        }
        sys::install(&exe)?;
    }
    info!(path = %exe.display(), "service installed and started");
    Ok(())
}

pub fn uninstall() -> Result<(), String> {
    sys::uninstall()?;
    info!("service removed");
    Ok(())
}

/// Stops whatever serves the IPC endpoint: the installed service (which stays installed) and
/// a running helper. The Windows installer runs this before replacing the program files.
pub fn stop() -> Result<(), String> {
    sys::stop()?;
    stop_helper()
}

/// Starts `run --helper` in the background, detached from this process, so that turning the
/// service off doesn't leave the tray without one (and without a second elevation prompt).
pub fn spawn_helper(owner: Option<Owner>) -> Result<(), String> {
    let mut cmd = Command::new(exe()?);
    cmd.args(["run", "--helper"]);
    if let Some(user) = owner {
        cmd.args([OWNER_OPTION, &user.to_string()]);
    }
    cmd.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    #[cfg(unix)]
    std::os::unix::process::CommandExt::process_group(&mut cmd, 0);
    #[cfg(windows)]
    {
        const DETACHED_PROCESS: u32 = 0x0000_0008;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        std::os::windows::process::CommandExt::creation_flags(&mut cmd, DETACHED_PROCESS | CREATE_NO_WINDOW);
    }
    cmd.spawn()
        .map(drop)
        .map_err(|e| format!("could not start the helper: {e}"))
}

#[cfg(unix)]
fn run(program: &str, args: &[&str]) -> Result<(), String> {
    let out = Command::new(program)
        .args(args)
        .output()
        .map_err(|e| format!("{program}: {e}"))?;
    if out.status.success() {
        Ok(())
    } else {
        Err(format!(
            "{program} {}: {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stderr).trim()
        ))
    }
}

#[cfg(target_os = "linux")]
mod sys {
    use std::path::Path;

    use super::run;

    pub const UNIT: &str = "oxiwg.service";
    const UNIT_PATH: &str = "/etc/systemd/system/oxiwg.service";

    /// systemd refuses programs with these in their path, however they are written.
    pub fn check(exe: &Path) -> Result<(), String> {
        let bad = |c: char| c.is_control() || "\"'\\".contains(c);
        match exe.to_str() {
            Some(p) if !p.contains(bad) => Ok(()),
            _ => Err(format!(
                "systemd can't run a program from {}: move OxiWG to a folder without quotes or backslashes in its path",
                exe.display()
            )),
        }
    }

    pub fn unit(exe: &Path) -> String {
        format!(
            "[Unit]\n\
             Description=OxiWG WireGuard tunnel service\n\
             After=network-online.target\n\
             Wants=network-online.target\n\
             \n\
             [Service]\n\
             Type=simple\n\
             ExecStart=\"{}\" run\n\
             Restart=on-failure\n\
             RestartSec=2\n\
             \n\
             [Install]\n\
             WantedBy=multi-user.target\n",
            // `%` starts a systemd specifier.
            exe.display().to_string().replace('%', "%%")
        )
    }

    pub fn install(exe: &Path) -> Result<(), String> {
        std::fs::write(UNIT_PATH, unit(exe)).map_err(|e| format!("{UNIT_PATH}: {e}"))?;
        run("systemctl", &["daemon-reload"])?;
        run("systemctl", &["enable", "--now", UNIT])
    }

    pub fn stop() -> Result<(), String> {
        if Path::new(UNIT_PATH).exists() {
            run("systemctl", &["stop", UNIT])?;
        }
        Ok(())
    }

    pub fn uninstall() -> Result<(), String> {
        if Path::new(UNIT_PATH).exists() {
            // Stopping it brings the tunnel down cleanly.
            let _ = run("systemctl", &["disable", "--now", UNIT]);
            std::fs::remove_file(UNIT_PATH).map_err(|e| format!("{UNIT_PATH}: {e}"))?;
            run("systemctl", &["daemon-reload"])?;
        }
        Ok(())
    }
}

#[cfg(target_os = "macos")]
mod sys {
    use std::path::Path;

    use super::run;

    const LABEL: &str = "com.oxiwg.service";
    const PLIST: &str = "/Library/LaunchDaemons/com.oxiwg.service.plist";

    fn xml_escape(s: &str) -> String {
        s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;")
    }

    pub fn check(_exe: &Path) -> Result<(), String> {
        Ok(())
    }

    pub fn plist(exe: &Path) -> String {
        format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>{LABEL}</string>
    <key>ProgramArguments</key>
    <array>
        <string>{}</string>
        <string>run</string>
    </array>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <dict>
        <key>SuccessfulExit</key>
        <false/>
    </dict>
    <key>StandardErrorPath</key>
    <string>/var/log/oxiwg-service.log</string>
</dict>
</plist>
"#,
            xml_escape(&exe.to_string_lossy())
        )
    }

    pub fn install(exe: &Path) -> Result<(), String> {
        // Replace a previous registration, if any.
        let _ = run("launchctl", &["bootout", &format!("system/{LABEL}")]);
        std::fs::write(PLIST, plist(exe)).map_err(|e| format!("{PLIST}: {e}"))?;
        run("launchctl", &["bootstrap", "system", PLIST])
    }

    /// launchd would restart a stopped daemon (KeepAlive), so stopping unloads it; the plist
    /// stays and loads again at the next boot.
    pub fn stop() -> Result<(), String> {
        if Path::new(PLIST).exists() {
            let _ = run("launchctl", &["bootout", &format!("system/{LABEL}")]);
        }
        Ok(())
    }

    pub fn uninstall() -> Result<(), String> {
        if Path::new(PLIST).exists() {
            let _ = run("launchctl", &["bootout", &format!("system/{LABEL}")]);
            std::fs::remove_file(PLIST).map_err(|e| format!("{PLIST}: {e}"))?;
        }
        Ok(())
    }
}

#[cfg(windows)]
mod sys {
    pub use crate::winsvc::{check, install, stop, uninstall};
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    #[test]
    fn unit_runs_the_service() {
        let u = super::sys::unit(std::path::Path::new("/opt/OxiWG/oxiwg-service"));
        assert!(u.contains("ExecStart=\"/opt/OxiWG/oxiwg-service\" run\n"));
        assert!(u.contains("WantedBy=multi-user.target"));
    }

    #[test]
    fn unit_with_special_characters_in_the_path() {
        use super::sys::{check, unit};
        let path = std::path::Path::new("/opt/100% mine $x/oxiwg-service");
        assert!(check(path).is_ok());
        assert!(unit(path).contains("ExecStart=\"/opt/100%% mine $x/oxiwg-service\" run\n"));
        for bad in ["/opt/a\"b/x", "/opt/a'b/x", "/opt/a\\b/x", "/opt/a\nb/x"] {
            assert!(check(std::path::Path::new(bad)).is_err(), "{bad:?}");
        }
    }
}
