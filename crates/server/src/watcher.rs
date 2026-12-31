//! A systemd service that runs `oxiwg-server finish-rotations --wait`. It only exists while a
//! device has new keys that it hasn't used yet: nothing else of this tool runs on its own.

use std::path::Path;

use crate::error::{Error, Result};
use crate::live::run;
use crate::store;

const NAME: &str = "oxiwg-server-rotations@";

fn unit(interface: &str) -> String {
    format!("{NAME}{interface}.service")
}

pub(crate) fn is_on(interface: &str) -> bool {
    run("systemctl", &["is-active", "--quiet", &unit(interface)], None).is_ok()
}

fn service(program: &str) -> String {
    format!(
        "# Written by oxiwg-server, and only enabled while a device waits to connect with new keys.\n\
         [Unit]\n\
         Description=Give devices of %i their address when they connect with new keys\n\
         After=wg-quick@%i.service\n\
         \n\
         [Service]\n\
         ExecStart={program} --interface %i finish-rotations --wait\n\
         Restart=on-failure\n\
         RestartSec=10\n\
         NoNewPrivileges=yes\n\
         \n\
         [Install]\n\
         WantedBy=multi-user.target\n"
    )
}

pub(crate) fn start(interface: &str) -> Result<()> {
    if !Path::new("/run/systemd/system").is_dir() {
        return Err(Error::refused("this system doesn't use systemd"));
    }
    let program = std::env::current_exe().map_err(Error::file(Path::new("/proc/self/exe")))?;
    let plain = |c: char| c.is_ascii_alphanumeric() || "/._-+".contains(c);
    let program = program.to_str().filter(|p| p.chars().all(plain));
    let program = program.ok_or_else(|| Error::refused("the program is in a folder with an unusual name"))?;
    let path = Path::new("/etc/systemd/system").join(unit(""));
    store::write_public(&path, &service(program))?;
    run("systemctl", &["daemon-reload"], None)?;
    run("systemctl", &["enable", &unit(interface)], None)?;
    // Not `start`: one that is about to end would count as started.
    run("systemctl", &["restart", &unit(interface)], None).map(drop)
}

/// It is the service itself who calls this, and then ends: stopping it here would kill it.
pub(crate) fn stop(interface: &str) -> Result<()> {
    run("systemctl", &["disable", &unit(interface)], None).map(drop)
}
