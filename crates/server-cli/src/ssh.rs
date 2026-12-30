//! Finds out where the SSH session comes from, to avoid cutting it by accident.

use std::fs;
use std::net::IpAddr;

/// Address of the SSH client this program runs under, if any. `sudo` drops `SSH_CONNECTION`, so
/// it is looked for in the parent processes.
pub fn client() -> Option<IpAddr> {
    let mut pid = std::process::id();
    // More than any real chain of shells; stops a loop if processes change meanwhile.
    for _ in 0..32 {
        if let Some(ip) = fs::read(format!("/proc/{pid}/environ"))
            .ok()
            .and_then(|e| from_environ(&e))
        {
            return Some(ip);
        }
        pid = parent(&fs::read_to_string(format!("/proc/{pid}/stat")).ok()?)?;
        if pid <= 1 {
            return None;
        }
    }
    None
}

fn from_environ(environ: &[u8]) -> Option<IpAddr> {
    let value = environ
        .split(|b| *b == 0)
        .find_map(|var| var.strip_prefix(b"SSH_CONNECTION="))?;
    std::str::from_utf8(value).ok()?.split(' ').next()?.parse().ok()
}

/// Parent's id in `/proc/<pid>/stat`: `pid (name) state ppid …`. The name may hold anything.
fn parent(stat: &str) -> Option<u32> {
    stat.rsplit_once(')')?.1.split_whitespace().nth(1)?.parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_proc() {
        let env = b"HOME=/root\0SSH_CONNECTION=10.8.0.2 5000 10.8.0.1 22\0";
        assert_eq!(from_environ(env), Some("10.8.0.2".parse().unwrap()));
        assert_eq!(from_environ(b"HOME=/root\0"), None);
        assert_eq!(parent("7 (a) b) S 42 7 7"), Some(42));
    }
}
