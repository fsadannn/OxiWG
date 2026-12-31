//! The running interface, through `wg` and `ip` from wireguard-tools and iproute2.

use std::fmt;
use std::io::Write as _;
use std::process::{Command, Stdio};
use std::time::{Duration, SystemTime};

use ipnet::IpNet;
use oxiwg_config::Key;

use crate::error::{Error, Result};
use crate::{firewall, watcher};

/// A peer as the running interface has it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LivePeer {
    pub public_key: Key,
    pub allowed_ips: Vec<IpNet>,
    /// Address it last connected from.
    pub endpoint: Option<String>,
    pub last_handshake: Option<SystemTime>,
    /// Bytes the server got from the device and sent to it since the interface came up.
    pub received: u64,
    pub sent: u64,
}

/// What `wg set` needs to know about a peer.
#[derive(Clone, PartialEq, Eq)]
pub struct PeerSpec {
    pub public_key: Key,
    pub preshared_key: Option<Key>,
    pub allowed_ips: Vec<IpNet>,
    pub endpoint: Option<String>,
    pub keepalive: Option<String>,
}

impl fmt::Debug for PeerSpec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PeerSpec")
            .field("public_key", &self.public_key)
            .field("allowed_ips", &self.allowed_ips)
            .finish_non_exhaustive()
    }
}

/// One change to the running interface. None of them touches other peers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Step {
    RemovePeer(Key),
    SetPeer(PeerSpec),
    AddRoute(IpNet),
    RemoveRoute(IpNet),
}

impl fmt::Display for Step {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Step::RemovePeer(key) => write!(f, "disconnect {key}"),
            Step::SetPeer(p) => write!(f, "let in {} with {}", p.public_key, join(&p.allowed_ips)),
            Step::AddRoute(net) => write!(f, "route to {net}, if it is missing"),
            Step::RemoveRoute(net) => write!(f, "remove the route to {net}, if there is one"),
        }
    }
}

fn join(nets: &[IpNet]) -> String {
    nets.iter().map(ToString::to_string).collect::<Vec<_>>().join(",")
}

/// The running side of the server. A trait so that tests don't need a WireGuard interface.
pub trait Live: fmt::Debug {
    /// `None` if the interface is down.
    fn peers(&self, interface: &str) -> Result<Option<Vec<LivePeer>>>;
    /// The interface's public key.
    fn public_key(&self, interface: &str) -> Result<Option<Key>>;
    /// Something that changes each time the interface starts, or empty if it can't be told.
    fn run(&self, interface: &str) -> String;
    /// `table` is `Table` from the `.conf`.
    fn apply(&self, interface: &str, table: Option<&str>, step: &Step) -> Result<()>;
    /// Whether `oxiwg-server watch` is running for this interface.
    fn is_watching(&self, interface: &str) -> bool;
    fn watch(&self, interface: &str, on: bool) -> Result<()>;
    /// Whether the firewall has the rules with this mark.
    fn has_rules(&self, interface: &str, mark: &str) -> bool;
    /// Puts these rules in place of the ones it had from this tool; `None` leaves none.
    fn set_rules(&self, interface: &str, rules: Option<&str>) -> Result<()>;
}

/// The real thing. Needs root.
#[derive(Debug, Default)]
pub struct WgTools;

pub(crate) fn run(program: &str, args: &[&str], stdin: Option<&str>) -> Result<String> {
    let name = || format!("{program} {}", args.first().copied().unwrap_or_default());
    let fail = |message: String| Error::Command {
        command: name(),
        message,
    };
    let mut child = Command::new(program)
        .args(args)
        .env("LC_ALL", "C")
        .stdin(if stdin.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| match e.kind() {
            std::io::ErrorKind::NotFound => fail(format!("`{program}` is not installed")),
            _ => fail(e.to_string()),
        })?;
    if let (Some(text), Some(mut pipe)) = (stdin, child.stdin.take()) {
        // If the command ends without reading, its own error says more than a broken pipe.
        let _ = pipe.write_all(text.as_bytes());
    }
    let out = child.wait_with_output().map_err(|e| fail(e.to_string()))?;
    if !out.status.success() {
        let message = String::from_utf8_lossy(&out.stderr).trim().to_owned();
        return Err(fail(if message.is_empty() {
            out.status.to_string()
        } else {
            message
        }));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

fn parse_peer(line: &str) -> Option<LivePeer> {
    // public key, preshared key, endpoint, allowed ips, latest handshake, rx, tx, keepalive
    let f: Vec<&str> = line.split('\t').collect();
    let [key, _psk, endpoint, allowed, handshake, rx, tx, ..] = f[..] else {
        return None;
    };
    Some(LivePeer {
        public_key: key.parse().ok()?,
        allowed_ips: allowed.split(',').filter_map(|n| n.parse().ok()).collect(),
        endpoint: (endpoint != "(none)").then(|| endpoint.to_owned()),
        last_handshake: match handshake.parse().ok()? {
            0 => None,
            secs => Some(SystemTime::UNIX_EPOCH + Duration::from_secs(secs)),
        },
        received: rx.parse().ok()?,
        sent: tx.parse().ok()?,
    })
}

impl WgTools {
    fn is_up(interface: &str) -> Result<bool> {
        Ok(run("wg", &["show", "interfaces"], None)?
            .split_whitespace()
            .any(|i| i == interface))
    }
}

/// `-4` or `-6`, for `ip`.
fn family(net: &IpNet) -> &'static str {
    match net {
        IpNet::V4(_) => "-4",
        IpNet::V6(_) => "-6",
    }
}

/// Same rules as `wg-quick`: `Table = off` means no routes, a number means that table, and
/// otherwise a route is only needed if the interface's own network doesn't cover it.
fn change_route(interface: &str, table: Option<&str>, net: &IpNet, add: bool) -> Result<()> {
    let (family, dest) = (family(net), net.to_string());
    let table = match table {
        Some("off") => return Ok(()),
        Some("auto") | None => None,
        Some(t) => Some(t),
    };
    let in_table = table.map(|t| ["table", t]);
    let in_table = in_table.as_ref().map_or(&[][..], |t| &t[..]);
    let look = if add && table.is_none() { "match" } else { "exact" };
    let args = [
        &[family, "route", "show", "dev", interface],
        in_table,
        &[look, &dest],
    ]
    .concat();
    // `ip` fails if the table doesn't exist yet, which means there is no such route.
    let found = run("ip", &args, None).unwrap_or_default();
    let present = !found.trim().is_empty();
    // The kernel's own route for the interface's address is not ours to remove.
    let ours = present && !found.contains("proto kernel");
    if (add && present) || (!add && !ours) {
        return Ok(());
    }
    let verb = if add { "add" } else { "del" };
    let args = [&[family, "route", verb, &dest, "dev", interface], in_table].concat();
    run("ip", &args, None).map(drop)
}

impl Live for WgTools {
    fn peers(&self, interface: &str) -> Result<Option<Vec<LivePeer>>> {
        if !Self::is_up(interface)? {
            return Ok(None);
        }
        let dump = run("wg", &["show", interface, "dump"], None)?;
        // The first line is the interface.
        Ok(Some(dump.lines().skip(1).filter_map(parse_peer).collect()))
    }

    fn public_key(&self, interface: &str) -> Result<Option<Key>> {
        if !Self::is_up(interface)? {
            return Ok(None);
        }
        Ok(run("wg", &["show", interface, "public-key"], None)?
            .trim()
            .parse()
            .ok())
    }

    fn run(&self, interface: &str) -> String {
        // The number of an interface isn't used again until the system restarts.
        let read = |path: &str| std::fs::read_to_string(path).unwrap_or_default();
        let boot = read("/proc/sys/kernel/random/boot_id");
        let index = read(&format!("/sys/class/net/{interface}/ifindex"));
        format!("{} {}", boot.trim(), index.trim())
    }

    fn apply(&self, interface: &str, table: Option<&str>, step: &Step) -> Result<()> {
        match step {
            Step::RemovePeer(key) => {
                let args = ["set", interface, "peer", &key.to_string(), "remove"];
                run("wg", &args, None).map(drop)
            }
            Step::SetPeer(p) => {
                let (key, ips) = (p.public_key.to_string(), join(&p.allowed_ips));
                let psk = p.preshared_key.map(|k| k.to_string());
                let psk_file = if psk.is_some() { "/dev/stdin" } else { "/dev/null" };
                let mut args = vec!["set", interface, "peer", &key, "preshared-key", psk_file];
                if let Some(e) = &p.endpoint {
                    args.extend(["endpoint", e]);
                }
                args.extend(["persistent-keepalive", p.keepalive.as_deref().unwrap_or("off")]);
                args.extend(["allowed-ips", &ips]);
                run("wg", &args, psk.as_deref()).map(drop)
            }
            Step::AddRoute(net) => change_route(interface, table, net, true),
            Step::RemoveRoute(net) => change_route(interface, table, net, false),
        }
    }

    fn is_watching(&self, interface: &str) -> bool {
        watcher::is_on(interface)
    }

    fn has_rules(&self, interface: &str, mark: &str) -> bool {
        firewall::has(interface, mark)
    }

    fn set_rules(&self, interface: &str, rules: Option<&str>) -> Result<()> {
        match rules {
            Some(rules) => firewall::set(rules),
            None => firewall::clear(interface),
        }
    }

    fn watch(&self, interface: &str, on: bool) -> Result<()> {
        if on {
            watcher::start(interface)
        } else {
            watcher::stop(interface)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_a_dump() {
        let key = "HIgo9xNzJMWLKASShiTqIybxZ0U3wGLiUeJ1PKf8ykw=";
        let p = parse_peer(&format!(
            "{key}\t(none)\t203.0.113.9:4000\t10.8.0.2/32,fd00::2/128\t1700000000\t10\t20\toff"
        ))
        .unwrap();
        assert_eq!(p.allowed_ips.len(), 2);
        assert_eq!((p.received, p.sent), (10, 20));
        let p = parse_peer(&format!("{key}\t(none)\t(none)\t(none)\t0\t0\t0\toff")).unwrap();
        assert!(p.endpoint.is_none() && p.last_handshake.is_none() && p.allowed_ips.is_empty());
    }

    #[test]
    fn debug_hides_the_preshared_key() {
        let psk = Key([7; 32]);
        let spec = PeerSpec {
            public_key: Key([1; 32]),
            preshared_key: Some(psk),
            allowed_ips: vec![],
            endpoint: None,
            keepalive: None,
        };
        let step = Step::SetPeer(spec);
        assert!(!format!("{step:?} {step}").contains(&psk.to_string()));
    }
}
