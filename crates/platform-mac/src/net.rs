//! Addresses, routes and DNS on macOS with `ifconfig`, `route` and `networksetup`, like `wg-quick`.

use std::ffi::CStr;
use std::net::IpAddr;

use ipnet::IpNet;
use oxiwg_config::DnsSetting;
use oxiwg_platform::{Dns, PlatformError, Result, Route, Routes};
use tracing::warn;

use crate::cmd::run;

pub(crate) fn if_name(index: u64) -> Result<String> {
    let index = u32::try_from(index).map_err(|_| PlatformError::Other(format!("invalid index: {index}")))?;
    let mut buf = [0 as libc::c_char; libc::IFNAMSIZ];
    // SAFETY: buf has IFNAMSIZ bytes.
    let ptr = unsafe { libc::if_indextoname(index, buf.as_mut_ptr()) };
    if ptr.is_null() {
        return Err(std::io::Error::last_os_error().into());
    }
    // SAFETY: NUL-terminated C string in buf.
    Ok(unsafe { CStr::from_ptr(buf.as_ptr()) }
        .to_string_lossy()
        .into_owned())
}

fn if_index(name: &str) -> Result<u64> {
    let c = std::ffi::CString::new(name).map_err(|e| PlatformError::Other(e.to_string()))?;
    // SAFETY: valid C string.
    match unsafe { libc::if_nametoindex(c.as_ptr()) } {
        0 => Err(std::io::Error::last_os_error().into()),
        i => Ok(u64::from(i)),
    }
}

fn fam(net: &IpNet) -> &'static str {
    if matches!(net, IpNet::V4(_)) {
        "-inet"
    } else {
        "-inet6"
    }
}

#[derive(Debug, Default)]
pub struct RouteCmd;

fn route_args(route: &Route) -> Result<Vec<String>> {
    let mut args = vec![
        "-q".into(),
        "-n".into(),
        fam(&route.destination).into(),
        route.destination.to_string(),
    ];
    match route.gateway {
        Some(gw) => args.push(gw.to_string()),
        None => args.extend(["-interface".into(), if_name(route.interface_index)?]),
    }
    Ok(args)
}

pub struct IcmpProbe;

impl oxiwg_platform::PathProbe for IcmpProbe {
    fn link_mtu(&self, interface: u64, _: bool) -> Option<u32> {
        // First line: "en0: flags=8863<UP,…> mtu 1500".
        let out = run("ifconfig", &[&if_name(interface).ok()?]).ok()?;
        let mut words = out.lines().next()?.split_whitespace();
        words.find(|w| *w == "mtu")?;
        words.next()?.parse().ok()
    }

    fn echo(&self, target: IpAddr, size: u16, timeout: std::time::Duration) -> Result<std::time::Duration> {
        oxiwg_platform::unix_sized_ping(target, size, timeout)
    }
}

impl Routes for RouteCmd {
    fn set_addresses(&mut self, interface: u64, addresses: &[IpNet]) -> Result<()> {
        let dev = if_name(interface)?;
        for a in addresses {
            match a {
                // utun is point-to-point: same local and remote address, with its netmask.
                IpNet::V4(n) => run(
                    "ifconfig",
                    &[
                        &dev,
                        "inet",
                        &n.addr().to_string(),
                        &n.addr().to_string(),
                        "netmask",
                        &n.netmask().to_string(),
                        "alias",
                    ],
                )?,
                IpNet::V6(n) => run(
                    "ifconfig",
                    &[
                        &dev,
                        "inet6",
                        &n.addr().to_string(),
                        "prefixlen",
                        &n.prefix_len().to_string(),
                        "alias",
                    ],
                )?,
            };
        }
        Ok(())
    }

    fn add(&mut self, route: &Route) -> Result<()> {
        let mut args = vec!["add".to_owned()];
        args.extend(route_args(route)?);
        match run("route", &args.iter().map(String::as_str).collect::<Vec<_>>()) {
            Err(PlatformError::Other(m)) if m.contains("File exists") => Ok(()),
            r => r.map(drop),
        }
    }

    fn remove(&mut self, route: &Route) -> Result<()> {
        let mut args = vec!["delete".to_owned()];
        args.extend(match route_args(route) {
            Ok(a) => a,
            Err(_) => return Ok(()), // the interface is gone, and so are its routes
        });
        match run("route", &args.iter().map(String::as_str).collect::<Vec<_>>()) {
            Err(PlatformError::Other(m)) if m.contains("not in table") => Ok(()),
            r => r.map(drop),
        }
    }

    fn physical_route_to(&self, dest: IpAddr) -> Result<Route> {
        let family = if dest.is_ipv4() { "-inet" } else { "-inet6" };
        let out = match run("route", &["-n", "get", family, &dest.to_string()]) {
            Err(PlatformError::Other(m)) if m.contains("not in table") => {
                return Err(PlatformError::NoNetwork);
            }
            r => r?,
        };
        let field = |key: &str| {
            out.lines()
                .find_map(|l| l.trim().strip_prefix(key).map(|v| v.trim().to_owned()))
        };
        let dev = field("interface:").ok_or_else(|| PlatformError::Other(format!("no route to {dest}")))?;
        let gateway = field("gateway:").and_then(|g| g.split('%').next().and_then(|g| g.parse().ok()));
        Ok(Route {
            destination: dest.into(),
            gateway,
            interface_index: if_index(&dev)?,
            metric: None,
        })
    }
}

/// DNS for every network service via `networksetup`; previous values are saved to restore them.
#[derive(Debug, Default)]
pub struct NetworkSetupDns {
    saved: Vec<Saved>,
}

fn services() -> Result<Vec<String>> {
    let out = run("networksetup", &["-listallnetworkservices"])?;
    // The first line is a notice; lines starting with '*' are disabled services.
    Ok(out
        .lines()
        .skip(1)
        .filter(|l| !l.is_empty() && !l.starts_with('*'))
        .map(str::to_owned)
        .collect())
}

fn current(flag: &str, service: &str) -> Vec<String> {
    match run("networksetup", &[flag, service]) {
        // "There aren't any …" means nothing was set by hand.
        Ok(out) if !out.contains("aren't any") => out
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .map(str::to_owned)
            .collect(),
        _ => Vec::new(),
    }
}

fn set(flag: &str, service: &str, values: &[String]) -> Result<()> {
    let mut args = vec![flag, service];
    if values.is_empty() {
        args.push("Empty");
    } else {
        args.extend(values.iter().map(String::as_str));
    }
    run("networksetup", &args).map(drop)
}

/// The DNS values to put back are also written here, so that a service that crashed with
/// a tunnel up can restore them on its next start.
const DNS_BACKUP: &str = "/Library/Application Support/OxiWG/dns-backup.txt";

type Saved = (String, Vec<String>, Vec<String>);

/// One line per network service: `service<TAB>servers<TAB>domains`, lists comma-separated.
fn encode(saved: &[Saved]) -> String {
    saved
        .iter()
        .map(|(s, d, n)| format!("{s}\t{}\t{}\n", d.join(","), n.join(",")))
        .collect()
}

fn decode(text: &str) -> Vec<Saved> {
    let list = |s: &str| {
        s.split(',')
            .filter(|v| !v.is_empty())
            .map(str::to_owned)
            .collect()
    };
    text.lines()
        .filter_map(|l| {
            let mut f = l.split('\t');
            Some((f.next()?.to_owned(), list(f.next()?), list(f.next()?)))
        })
        .collect()
}

fn restore_all(saved: impl IntoIterator<Item = Saved>) {
    for (service, servers, domains) in saved {
        if let Err(e) = set("-setdnsservers", &service, &servers)
            .and_then(|()| set("-setsearchdomains", &service, &domains))
        {
            warn!(%service, error = %e, "could not restore DNS");
        }
    }
}

/// Restores DNS settings left behind by a service that didn't shut down cleanly.
pub(crate) fn restore_stale_dns() {
    if let Ok(text) = std::fs::read_to_string(DNS_BACKUP) {
        tracing::info!("restoring DNS settings left by a previous run");
        restore_all(decode(&text));
        let _ = std::fs::remove_file(DNS_BACKUP);
    }
}

impl Dns for NetworkSetupDns {
    fn apply(&mut self, _interface: u64, dns: &DnsSetting) -> Result<()> {
        let servers: Vec<String> = dns.servers.iter().map(ToString::to_string).collect();
        for service in services()? {
            let old = (
                current("-getdnsservers", &service),
                current("-getsearchdomains", &service),
            );
            set("-setdnsservers", &service, &servers)?;
            set("-setsearchdomains", &service, &dns.search_domains)?;
            self.saved.push((service, old.0, old.1));
            // Keep the backup in step with every change, so a crash midway still restores it.
            let backup = std::path::Path::new(DNS_BACKUP);
            if let Some(dir) = backup.parent() {
                let _ = std::fs::create_dir_all(dir);
            }
            if let Err(e) = std::fs::write(backup, encode(&self.saved)) {
                warn!(error = %e, "could not save the DNS backup");
            }
        }
        Ok(())
    }

    fn restore(&mut self) -> Result<()> {
        restore_all(self.saved.drain(..));
        let _ = std::fs::remove_file(DNS_BACKUP);
        Ok(())
    }
}

#[cfg(test)]
mod dns_backup_tests {
    use super::*;

    #[test]
    fn backup_round_trip() {
        let saved = vec![
            (
                "Wi-Fi".to_owned(),
                vec!["1.1.1.1".to_owned(), "8.8.8.8".to_owned()],
                vec![],
            ),
            (
                "USB 10/100 LAN".to_owned(),
                vec![],
                vec!["corp.example".to_owned()],
            ),
        ];
        assert_eq!(decode(&encode(&saved)), saved);
    }
}
