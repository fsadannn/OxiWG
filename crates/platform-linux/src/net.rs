//! Addresses, routes and DNS on Linux.
//!
//! First version using `ip` (iproute2) and `resolvectl` (systemd-resolved), like `wg-quick`.
//! It can move to netlink directly later without changing the interface.

use std::ffi::CStr;
use std::net::IpAddr;

use ipnet::IpNet;
use oxiwg_config::DnsSetting;
use oxiwg_platform::{Dns, PlatformError, Result, Route, Routes, SystemResolver};
use serde::Deserialize;

use crate::cmd::run;

/// Interface name from its index.
pub fn if_name(index: u64) -> Result<String> {
    let index = u32::try_from(index).map_err(|_| PlatformError::Other(format!("invalid index: {index}")))?;
    let mut buf = [0 as libc::c_char; libc::IFNAMSIZ];
    // SAFETY: buf has IFNAMSIZ bytes, as if_indextoname requires.
    let ptr = unsafe { libc::if_indextoname(index, buf.as_mut_ptr()) };
    if ptr.is_null() {
        return Err(std::io::Error::last_os_error().into());
    }
    // SAFETY: if_indextoname leaves a NUL-terminated C string in buf.
    Ok(unsafe { CStr::from_ptr(buf.as_ptr()) }
        .to_string_lossy()
        .into_owned())
}

pub fn if_index(name: &str) -> Result<u64> {
    let c = std::ffi::CString::new(name).map_err(|e| PlatformError::Other(e.to_string()))?;
    // SAFETY: c is a valid C string.
    match unsafe { libc::if_nametoindex(c.as_ptr()) } {
        0 => Err(std::io::Error::last_os_error().into()),
        i => Ok(u64::from(i)),
    }
}

fn family(net: &IpNet) -> &'static str {
    if matches!(net, IpNet::V4(_)) { "-4" } else { "-6" }
}

#[derive(Debug, Default)]
pub struct IpRoutes;

fn route_args(route: &Route) -> Result<Vec<String>> {
    let mut args = vec![route.destination.to_string()];
    if let Some(gw) = route.gateway {
        args.extend(["via".into(), gw.to_string()]);
    }
    args.extend(["dev".into(), if_name(route.interface_index)?]);
    if let Some(m) = route.metric {
        args.extend(["metric".into(), m.to_string()]);
    }
    Ok(args)
}

fn ip(fam: &str, object: &str, verb: &str, rest: &[String]) -> Result<String> {
    let mut args = vec![fam, object, verb];
    args.extend(rest.iter().map(String::as_str));
    run("ip", &args)
}

#[derive(Deserialize)]
struct RouteGet {
    gateway: Option<IpAddr>,
    dev: String,
}

impl Routes for IpRoutes {
    fn set_addresses(&mut self, interface_index: u64, addresses: &[IpNet]) -> Result<()> {
        let dev = if_name(interface_index)?;
        run("ip", &["address", "flush", "dev", &dev])?;
        for a in addresses {
            ip(
                family(a),
                "address",
                "add",
                &[a.to_string(), "dev".into(), dev.clone()],
            )?;
        }
        Ok(())
    }

    fn add(&mut self, route: &Route) -> Result<()> {
        // `replace` instead of `add`: if the same route already exists (e.g. the endpoint's), it's not an error.
        ip(
            family(&route.destination),
            "route",
            "replace",
            &route_args(route)?,
        )
        .map(drop)
    }

    fn remove(&mut self, route: &Route) -> Result<()> {
        match ip(family(&route.destination), "route", "del", &route_args(route)?) {
            // The interface is gone or the route was already deleted: nothing to do.
            Err(PlatformError::Other(m))
                if m.contains("No such process") || m.contains("Cannot find device") =>
            {
                Ok(())
            }
            r => r.map(drop),
        }
    }

    fn physical_route_to(&self, dest: IpAddr) -> Result<Route> {
        let fam = if dest.is_ipv4() { "-4" } else { "-6" };
        let out = match run("ip", &[fam, "-j", "route", "get", &dest.to_string()]) {
            Err(PlatformError::Other(m)) if m.contains("Network is unreachable") => {
                return Err(PlatformError::NoNetwork);
            }
            r => r?,
        };
        let got: Vec<RouteGet> = serde_json::from_str(&out)
            .map_err(|e| PlatformError::Other(format!("`ip route get` output: {e}")))?;
        let got = got
            .into_iter()
            .next()
            .ok_or_else(|| PlatformError::Other(format!("no route to {dest}")))?;
        Ok(Route {
            destination: dest.into(),
            gateway: got.gateway,
            interface_index: if_index(&got.dev)?,
            metric: None,
        })
    }
}

pub struct IcmpProbe;

impl oxiwg_platform::PathProbe for IcmpProbe {
    fn link_mtu(&self, interface: u64, _: bool) -> Option<u32> {
        let path = format!("/sys/class/net/{}/mtu", if_name(interface).ok()?);
        std::fs::read_to_string(path).ok()?.trim().parse().ok()
    }

    fn echo(&self, target: IpAddr, size: u16, timeout: std::time::Duration) -> Result<std::time::Duration> {
        oxiwg_platform::unix_sized_ping(target, size, timeout)
    }
}

/// Per-interface DNS with systemd-resolved.
#[derive(Debug, Default)]
pub struct ResolvedDns {
    applied_to: Option<String>,
}

impl Dns for ResolvedDns {
    fn apply(&mut self, interface_index: u64, dns: &DnsSetting) -> Result<()> {
        let dev = if_name(interface_index)?;
        let servers: Vec<String> = dns.servers.iter().map(ToString::to_string).collect();
        let mut args = vec!["dns", dev.as_str()];
        args.extend(servers.iter().map(String::as_str));
        run("resolvectl", &args)?;
        // `~.` sends all queries to this link, as wg-quick does.
        let mut args = vec!["domain", dev.as_str(), "~."];
        args.extend(dns.search_domains.iter().map(String::as_str));
        run("resolvectl", &args)?;
        run("resolvectl", &["default-route", &dev, "true"])?;
        self.applied_to = Some(dev);
        Ok(())
    }

    fn restore(&mut self) -> Result<()> {
        if let Some(dev) = self.applied_to.take() {
            match run("resolvectl", &["revert", &dev]) {
                // If the interface is already gone, resolved has already forgotten its DNS.
                Err(PlatformError::Other(m)) if m.contains("not found") || m.contains("No such") => {}
                r => r.map(drop)?,
            }
        }
        Ok(())
    }
}

/// One server as resolved prints it: `192.168.1.1`, `fe80::1%eth0`, `1.1.1.1#cloudflare-dns.com`
/// or `[2606:4700::1111]:853`.
fn resolver_address(word: &str) -> Option<IpAddr> {
    let word = word.split('#').next()?;
    let word = word.split('%').next()?;
    if let Some(rest) = word.strip_prefix('[') {
        return rest.split(']').next()?.parse().ok();
    }
    word.parse()
        .ok()
        .or_else(|| word.rsplit_once(':').and_then(|(ip, _port)| ip.parse().ok()))
}

/// `resolvectl dns` output: `Global: 1.1.1.1` and `Link 2 (eth0): 192.168.1.1 fe80::1%eth0`.
fn parse_resolvectl(out: &str) -> Vec<SystemResolver> {
    let mut found = Vec::new();
    for line in out.lines() {
        let Some((head, servers)) = line.split_once(": ") else {
            continue;
        };
        let interface = head
            .split_once('(')
            .and_then(|(_, rest)| rest.strip_suffix(')'))
            .map(str::to_owned);
        for address in servers.split_whitespace().filter_map(resolver_address) {
            let r = SystemResolver {
                address,
                interface: interface.clone(),
            };
            if !found.contains(&r) {
                found.push(r);
            }
        }
    }
    found
}

/// `nameserver` lines of a resolv.conf.
fn parse_resolv_conf(text: &str) -> Vec<SystemResolver> {
    text.lines()
        .filter_map(|l| l.trim().strip_prefix("nameserver"))
        .filter_map(|rest| resolver_address(rest.trim()))
        .map(|address| SystemResolver {
            address,
            interface: None,
        })
        .collect()
}

/// systemd-resolved's servers when it runs; otherwise `/etc/resolv.conf`.
pub fn system_resolvers() -> Result<Vec<SystemResolver>> {
    if let Ok(out) = run("resolvectl", &["dns"]) {
        let found = parse_resolvectl(&out);
        if !found.is_empty() {
            return Ok(found);
        }
    }
    let text = std::fs::read_to_string("/etc/resolv.conf")?;
    Ok(parse_resolv_conf(&text))
}

#[derive(Deserialize)]
struct RouteRow {
    #[serde(rename = "type")]
    kind: Option<String>,
    dst: String,
    gateway: Option<String>,
    dev: Option<String>,
    metric: Option<u32>,
    table: Option<String>,
}

/// `dst` as `ip -j` prints it: "default", a prefix, or a bare host address.
fn destination(dst: &str, v6: bool) -> String {
    match dst {
        "default" if v6 => "::/0".into(),
        "default" => "0.0.0.0/0".into(),
        d if d.contains('/') => d.into(),
        d if v6 => format!("{d}/128"),
        d => format!("{d}/32"),
    }
}

fn parse_routes(json: &str, v6: bool) -> Result<Vec<oxiwg_platform::RouteEntry>> {
    let rows: Vec<RouteRow> =
        serde_json::from_str(json).map_err(|e| PlatformError::Other(format!("`ip route` output: {e}")))?;
    Ok(rows
        .into_iter()
        // The kernel's own local/broadcast table entries are noise for this view.
        .filter(|r| r.table.as_deref() != Some("local"))
        .filter(|r| {
            !matches!(
                r.kind.as_deref(),
                Some("local" | "broadcast" | "multicast" | "anycast")
            )
        })
        .map(|r| oxiwg_platform::RouteEntry {
            destination: destination(&r.dst, v6),
            gateway: r.gateway,
            interface: r.dev.unwrap_or_default(),
            metric: r.metric,
            table: Some(r.table.unwrap_or_else(|| "main".into())),
        })
        .collect())
}

/// IPv4 and IPv6 routes of every table but `local`.
pub fn route_table() -> Result<Vec<oxiwg_platform::RouteEntry>> {
    let mut all = parse_routes(&run("ip", &["-j", "-4", "route", "show", "table", "all"])?, false)?;
    // A host without IPv6 fails here; the IPv4 table is still worth showing.
    if let Ok(v6) = run("ip", &["-j", "-6", "route", "show", "table", "all"]) {
        all.extend(parse_routes(&v6, true)?);
    }
    Ok(all)
}

#[cfg(test)]
mod route_table_tests {
    use super::*;

    #[test]
    fn parses_ip_json() {
        let json = r#"[{"dst":"default","gateway":"192.0.2.1","dev":"eth0","flags":[]},
            {"dst":"10.0.0.0/24","dev":"oxiwg0","metric":5,"table":"51820","flags":[]},
            {"dst":"203.0.113.7","gateway":"192.0.2.1","dev":"eth0","flags":[]},
            {"type":"local","dst":"127.0.0.1","dev":"lo","table":"local","flags":[]}]"#;
        let r = parse_routes(json, false).unwrap();
        assert_eq!(r.len(), 3);
        assert_eq!(r[0].destination, "0.0.0.0/0");
        assert_eq!(r[0].table.as_deref(), Some("main"));
        assert_eq!(r[1].metric, Some(5));
        assert_eq!(r[2].destination, "203.0.113.7/32");
    }
}

#[cfg(test)]
mod resolver_tests {
    use super::*;

    #[test]
    fn parses_resolvectl() {
        let out = "Global: 1.1.1.1#cloudflare-dns.com\n\
                   Link 2 (eth0): 192.168.1.1 fe80::1%eth0\n\
                   Link 5 (oxiwg0): 10.0.0.1 [2606:4700::1111]:853\n\
                   Link 7 (docker0):\n";
        let r = parse_resolvectl(out);
        let got: Vec<(String, Option<&str>)> = r
            .iter()
            .map(|r| (r.address.to_string(), r.interface.as_deref()))
            .collect();
        assert_eq!(
            got,
            [
                ("1.1.1.1".into(), None),
                ("192.168.1.1".into(), Some("eth0")),
                ("fe80::1".into(), Some("eth0")),
                ("10.0.0.1".into(), Some("oxiwg0")),
                ("2606:4700::1111".into(), Some("oxiwg0")),
            ]
        );
    }

    #[test]
    fn parses_resolv_conf() {
        let r = parse_resolv_conf("# generated\nnameserver 127.0.0.53\noptions edns0\nnameserver ::1\n");
        assert_eq!(r.len(), 2);
        assert_eq!(r[0].address.to_string(), "127.0.0.53");
        assert_eq!(r[1].interface, None);
    }
}
