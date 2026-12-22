//! `oxiwg`: manages tunnels through the OxiWG service. Runs without privileges; the service
//! does the privileged work.

use std::path::Path;
use std::process::ExitCode;
use std::time::SystemTime;

use oxiwg_ipc::transport::{Connection, connect, default_endpoint};
use oxiwg_ipc::{Hop, HopResult, Request, Response, TunnelSettings, TunnelState, TunnelStatus};
use oxiwg_platform::Engine;

const USAGE: &str = "usage:
  oxiwg status
  oxiwg import <file.conf> [name]
  oxiwg remove <name>
  oxiwg connect <name>
  oxiwg disconnect
  oxiwg set <name> [--engine auto|kernel|userspace|tap] [--kill-switch on|off]
                   [--dns-protection on|off] [--reconnect on|off] [--auto-connect on|off]
                   [--allow-lan on|off] [--latency-target <host>|auto]
                   [--measure-latency on|off]
                   [--allow-if <index>]... [--clear-allow-if]
  oxiwg engines
  oxiwg interfaces          network adapters and their index, for --allow-if
  oxiwg history             past connections, newest first
  oxiwg routes              the system's routing table
  oxiwg dnsleak [--local]   DNS leak test: where the system's DNS servers are reached, then
                            (unless --local) an online test through bash.ws
  oxiwg diag [file]         diagnostics report (service log, routes, DNS, firewall) for bug
                            reports; holds no keys. Prints it, or writes it to <file>
  oxiwg crashes             crash reports the service saved (they stay on this computer)

The service endpoint can be changed with OXIWG_SOCKET.";

fn print_dns_leak(check: &oxiwg_dnsleak::DnsCheck, online: bool) {
    use oxiwg_dnsleak::ResolverPath;
    match &check.tunnel {
        Some(t) => println!(
            "tunnel: {t} ({}), DNS {}{}{}",
            check.tunnel_interface.as_deref().unwrap_or("?"),
            if check.tunnel_dns.is_empty() {
                "none".into()
            } else {
                check.tunnel_dns.join(", ")
            },
            if check.dns_protected {
                ", DNS protection on"
            } else {
                ""
            },
            if check.kill_switch { ", kill switch on" } else { "" },
        ),
        None => println!("tunnel: none"),
    }
    println!("\nsystem DNS servers:");
    for r in &check.resolvers {
        let path = match r.path {
            ResolverPath::Tunnel => "through the tunnel",
            ResolverPath::Local => "local resolver",
            ResolverPath::Blocked => "outside the tunnel, blocked by the firewall",
            ResolverPath::Allowed => "outside the tunnel, allowed adapter",
            ResolverPath::Outside => "outside the tunnel",
            ResolverPath::Unreachable => "no route",
        };
        println!(
            "  {:<40} {:<20} {path}",
            r.address,
            r.interface.as_deref().unwrap_or("-")
        );
    }
    let result = if online {
        println!("\nonline test (bash.ws)...");
        match oxiwg_dnsleak::run_online(&oxiwg_dnsleak::OnlineTest::default()) {
            Ok(r) => {
                let show = |a: &oxiwg_dnsleak::SeenAddress| {
                    let extra: Vec<&str> = [a.asn.as_deref(), a.country.as_deref()]
                        .into_iter()
                        .flatten()
                        .collect();
                    format!("  {:<40} {}", a.ip, extra.join(", "))
                };
                println!("public address:");
                r.public.iter().for_each(|a| println!("{}", show(a)));
                println!("resolvers seen by the test server:");
                r.resolvers.iter().for_each(|a| println!("{}", show(a)));
                Some(r)
            }
            Err(e) => {
                println!("  {e}");
                None
            }
        }
    } else {
        None
    };
    let v = oxiwg_dnsleak::verdict(check, result.as_ref());
    println!("\n{}", v.headline);
    for f in &v.findings {
        println!("  - {f}");
    }
}

#[cfg(feature = "usage-log")]
const USAGE_LOG: &str = "
usage-log build:
  oxiwg usage-log [on|off]  usage log status, or turn recording on or off
  oxiwg verbose <hours>|off trace-level logging for a while; turns itself off
  oxiwg diag --zip [file]   zip with the usage log, crash reports, history, diagnostics
                            and the tunnels without keys (default: oxiwg-usage-<time>.zip)";

#[cfg(feature = "usage-log")]
fn print_usage_log(r: Response) -> Result<(), String> {
    let Response::UsageLog { info } = r else {
        return Err(unexpected(&r));
    };
    println!("recording: {}", if info.enabled { "on" } else { "off" });
    println!("folder: {}", info.dir);
    println!(
        "size: {} bytes in {} files (kept under {} bytes)",
        info.total_bytes, info.files, info.cap_bytes
    );
    match info.verbose_until {
        Some(t) => {
            let secs = t.duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs());
            println!("verbose: on until {}", oxiwg_ipc::utc_time(secs));
        }
        None => println!("verbose: off"),
    }
    Ok(())
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    match run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("oxiwg: {e}");
            ExitCode::FAILURE
        }
    }
}

fn run(args: &[&str]) -> Result<(), String> {
    if matches!(args, [] | ["help" | "-h" | "--help"]) {
        println!("{USAGE}");
        #[cfg(feature = "usage-log")]
        println!("{USAGE_LOG}");
        return Ok(());
    }
    let endpoint = default_endpoint();
    let mut c = connect(&endpoint).map_err(|e| format!("cannot reach the service at {endpoint}: {e}"))?;
    match args {
        ["status"] => print_status(&status(&mut c)?),
        ["engines"] => match call(&mut c, &Request::Engines)? {
            Response::Engines { available } => {
                for e in available {
                    println!("{e}");
                }
            }
            other => return Err(unexpected(&other)),
        },
        ["interfaces"] => match call(&mut c, &Request::Interfaces)? {
            Response::Interfaces { interfaces } => {
                for i in interfaces {
                    let hint = if i.is_vpn_client() { "  (VPN client)" } else { "" };
                    println!("{:>20}  {}  {}{hint}", i.index, i.name, i.description);
                }
            }
            other => return Err(unexpected(&other)),
        },
        ["routes"] => match call(&mut c, &Request::Routes)? {
            Response::Routes { routes } => {
                for r in routes {
                    println!(
                        "{:<43} {:<40} {:<16} {:>6} {}",
                        r.destination,
                        r.gateway.as_deref().unwrap_or("on-link"),
                        r.interface,
                        r.metric.map_or("-".into(), |m| m.to_string()),
                        r.table.as_deref().unwrap_or("")
                    );
                }
            }
            other => return Err(unexpected(&other)),
        },
        ["dnsleak", rest @ ..] if rest.iter().all(|a| *a == "--local") => {
            let check = match call(&mut c, &Request::DnsCheck)? {
                Response::DnsCheck { check } => check,
                other => return Err(unexpected(&other)),
            };
            drop(c);
            print_dns_leak(&check, rest.is_empty());
        }
        ["history"] => match call(&mut c, &Request::History)? {
            Response::History { entries } => {
                for e in entries {
                    let lasted = e.ended.duration_since(e.started).unwrap_or_default().as_secs();
                    let engine = e.engine.map_or("-".to_owned(), |e| e.to_string());
                    println!(
                        "{}  {:<15} {:<9} {:>6}s  rx {:>10}  tx {:>10}  {:?}",
                        oxiwg_ipc::utc_time(
                            e.started
                                .duration_since(std::time::UNIX_EPOCH)
                                .map_or(0, |d| d.as_secs())
                        ),
                        e.tunnel,
                        engine,
                        lasted,
                        e.rx_bytes,
                        e.tx_bytes,
                        e.outcome
                    );
                }
            }
            other => return Err(unexpected(&other)),
        },
        ["crashes"] => match call(&mut c, &Request::CrashReports)? {
            Response::CrashReports { reports } if reports.is_empty() => println!("no crash reports"),
            Response::CrashReports { reports } => {
                for r in reports {
                    let secs = r
                        .time
                        .duration_since(std::time::UNIX_EPOCH)
                        .map_or(0, |d| d.as_secs());
                    println!("{}  {}  {}", oxiwg_ipc::utc_time(secs), r.program, r.message);
                    println!("    {}", r.path);
                }
            }
            other => return Err(unexpected(&other)),
        },
        #[cfg(feature = "usage-log")]
        ["diag", "--zip", rest @ ..] => {
            let file = match rest {
                [] => format!("oxiwg-usage-{}.zip", oxiwg_ipc::utc_now().compact()),
                [file] => (*file).to_owned(),
                _ => return Err(USAGE_LOG.into()),
            };
            match call(&mut c, &Request::ExportUsageLog)? {
                Response::UsageExport { zip, omitted } => {
                    std::fs::write(&file, zip).map_err(|e| format!("{file}: {e}"))?;
                    println!("usage log exported to {file}");
                    if omitted > 0 {
                        println!("{omitted} older usage files did not fit and were left out");
                    }
                }
                other => return Err(unexpected(&other)),
            }
        }
        #[cfg(feature = "usage-log")]
        ["usage-log", rest @ ..] => {
            let req = match rest {
                [] => Request::UsageLog,
                ["on"] => Request::SetUsageLog { enabled: true },
                ["off"] => Request::SetUsageLog { enabled: false },
                _ => return Err(USAGE_LOG.into()),
            };
            print_usage_log(call(&mut c, &req)?)?;
        }
        #[cfg(feature = "usage-log")]
        ["verbose", hours] => {
            let hours = match *hours {
                "off" => 0,
                h => h.parse().map_err(|_| format!("invalid number of hours: {h}"))?,
            };
            print_usage_log(call(&mut c, &Request::SetVerbose { hours })?)?;
        }
        ["diag", rest @ ..] => match (call(&mut c, &Request::Diagnostics)?, rest) {
            (Response::Diagnostics { report }, []) => print!("{report}"),
            (Response::Diagnostics { report }, [file]) => {
                std::fs::write(file, report).map_err(|e| format!("{file}: {e}"))?;
                println!("diagnostics written to {file}");
            }
            (Response::Diagnostics { .. }, _) => return Err(USAGE.into()),
            (other, _) => return Err(unexpected(&other)),
        },
        ["import", path, rest @ ..] => {
            let name = match rest {
                [] => default_name(path)?,
                [name] => (*name).to_owned(),
                _ => return Err(USAGE.into()),
            };
            let conf = std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?;
            expect_ok(call(
                &mut c,
                &Request::ImportTunnel {
                    name: name.clone(),
                    conf,
                },
            )?)?;
            println!("imported `{name}`");
        }
        ["remove", name] => expect_ok(call(&mut c, &Request::RemoveTunnel { name: (*name).into() })?)?,
        ["connect", name] => expect_ok(call(&mut c, &Request::Connect { name: (*name).into() })?)?,
        ["disconnect"] => expect_ok(call(&mut c, &Request::Disconnect)?)?,
        ["set", name, opts @ ..] => {
            let current = status(&mut c)?
                .into_iter()
                .find(|t| t.name == *name)
                .ok_or_else(|| format!("no tunnel named `{name}`"))?;
            let settings = apply(current.settings, opts)?;
            expect_ok(call(
                &mut c,
                &Request::SetSettings {
                    name: (*name).into(),
                    settings,
                },
            )?)?;
        }
        _ => return Err(USAGE.into()),
    }
    Ok(())
}

fn call(c: &mut Connection, req: &Request) -> Result<Response, String> {
    match c.request(req).map_err(|e| e.to_string())? {
        Response::Error { message } => Err(message),
        r => Ok(r),
    }
}

fn unexpected(r: &Response) -> String {
    format!("unexpected response from the service: {r:?}")
}

fn expect_ok(r: Response) -> Result<(), String> {
    match r {
        Response::Ok => Ok(()),
        other => Err(unexpected(&other)),
    }
}

fn status(c: &mut Connection) -> Result<Vec<TunnelStatus>, String> {
    match call(c, &Request::Status)? {
        Response::Status { tunnels } => Ok(tunnels),
        other => Err(unexpected(&other)),
    }
}

/// `work.conf` → `work`.
fn default_name(path: &str) -> Result<String, String> {
    Path::new(path)
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .ok_or_else(|| format!("{path}: no file name; give a tunnel name"))
}

fn on_off(v: Option<&&str>) -> Result<bool, String> {
    match v.copied() {
        Some("on") => Ok(true),
        Some("off") => Ok(false),
        other => Err(format!("expected on or off, got {other:?}")),
    }
}

fn apply(mut s: TunnelSettings, opts: &[&str]) -> Result<TunnelSettings, String> {
    let mut it = opts.iter();
    while let Some(&opt) = it.next() {
        match opt {
            "--engine" => {
                s.engine = match it.next().copied() {
                    Some("auto") => None,
                    Some(e) => Some(e.parse::<Engine>()?),
                    None => return Err("--engine needs a value".into()),
                }
            }
            "--kill-switch" => s.kill_switch = on_off(it.next())?,
            "--dns-protection" => s.dns_protection = on_off(it.next())?,
            "--reconnect" => s.reconnect = on_off(it.next())?,
            "--auto-connect" => s.auto_connect = on_off(it.next())?,
            "--allow-lan" => s.allow_lan = on_off(it.next())?,
            "--allow-if" => {
                let v = it.next().ok_or("--allow-if needs an interface index")?;
                let i = v.parse().map_err(|_| format!("invalid index: {v}"))?;
                if !s.allowed_interfaces.contains(&i) {
                    s.allowed_interfaces.push(i);
                }
            }
            "--measure-latency" => s.measure_latency = on_off(it.next())?,
            "--clear-allow-if" => s.allowed_interfaces.clear(),
            "--latency-target" => {
                s.latency_target = match it.next().copied() {
                    Some("auto") => None,
                    Some(t) => Some(t.to_owned()),
                    None => return Err("--latency-target needs a host or `auto`".into()),
                }
            }
            other => return Err(format!("unknown option: {other}\n{USAGE}")),
        }
    }
    Ok(s)
}

fn ago(t: SystemTime) -> String {
    match SystemTime::now().duration_since(t) {
        Ok(d) => format!("{} s ago", d.as_secs()),
        Err(_) => "just now".into(),
    }
}

fn print_status(tunnels: &[TunnelStatus]) {
    if tunnels.is_empty() {
        println!("no tunnels; add one with `oxiwg import <file.conf>`");
    }
    for t in tunnels {
        let state = match t.state {
            TunnelState::Connected => "connected",
            TunnelState::Connecting => "connecting",
            TunnelState::Reconnecting => "reconnecting",
            TunnelState::Disconnected => "disconnected",
        };
        let s = &t.settings;
        let engine = s.engine.map_or("auto".into(), |e| e.to_string());
        println!("{}: {state}", t.name);
        println!(
            "  engine {engine}, kill switch {}, DNS protection {}, reconnect {}, local network {}",
            onoff(s.kill_switch),
            onoff(s.dns_protection),
            onoff(s.reconnect),
            onoff(s.allow_lan)
        );
        if !s.allowed_interfaces.is_empty() {
            println!("  allowed interfaces: {:?}", s.allowed_interfaces);
        }
        if let Some(m) = &t.mtu {
            println!("  MTU {m}");
        }
        if let Some(l) = &t.latency {
            let rtt = match (l.rtt_us, &l.error) {
                (Some(us), _) => format!(
                    "{:.1} ms ({}), {}% loss",
                    f64::from(us) / 1000.0,
                    l.probe,
                    l.loss_pct
                ),
                (None, Some(e)) => format!("no reply ({e})"),
                (None, None) => "no reply".into(),
            };
            println!(
                "  latency to {}{}: {rtt}",
                l.target,
                if l.auto { " (auto)" } else { "" }
            );
            for h in &t.path {
                let hop = match h.hop {
                    Hop::Router => "router",
                    Hop::Server => "server, outside the tunnel",
                };
                let result = match &h.result {
                    HopResult::Measured {
                        target,
                        rtt_us,
                        loss_pct,
                        probe,
                    } => {
                        let rtt = rtt_us.map_or("no reply".into(), |us| {
                            format!("{:.1} ms ({probe})", f64::from(us) / 1000.0)
                        });
                        format!("{target}: {rtt}, {loss_pct}% loss")
                    }
                    HopResult::NoAnswer { target } => format!("{target}: does not answer probes"),
                    HopResult::KillSwitch => "blocked by the kill switch".into(),
                    HopResult::Unknown => "address not known".into(),
                };
                println!("    {hop}: {result}");
            }
        }
        if let Some(stats) = &t.stats {
            for p in &stats.peers {
                let hs = p.last_handshake.map_or("never".into(), ago);
                println!(
                    "  peer {}: rx {} B, tx {} B, handshake {hs}",
                    p.public_key, p.rx_bytes, p.tx_bytes
                );
            }
        }
        if let Some(e) = &t.error {
            println!("  error: {e}");
        }
    }
}

fn onoff(b: bool) -> &'static str {
    if b { "on" } else { "off" }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn set_options_change_only_what_is_given() {
        let s = apply(
            TunnelSettings::default(),
            &[
                "--engine",
                "kernel",
                "--kill-switch",
                "on",
                "--allow-if",
                "12",
                "--allow-if",
                "12",
            ],
        )
        .unwrap();
        assert_eq!(s.engine, Some(Engine::Kernel));
        assert!(s.kill_switch && s.reconnect && !s.dns_protection);
        assert_eq!(s.allowed_interfaces, [12]);
        let s = apply(s, &["--engine", "auto", "--clear-allow-if"]).unwrap();
        assert_eq!((s.engine, s.allowed_interfaces.len()), (None, 0));
        assert!(apply(TunnelSettings::default(), &["--kill-switch", "maybe"]).is_err());
    }
}
