//! DNS leak test.
//!
//! Two halves:
//! - **Local** ([`DnsCheck`], answered by the service): the system's DNS servers and whether
//!   queries to each one go through the tunnel, are dropped by the firewall or leave outside it.
//! - **Online** ([`run_online`], run by the unprivileged UI or CLI, only when the user asks):
//!   the system resolver looks up a few random names under a test domain, and the test server
//!   reports which resolvers asked its authoritative DNS for them, with their network (ASN)
//!   and country. Uses [bash.ws](https://bash.ws/dnsleak), the same service as the
//!   well-known `dnsleaktest.sh` script.
//!
//! [`verdict`] combines both into what the UI shows.

use std::net::ToSocketAddrs;
use std::sync::Arc;
use std::sync::mpsc;
use std::time::{Duration, Instant};

pub use oxiwg_ipc::{DnsCheck, ResolverCheck, ResolverPath};
use thiserror::Error;

pub mod providers;

/// Test service. `OXIWG_DNSLEAK_URL` and `OXIWG_DNSLEAK_DOMAIN` override it (for tests
/// against a local stand-in).
pub const DEFAULT_API: &str = "https://bash.ws";
pub const DEFAULT_DOMAIN: &str = "bash.ws";

/// Names looked up per test, as `dnsleaktest.sh` does.
const PROBES: usize = 10;
/// How long the lookups may take in total; their answers don't matter, only that the
/// queries reach the test server.
const PROBE_WAIT: Duration = Duration::from_secs(5);
const HTTP_TIMEOUT: Duration = Duration::from_secs(15);

#[derive(Debug, Error)]
pub enum LeakTestError {
    #[error("could not reach the test server: {0}")]
    Http(String),
    #[error("the test server answered something unexpected: {0}")]
    Format(String),
    #[error("the test server reported an error: {0}")]
    Server(String),
}

impl From<ureq::Error> for LeakTestError {
    fn from(e: ureq::Error) -> Self {
        LeakTestError::Http(e.to_string())
    }
}

/// An address the test server saw: the public address of this connection, or a resolver.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SeenAddress {
    pub ip: String,
    pub country: Option<String>,
    /// Network operator, as the service names it ("Cloudflare, Inc.", "AS13335 …").
    pub asn: Option<String>,
}

/// What the test server saw.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct OnlineResult {
    /// The public address(es) the test server saw for this connection: the tunnel's exit
    /// when everything goes through it.
    pub public: Vec<SeenAddress>,
    /// Resolvers that asked the test domain's DNS for the probe names.
    pub resolvers: Vec<SeenAddress>,
    /// The service's own summary line.
    pub conclusion: Option<String>,
}

/// Where the online test goes.
#[derive(Debug, Clone)]
pub struct OnlineTest {
    pub api: String,
    pub domain: String,
}

impl Default for OnlineTest {
    fn default() -> Self {
        OnlineTest {
            api: std::env::var("OXIWG_DNSLEAK_URL").unwrap_or_else(|_| DEFAULT_API.into()),
            domain: std::env::var("OXIWG_DNSLEAK_DOMAIN").unwrap_or_else(|_| DEFAULT_DOMAIN.into()),
        }
    }
}

// ring rather than aws-lc-rs: no C toolchain beyond what the engine already needs (aws-lc
// wants CMake and NASM on Windows). Post-quantum key exchange, which ring lacks and why its
// provider is deprecated, doesn't matter for fetching a public test result.
#[allow(deprecated)]
fn agent() -> ureq::Agent {
    use ureq::tls::{RootCerts, TlsConfig, TlsProvider};
    let tls = TlsConfig::builder()
        .provider(TlsProvider::Rustls)
        // The system's trust store, so a corporate CA works where the system trusts it.
        .root_certs(RootCerts::PlatformVerifier)
        .unversioned_rustls_crypto_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .build();
    ureq::Agent::config_builder()
        .tls_config(tls)
        .timeout_global(Some(HTTP_TIMEOUT))
        .user_agent(concat!("OxiWG/", env!("CARGO_PKG_VERSION")))
        .build()
        .into()
}

/// Looks up `names` through the system resolver, in parallel, waiting at most `wait`.
fn probe(names: Vec<String>, wait: Duration) {
    let (tx, rx) = mpsc::channel();
    let count = names.len();
    for name in names {
        let tx = tx.clone();
        std::thread::spawn(move || {
            // Usually fails (the names have no address); the query reaching the server is
            // what counts.
            let _ = (name.as_str(), 80).to_socket_addrs();
            let _ = tx.send(());
        });
    }
    let deadline = Instant::now() + wait;
    for _ in 0..count {
        let left = deadline.saturating_duration_since(Instant::now());
        if rx.recv_timeout(left).is_err() {
            break;
        }
    }
}

/// Runs the online test. Blocks for a few seconds.
pub fn run_online(test: &OnlineTest) -> Result<OnlineResult, LeakTestError> {
    let agent = agent();
    let api = test.api.trim_end_matches('/');
    let id = agent
        .get(format!("{api}/id"))
        .call()?
        .body_mut()
        .read_to_string()?
        .trim()
        .to_owned();
    if id.is_empty() || !id.chars().all(|c| c.is_ascii_alphanumeric()) {
        return Err(LeakTestError::Format(format!("test id {id:?}")));
    }
    let names = (1..=PROBES)
        .map(|i| format!("{i}.{id}.{}", test.domain))
        .collect();
    probe(names, PROBE_WAIT);
    let body = agent
        .get(format!("{api}/dnsleak/test/{id}?json"))
        .call()?
        .body_mut()
        .read_to_string()?;
    parse_result(&body)
}

fn text(v: &serde_json::Value, key: &str) -> Option<String> {
    match v.get(key)? {
        serde_json::Value::String(s) if !s.trim().is_empty() => Some(s.trim().to_owned()),
        serde_json::Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

/// The service's JSON: an array of `{ip, country_name, asn, type}` where `type` is `ip`
/// (this connection), `dns` (a resolver), `conclusion` or `error`.
pub fn parse_result(body: &str) -> Result<OnlineResult, LeakTestError> {
    let rows: Vec<serde_json::Value> =
        serde_json::from_str(body).map_err(|e| LeakTestError::Format(e.to_string()))?;
    let mut out = OnlineResult::default();
    for row in &rows {
        let seen = || SeenAddress {
            ip: text(row, "ip").unwrap_or_default(),
            country: text(row, "country_name"),
            asn: text(row, "asn"),
        };
        match text(row, "type").as_deref() {
            Some("ip") => out.public.push(seen()),
            Some("dns") => out.resolvers.push(seen()),
            Some("conclusion") => out.conclusion = text(row, "ip").or_else(|| text(row, "text")),
            Some("error") => {
                return Err(LeakTestError::Server(
                    text(row, "text").unwrap_or_else(|| "unknown".into()),
                ));
            }
            _ => {}
        }
    }
    Ok(out)
}

/// Overall result.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    /// Everything goes through the tunnel.
    Pass,
    /// No tunnel is up; the test describes the regular connection.
    NoTunnel,
    /// Something to look at, not necessarily a leak.
    Warning,
    /// Queries can leave outside the tunnel.
    Leak,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verdict {
    pub level: Level,
    pub headline: String,
    /// One line per finding, in the order they matter.
    pub findings: Vec<String>,
}

fn label(address: &str, interface: Option<&str>) -> String {
    match interface {
        Some(i) => format!("{address} ({i})"),
        None => address.to_owned(),
    }
}

fn norm(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ").to_lowercase()
}

/// Same network operator: compares the service's ASN strings, ignoring case and spacing.
fn same_network(a: &SeenAddress, b: &SeenAddress) -> bool {
    matches!((&a.asn, &b.asn), (Some(x), Some(y)) if norm(x) == norm(y))
}

/// Why a resolver the test server saw is (or isn't) expected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResolverOrigin {
    /// One of the tunnel's `DNS =` servers.
    TunnelDns,
    /// On the same network as the tunnel's exit (the first public address seen).
    ExitNetwork,
    /// A server of the public DNS provider the tunnel's `DNS =` points at (e.g. Cloudflare
    /// for `1.1.1.1`): anycast resolvers ask from the provider's own network.
    DnsProvider(&'static str),
    /// None of the above.
    Other,
}

/// Where a resolver the test server saw comes from, relative to the tunnel.
pub fn resolver_origin(
    tunnel_dns: &[String],
    online: &OnlineResult,
    resolver: &SeenAddress,
) -> ResolverOrigin {
    if tunnel_dns.contains(&resolver.ip) {
        return ResolverOrigin::TunnelDns;
    }
    if online.public.first().is_some_and(|e| same_network(e, resolver)) {
        return ResolverOrigin::ExitNetwork;
    }
    let provider = tunnel_dns
        .iter()
        .filter_map(|d| providers::by_address(d))
        .find(|p| resolver.asn.as_deref().is_some_and(|a| p.runs(a)));
    match provider {
        Some(p) => ResolverOrigin::DnsProvider(p.name),
        None => ResolverOrigin::Other,
    }
}

/// Whether a resolver the test server saw belongs to the tunnel: one of its `DNS =` servers,
/// on the same network as the tunnel's exit, or a server of the tunnel's public DNS provider.
pub fn on_tunnel_network(tunnel_dns: &[String], online: &OnlineResult, resolver: &SeenAddress) -> bool {
    resolver_origin(tunnel_dns, online, resolver) != ResolverOrigin::Other
}

/// Resolvers on one network, in the order first seen.
struct Group<'a> {
    asn: Option<&'a str>,
    origin: ResolverOrigin,
    ips: Vec<&'a str>,
}

/// Groups resolvers by network (ASN, compared as [`same_network`] does) and origin.
fn group_resolvers<'a>(tunnel_dns: &[String], online: &'a OnlineResult) -> Vec<Group<'a>> {
    let mut groups: Vec<Group<'a>> = Vec::new();
    for r in &online.resolvers {
        let origin = resolver_origin(tunnel_dns, online, r);
        let same = |g: &Group<'a>| {
            g.origin == origin
                && match (g.asn, r.asn.as_deref()) {
                    (None, None) => true,
                    (Some(a), Some(b)) => norm(a) == norm(b),
                    _ => false,
                }
        };
        match groups.iter_mut().find(|g| same(g)) {
            Some(g) => g.ips.push(&r.ip),
            None => groups.push(Group {
                asn: r.asn.as_deref(),
                origin,
                ips: vec![&r.ip],
            }),
        }
    }
    groups
}

/// "a, b, c" or "a, b, c and 5 more".
fn ip_list(ips: &[&str]) -> String {
    const SHOWN: usize = 3;
    let head = ips[..ips.len().min(SHOWN)].join(", ");
    match ips.len().saturating_sub(SHOWN) {
        0 => head,
        more => format!("{head} and {more} more"),
    }
}

/// Combines the local check and, if it ran, the online test.
pub fn verdict(local: &DnsCheck, online: Option<&OnlineResult>) -> Verdict {
    let mut findings = Vec::new();
    let mut level = Level::Pass;
    let raise = |l: Level, level: &mut Level| *level = (*level).max(l);

    if local.tunnel.is_none() {
        raise(Level::NoTunnel, &mut level);
        findings.push("No tunnel is up: this shows your regular DNS.".to_owned());
    }
    for r in &local.resolvers {
        let who = label(&r.address, r.interface.as_deref());
        match r.path {
            ResolverPath::Outside if local.tunnel.is_some() => {
                raise(Level::Leak, &mut level);
                findings.push(format!("Queries to {who} leave outside the tunnel."));
            }
            ResolverPath::Allowed => {
                raise(Level::Warning, &mut level);
                findings.push(format!(
                    "{who} is on an adapter you let through the kill switch; queries to it skip the tunnel."
                ));
            }
            _ => {}
        }
    }
    let blocked = local
        .resolvers
        .iter()
        .filter(|r| r.path == ResolverPath::Blocked)
        .count();
    if blocked > 0 {
        findings.push(if blocked == 1 {
            "1 DNS server outside the tunnel is blocked by the firewall.".to_owned()
        } else {
            format!("{blocked} DNS servers outside the tunnel are blocked by the firewall.")
        });
    }

    if let Some(o) = online {
        if o.resolvers.is_empty() {
            raise(Level::Warning, &mut level);
            findings.push("No lookup reached the test server; the online result is incomplete.".to_owned());
        }
        if local.tunnel.is_some() {
            for g in group_resolvers(&local.tunnel_dns, o) {
                let n = g.ips.len();
                let asn = g.asn.unwrap_or("unknown network");
                match g.origin {
                    ResolverOrigin::TunnelDns | ResolverOrigin::ExitNetwork => {}
                    ResolverOrigin::DnsProvider(name) => {
                        let dns = local
                            .tunnel_dns
                            .iter()
                            .filter(|d| providers::by_address(d).is_some_and(|p| p.name == name))
                            .map(String::as_str)
                            .collect::<Vec<_>>()
                            .join(", ");
                        let who = if n == 1 {
                            format!("The resolver seen ({}) is", g.ips[0])
                        } else {
                            format!("The {n} resolvers seen ({}) are", ip_list(&g.ips))
                        };
                        findings.push(format!(
                            "{who} {name}'s ({asn}), the tunnel's DNS provider ({dns}). Public resolvers answer \
                             from their own network, not from the tunnel's exit, so this is expected."
                        ));
                    }
                    ResolverOrigin::Other => {
                        raise(Level::Warning, &mut level);
                        findings.push(format!(
                            "{n} {} on {asn} ({}) {} not from the tunnel's DNS provider nor on its exit network. \
                             That is expected if {} the upstream of the tunnel's DNS server; otherwise your \
                             queries reach {} outside the tunnel.",
                            if n == 1 { "resolver" } else { "resolvers" },
                            ip_list(&g.ips),
                            if n == 1 { "is" } else { "are" },
                            if n == 1 { "it is" } else { "they are" },
                            if n == 1 { "it" } else { "them" },
                        ));
                    }
                }
            }
        }
    }

    let headline = match level {
        Level::Pass if online.is_some() => "No DNS leak: every query goes through the tunnel".to_owned(),
        Level::Pass => "DNS servers are reached through the tunnel".to_owned(),
        Level::NoTunnel => "Not connected".to_owned(),
        Level::Warning => "Worth a look".to_owned(),
        Level::Leak => "DNS can leak outside the tunnel".to_owned(),
    };
    Verdict {
        level,
        headline,
        findings,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn local(paths: &[(&str, Option<&str>, ResolverPath)], tunnel: bool) -> DnsCheck {
        DnsCheck {
            tunnel: tunnel.then(|| "office".to_owned()),
            tunnel_interface: tunnel.then(|| "oxiwg0".to_owned()),
            tunnel_dns: if tunnel { vec!["10.0.0.1".into()] } else { vec![] },
            dns_protected: false,
            kill_switch: false,
            resolvers: paths
                .iter()
                .map(|(a, i, p)| ResolverCheck {
                    address: (*a).into(),
                    interface: i.map(str::to_owned),
                    path: *p,
                })
                .collect(),
        }
    }

    fn seen(ip: &str, asn: &str) -> SeenAddress {
        SeenAddress {
            ip: ip.into(),
            country: Some("Germany".into()),
            asn: Some(asn.into()),
        }
    }

    #[test]
    fn parses_service_json() {
        let body = r#"[
            {"ip":"203.0.113.7","country":"DE","country_name":"Germany","asn":"Example VPN GmbH","type":"ip"},
            {"ip":"203.0.113.53","country":"DE","country_name":"Germany","asn":"Example VPN GmbH","type":"dns"},
            {"ip":"198.51.100.1","country":"","country_name":"","asn":13335,"type":"dns"},
            {"ip":"DNS is not leaking.","country":"","country_name":"","asn":"","type":"conclusion"}
        ]"#;
        let r = parse_result(body).unwrap();
        assert_eq!(r.public, [seen("203.0.113.7", "Example VPN GmbH")]);
        assert_eq!(r.resolvers.len(), 2);
        assert_eq!(r.resolvers[1].asn.as_deref(), Some("13335"));
        assert_eq!(r.resolvers[1].country, None);
        assert_eq!(r.conclusion.as_deref(), Some("DNS is not leaking."));

        let err = parse_result(r#"[{"type":"error","text":"invalid id"}]"#).unwrap_err();
        assert!(err.to_string().contains("invalid id"));
        assert!(parse_result("<html>").is_err());
    }

    #[test]
    fn local_only() {
        let ok = local(&[("10.0.0.1", Some("oxiwg0"), ResolverPath::Tunnel)], true);
        assert_eq!(verdict(&ok, None).level, Level::Pass);

        let leak = local(
            &[
                ("10.0.0.1", Some("oxiwg0"), ResolverPath::Tunnel),
                ("192.168.1.1", Some("eth0"), ResolverPath::Outside),
            ],
            true,
        );
        let v = verdict(&leak, None);
        assert_eq!(v.level, Level::Leak);
        assert!(v.findings[0].contains("192.168.1.1 (eth0)"));

        let blocked = local(&[("192.168.1.1", Some("eth0"), ResolverPath::Blocked)], true);
        let v = verdict(&blocked, None);
        assert_eq!(v.level, Level::Pass);
        assert!(v.findings[0].contains("blocked by the firewall"));

        let none = local(&[("192.168.1.1", Some("eth0"), ResolverPath::Outside)], false);
        assert_eq!(verdict(&none, None).level, Level::NoTunnel);
    }

    #[test]
    fn online_resolvers_against_the_exit() {
        let l = local(&[("10.0.0.1", Some("oxiwg0"), ResolverPath::Tunnel)], true);
        let same = OnlineResult {
            public: vec![seen("203.0.113.7", "Example VPN GmbH")],
            resolvers: vec![seen("203.0.113.53", "example  vpn gmbh")],
            conclusion: None,
        };
        let v = verdict(&l, Some(&same));
        assert_eq!(v.level, Level::Pass);
        assert!(v.headline.starts_with("No DNS leak"));

        let other = OnlineResult {
            resolvers: vec![seen("198.51.100.1", "Some ISP")],
            ..same.clone()
        };
        let v = verdict(&l, Some(&other));
        assert_eq!(v.level, Level::Warning);
        assert_eq!(
            v.findings,
            [
                "1 resolver on Some ISP (198.51.100.1) is not from the tunnel's DNS provider nor on its exit network. \
              That is expected if it is the upstream of the tunnel's DNS server; otherwise your queries reach it \
              outside the tunnel."
            ]
        );

        let empty = OnlineResult {
            resolvers: vec![],
            ..same
        };
        assert_eq!(verdict(&l, Some(&empty)).level, Level::Warning);
    }

    /// A tunnel with `DNS = 1.1.1.1`: Cloudflare's resolvers answer from Cloudflare's network.
    #[test]
    fn public_resolver_of_the_tunnel_dns_is_fine() {
        let mut l = local(&[("1.1.1.1", Some("oxiwg0"), ResolverPath::Tunnel)], true);
        l.tunnel_dns = vec!["1.1.1.1".into()];
        let cf = "AS13335 CloudFlare Inc";
        let r = OnlineResult {
            public: vec![seen("203.0.113.7", "AS64500 Example VPN GmbH")],
            resolvers: [
                "104.16.0.10",
                "104.16.0.11",
                "162.158.0.12",
                "172.64.0.13",
                "172.64.0.14",
            ]
            .iter()
            .map(|ip| seen(ip, cf))
            .collect(),
            conclusion: None,
        };
        let v = verdict(&l, Some(&r));
        assert_eq!(v.level, Level::Pass);
        assert_eq!(v.findings.len(), 1, "{:?}", v.findings);
        assert!(v.findings[0].starts_with(
            "The 5 resolvers seen (104.16.0.10, 104.16.0.11, 162.158.0.12 and 2 more) are Cloudflare's \
             (AS13335 CloudFlare Inc), the tunnel's DNS provider (1.1.1.1)."
        ));
        assert!(
            r.resolvers
                .iter()
                .all(|a| on_tunnel_network(&l.tunnel_dns, &r, a))
        );

        // The same resolvers with Google's DNS configured are worth a look, grouped in one line,
        // and a resolver from another network gets its own line.
        l.tunnel_dns = vec!["8.8.8.8".into()];
        let mut mixed = r.clone();
        mixed.resolvers.push(seen("198.51.100.1", "AS64501 Some ISP"));
        let v = verdict(&l, Some(&mixed));
        assert_eq!(v.level, Level::Warning);
        assert_eq!(v.findings.len(), 2, "{:?}", v.findings);
        assert!(v.findings[0].starts_with("5 resolvers on AS13335 CloudFlare Inc (104.16.0.10,"));
        assert!(v.findings[1].starts_with("1 resolver on AS64501 Some ISP (198.51.100.1) is not"));

        // A private DNS server inside the tunnel says nothing about the provider.
        l.tunnel_dns = vec!["10.0.0.1".into()];
        assert_eq!(verdict(&l, Some(&r)).level, Level::Warning);
    }

    /// The whole online flow against a local stand-in for the service.
    #[test]
    fn online_flow_against_a_local_server() {
        use std::io::{BufRead, BufReader, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            let mut paths = Vec::new();
            for _ in 0..2 {
                let (mut s, _) = listener.accept().unwrap();
                let mut line = String::new();
                let mut reader = BufReader::new(s.try_clone().unwrap());
                reader.read_line(&mut line).unwrap();
                loop {
                    let mut h = String::new();
                    reader.read_line(&mut h).unwrap();
                    if h.trim().is_empty() {
                        break;
                    }
                }
                let path = line.split_whitespace().nth(1).unwrap().to_owned();
                let body = if path == "/id" {
                    "abc123".to_owned()
                } else {
                    r#"[{"ip":"203.0.113.7","asn":"VPN","type":"ip"},{"ip":"203.0.113.53","asn":"VPN","type":"dns"}]"#
                        .to_owned()
                };
                write!(
                    s,
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                )
                .unwrap();
                paths.push(path);
            }
            paths
        });
        let test = OnlineTest {
            api: format!("http://127.0.0.1:{port}"),
            domain: "invalid".into(),
        };
        let r = run_online(&test).unwrap();
        assert_eq!(r.resolvers[0].ip, "203.0.113.53");
        assert_eq!(server.join().unwrap(), ["/id", "/dnsleak/test/abc123?json"]);
    }
}
