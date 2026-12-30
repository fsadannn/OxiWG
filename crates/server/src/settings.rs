use std::fmt;
use std::net::IpAddr;
use std::str::FromStr;

use ipnet::IpNet;
use serde::{Deserialize, Serialize};

/// What the devices' configuration needs and the server's `.conf` doesn't say.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    /// The server as the devices see it from the Internet.
    pub endpoint: Option<EndpointHost>,
    pub dns: Vec<IpAddr>,
    /// What the devices send through the tunnel.
    pub allowed_ips: Vec<IpNet>,
    pub mtu: Option<u16>,
    /// Seconds between keepalives; 0 turns them off.
    pub keepalive: u16,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            endpoint: None,
            dns: vec![IpAddr::from([1, 1, 1, 1])],
            // IPv6 too, even if the server has none: otherwise it would go around the tunnel.
            allowed_ips: ["0.0.0.0/0", "::/0"].map(|n| n.parse().expect("valid")).to_vec(),
            mtu: None,
            keepalive: 25,
        }
    }
}

/// A host name or IP, with a port only if it isn't the server's `ListenPort`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EndpointHost {
    pub host: String,
    pub port: Option<u16>,
}

impl FromStr for EndpointHost {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, String> {
        let bare = s.strip_prefix('[').and_then(|s| s.strip_suffix(']')).unwrap_or(s);
        if let Ok(ip) = bare.parse::<IpAddr>() {
            return Ok(Self {
                host: ip.to_string(),
                port: None,
            });
        }
        let (host, port) = match s.parse::<oxiwg_config::Endpoint>() {
            Ok(e) => (e.host, Some(e.port)),
            Err(()) => (s.to_owned(), None),
        };
        let valid = |c: char| c.is_ascii_alphanumeric() || "-._:".contains(c);
        let is_ipv6 = host.parse::<IpAddr>().is_ok();
        if host.is_empty() || !host.chars().all(valid) || (host.contains(':') && !is_ipv6) {
            return Err(format!(
                "`{s}` is not a host name or address, like vpn.example.com"
            ));
        }
        Ok(Self { host, port })
    }
}

impl fmt::Display for EndpointHost {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.port {
            Some(port) => oxiwg_config::Endpoint {
                host: self.host.clone(),
                port,
            }
            .fmt(f),
            None => f.write_str(&self.host),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_endpoints() {
        let parse = |s: &str| s.parse::<EndpointHost>().map(|e| (e.host, e.port));
        assert_eq!(parse("vpn.example.com"), Ok(("vpn.example.com".into(), None)));
        assert_eq!(parse("203.0.113.4:443"), Ok(("203.0.113.4".into(), Some(443))));
        assert_eq!(parse("2001:db8::1"), Ok(("2001:db8::1".into(), None)));
        assert_eq!(parse("[2001:db8::1]:443"), Ok(("2001:db8::1".into(), Some(443))));
        for bad in ["", "a b", "https://x", "host:port", "x\ny"] {
            assert!(parse(bad).is_err(), "{bad}");
        }
    }
}
