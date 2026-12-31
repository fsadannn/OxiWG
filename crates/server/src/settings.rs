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
    /// Days without connecting after which a device gets a warning; 0 turns it off.
    pub warn_unused: u16,
    /// Age in days at which a device's keys get a warning; 0 turns it off.
    pub warn_keys: u16,
    pub isolate: Isolation,
}

/// Which devices can reach each other through the server.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Isolation {
    /// All of them, unless the server has other rules.
    #[default]
    Off,
    /// The ones of the same person.
    People,
    /// None.
    Devices,
}

impl fmt::Display for Isolation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Isolation::Off => "off",
            Isolation::People => "people",
            Isolation::Devices => "devices",
        })
    }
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
            warn_unused: 60,
            warn_keys: 365,
            isolate: Isolation::Off,
        }
    }
}

impl Settings {
    /// Changes a setting from text, as people write it: `endpoint`, `dns`, `allowed-ips`, `mtu`,
    /// `keepalive`, `warn-unused`, `warn-keys` or `isolate`.
    pub fn set(&mut self, name: &str, value: &str) -> Result<(), String> {
        let value = value.trim();
        match name {
            "endpoint" => self.endpoint = Some(value.parse()?),
            "dns" if value == "none" => self.dns.clear(),
            "dns" => self.dns = list(name, value)?,
            "allowed-ips" => {
                self.allowed_ips = list(name, value)?;
                if self.allowed_ips.is_empty() {
                    return Err("allowed-ips needs at least one network".into());
                }
            }
            "mtu" if value == "auto" => self.mtu = None,
            "mtu" => {
                let mtu = value.parse().ok().filter(|m| (576..=9000).contains(m));
                self.mtu = Some(mtu.ok_or("mtu is a number from 576 to 9000, or auto")?);
            }
            "keepalive" if value == "off" => self.keepalive = 0,
            "keepalive" => {
                self.keepalive = value
                    .parse()
                    .map_err(|_| "keepalive is a number of seconds, or off")?;
            }
            "warn-unused" => self.warn_unused = days(name, value)?,
            "warn-keys" => self.warn_keys = days(name, value)?,
            "isolate" => {
                self.isolate = match value {
                    "off" => Isolation::Off,
                    "people" => Isolation::People,
                    "devices" => Isolation::Devices,
                    _ => return Err("isolate is people, devices or off".into()),
                }
            }
            _ => return Err(format!("there is no setting `{name}`")),
        }
        Ok(())
    }
}

fn days(name: &str, value: &str) -> Result<u16, String> {
    match value {
        "off" => Ok(0),
        _ => value
            .strip_suffix('d')
            .unwrap_or(value)
            .parse()
            .map_err(|_| format!("{name} is a number of days, or off")),
    }
}

/// Values separated by commas.
fn list<T: FromStr>(name: &str, value: &str) -> Result<Vec<T>, String> {
    let items = value.split(',').map(str::trim).filter(|s| !s.is_empty());
    items
        .map(|s| s.parse().map_err(|_| format!("{name}: `{s}` is not valid")))
        .collect()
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
    fn changes_settings_from_text() {
        let mut s = Settings::default();
        for (name, value) in [
            ("dns", "10.8.0.1, 9.9.9.9"),
            ("mtu", "1280"),
            ("keepalive", "off"),
        ] {
            s.set(name, value).unwrap();
        }
        assert_eq!((s.dns.len(), s.mtu, s.keepalive), (2, Some(1280), 0));
        s.set("dns", "none").unwrap();
        s.set("mtu", "auto").unwrap();
        assert_eq!((s.dns.len(), s.mtu), (0, None));
        for (name, value) in [
            ("mtu", "1"),
            ("dns", "x"),
            ("allowed-ips", ""),
            ("keepalive", "-1"),
            ("x", "1"),
        ] {
            assert!(s.set(name, value).is_err(), "{name} {value}");
        }
    }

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
