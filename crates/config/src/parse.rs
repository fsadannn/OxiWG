use std::str::FromStr;

use ipnet::IpNet;

use crate::error::{ConfigError, ParseError};
use crate::model::{DnsSetting, Endpoint, InterfaceConfig, PeerConfig, TunnelConfig};
use crate::{Key, PrivateKey};

#[derive(Default)]
struct InterfaceBuilder {
    private_key: Option<PrivateKey>,
    addresses: Vec<IpNet>,
    dns: DnsSetting,
    listen_port: Option<u16>,
    mtu: Option<u16>,
    extra: Vec<(String, String)>,
}

#[derive(Default)]
struct PeerBuilder {
    public_key: Option<Key>,
    preshared_key: Option<Key>,
    allowed_ips: Vec<IpNet>,
    endpoint: Option<Endpoint>,
    persistent_keepalive: Option<u16>,
    extra: Vec<(String, String)>,
}

enum Section {
    Interface,
    Peer(PeerBuilder),
}

fn invalid(key: &str, value: &str) -> ConfigError {
    ConfigError::InvalidValue {
        key: key.to_owned(),
        value: value.to_owned(),
    }
}

fn set_once<T>(slot: &mut Option<T>, value: T, key: &str) -> Result<(), ConfigError> {
    if slot.is_some() {
        return Err(ConfigError::DuplicateKey(key.to_owned()));
    }
    *slot = Some(value);
    Ok(())
}

/// Comma-separated lists, like `Address` or `AllowedIPs`.
fn list(value: &str) -> impl Iterator<Item = &str> {
    value.split(',').map(str::trim).filter(|s| !s.is_empty())
}

/// Whether `item` can be a search domain. What can't is a mistake, like `1.1.1.300`: taken as a
/// domain, the tunnel would go up without that DNS server and nobody would know. It also keeps
/// what goes to the system's tools from looking like one of their options.
fn is_domain(item: &str) -> bool {
    // systemd-resolved: a domain only for choosing the server.
    let name = item.strip_prefix('~').unwrap_or(item);
    if name == "." {
        return true;
    }
    let name = name.strip_suffix('.').unwrap_or(name);
    let label = |l: &str| {
        // Other alphabets are written like this in some systems.
        let valid = |c: char| c.is_alphanumeric() || c == '-' || c == '_';
        !l.is_empty() && l.chars().all(valid) && !l.starts_with('-')
    };
    let last = name.rsplit('.').next().unwrap_or_default();
    name.split('.').all(label) && !last.chars().all(|c| c.is_ascii_digit())
}

fn parse_num<T: FromStr>(key: &str, value: &str) -> Result<T, ConfigError> {
    value.parse().map_err(|_| invalid(key, value))
}

fn parse_net(key: &str, value: &str) -> Result<IpNet, ConfigError> {
    // `wg-quick` accepts an IP without prefix as /32 or /128.
    value
        .parse::<IpNet>()
        .or_else(|_| value.parse::<std::net::IpAddr>().map(IpNet::from))
        .map_err(|_| invalid(key, value))
}

fn parse_key<K: FromStr<Err = crate::KeyError>>(key: &str, value: &str) -> Result<K, ConfigError> {
    value.parse().map_err(|source| ConfigError::InvalidKey {
        key: key.to_owned(),
        source,
    })
}

impl InterfaceBuilder {
    fn set(&mut self, key: &str, value: &str) -> Result<(), ConfigError> {
        match key.to_ascii_lowercase().as_str() {
            "privatekey" => set_once(&mut self.private_key, parse_key(key, value)?, key)?,
            "address" => {
                for item in list(value) {
                    self.addresses.push(parse_net(key, item)?);
                }
            }
            "dns" => {
                for item in list(value) {
                    match item.parse() {
                        Ok(ip) => self.dns.servers.push(ip),
                        Err(_) if is_domain(item) => self.dns.search_domains.push(item.to_owned()),
                        Err(_) => return Err(invalid(key, item)),
                    }
                }
            }
            "listenport" => set_once(&mut self.listen_port, parse_num(key, value)?, key)?,
            "mtu" => set_once(&mut self.mtu, parse_num(key, value)?, key)?,
            _ => self.extra.push((key.to_owned(), value.to_owned())),
        }
        Ok(())
    }

    fn build(self) -> Result<InterfaceConfig, ConfigError> {
        Ok(InterfaceConfig {
            private_key: self
                .private_key
                .ok_or(ConfigError::MissingField("PrivateKey in [Interface]"))?,
            addresses: self.addresses,
            dns: self.dns,
            listen_port: self.listen_port,
            mtu: self.mtu,
            extra: self.extra,
        })
    }
}

impl PeerBuilder {
    fn set(&mut self, key: &str, value: &str) -> Result<(), ConfigError> {
        match key.to_ascii_lowercase().as_str() {
            "publickey" => set_once(&mut self.public_key, parse_key(key, value)?, key)?,
            "presharedkey" => set_once(&mut self.preshared_key, parse_key(key, value)?, key)?,
            "allowedips" => {
                for item in list(value) {
                    self.allowed_ips.push(parse_net(key, item)?);
                }
            }
            "endpoint" => {
                let ep = value.parse().map_err(|_| invalid(key, value))?;
                set_once(&mut self.endpoint, ep, key)?;
            }
            "persistentkeepalive" => {
                let secs = if value.eq_ignore_ascii_case("off") {
                    0
                } else {
                    parse_num(key, value)?
                };
                set_once(&mut self.persistent_keepalive, secs, key)?;
            }
            _ => self.extra.push((key.to_owned(), value.to_owned())),
        }
        Ok(())
    }

    fn build(self) -> Result<PeerConfig, ConfigError> {
        Ok(PeerConfig {
            public_key: self
                .public_key
                .ok_or(ConfigError::MissingField("PublicKey in [Peer]"))?,
            preshared_key: self.preshared_key,
            allowed_ips: self.allowed_ips,
            endpoint: self.endpoint,
            persistent_keepalive: self.persistent_keepalive.filter(|&s| s != 0),
            extra: self.extra,
        })
    }
}

impl FromStr for TunnelConfig {
    type Err = ParseError;

    fn from_str(text: &str) -> Result<Self, ParseError> {
        let mut interface: Option<InterfaceBuilder> = None;
        let mut peers = Vec::new();
        let mut current: Option<Section> = None;
        let mut current_line = 0;

        // Close the current section (only peers need closing).
        let flush = |section: Option<Section>, peers: &mut Vec<PeerConfig>, line| -> Result<(), ParseError> {
            if let Some(Section::Peer(p)) = section {
                peers.push(p.build().map_err(|kind| ParseError { line, kind })?);
            }
            Ok(())
        };

        for (idx, raw) in text.lines().enumerate() {
            let line = idx + 1;
            let err = |kind| ParseError { line, kind };
            let content = raw.split('#').next().unwrap_or("").trim();
            if content.is_empty() {
                continue;
            }

            if let Some(name) = content.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
                flush(current.take(), &mut peers, current_line)?;
                current_line = line;
                current = Some(match name.trim().to_ascii_lowercase().as_str() {
                    "interface" => {
                        if interface.is_some() {
                            return Err(err(ConfigError::DuplicateInterface));
                        }
                        interface = Some(InterfaceBuilder::default());
                        Section::Interface
                    }
                    "peer" => Section::Peer(PeerBuilder::default()),
                    other => return Err(err(ConfigError::UnknownSection(other.to_owned()))),
                });
                continue;
            }

            let (key, value) = content
                .split_once('=')
                .ok_or_else(|| err(ConfigError::MissingEquals))?;
            let (key, value) = (key.trim(), value.trim());
            match current.as_mut() {
                None => return Err(err(ConfigError::OutsideSection)),
                Some(Section::Interface) => interface
                    .as_mut()
                    .expect("the Interface section exists")
                    .set(key, value)
                    .map_err(err)?,
                Some(Section::Peer(p)) => p.set(key, value).map_err(err)?,
            }
        }
        flush(current.take(), &mut peers, current_line)?;

        let interface = interface
            .ok_or(ParseError {
                line: 0,
                kind: ConfigError::MissingInterface,
            })?
            .build()
            .map_err(|kind| ParseError { line: 0, kind })?;
        Ok(TunnelConfig { interface, peers })
    }
}
