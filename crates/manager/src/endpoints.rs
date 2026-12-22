//! Addresses of the peers' endpoints.
//!
//! An endpoint can be a host name, and a rebuilt tunnel (a reconnect, a live settings change)
//! often can't look it up: the firewall stays on meanwhile and lets DNS reach only the
//! tunnel's servers, which are behind the tunnel that is down. So the addresses of the last
//! successful lookup are kept and used then, instead of letting DNS out.

use std::collections::HashMap;
use std::io;
use std::net::{SocketAddr, ToSocketAddrs};
use std::time::Duration;

use oxiwg_config::{Endpoint, TunnelConfig};
use tracing::{info, warn};

/// Longest a lookup may delay a rebuild when there are known addresses to fall back to.
const REFRESH_TIMEOUT: Duration = Duration::from_secs(4);

#[derive(Debug, Default)]
pub(crate) struct Endpoints {
    known: HashMap<(String, u16), Vec<SocketAddr>>,
}

/// The system's resolver. With `timeout`, gives up after it (the lookup itself can't be
/// cancelled, so it is left to finish on its own thread).
pub(crate) fn system_lookup(host: &str, port: u16, timeout: Option<Duration>) -> io::Result<Vec<SocketAddr>> {
    let Some(timeout) = timeout else {
        return Ok((host, port).to_socket_addrs()?.collect());
    };
    let (tx, rx) = std::sync::mpsc::channel();
    let host = host.to_owned();
    std::thread::spawn(move || {
        let _ = tx.send((host.as_str(), port).to_socket_addrs().map(Iterator::collect));
    });
    rx.recv_timeout(timeout).unwrap_or_else(|_| {
        Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "the DNS lookup timed out",
        ))
    })
}

impl Endpoints {
    /// Returns `config` with every endpoint's host name replaced by its address, plus all the
    /// addresses the names have. `refresh`: look known names up again (their address may have
    /// changed) before falling back to what is known. A name that never resolved stays as it is.
    pub fn resolve(
        &mut self,
        config: &TunnelConfig,
        refresh: bool,
        lookup: impl Fn(&str, u16, Option<Duration>) -> io::Result<Vec<SocketAddr>>,
    ) -> (TunnelConfig, Vec<SocketAddr>) {
        let mut config = config.clone();
        let mut all: Vec<SocketAddr> = Vec::new();
        for ep in config.peers.iter_mut().filter_map(|p| p.endpoint.as_mut()) {
            let addrs = match ep.ip() {
                Some(ip) => vec![SocketAddr::new(ip, ep.port)],
                None => self.addresses(ep, refresh, &lookup),
            };
            if let Some(first) = addrs.first() {
                ep.host = first.ip().to_string();
            }
            for a in addrs {
                if !all.contains(&a) {
                    all.push(a);
                }
            }
        }
        (config, all)
    }

    fn addresses(
        &mut self,
        ep: &Endpoint,
        refresh: bool,
        lookup: &impl Fn(&str, u16, Option<Duration>) -> io::Result<Vec<SocketAddr>>,
    ) -> Vec<SocketAddr> {
        let key = (ep.host.clone(), ep.port);
        let known = self.known.get(&key);
        if let Some(known) = known.filter(|_| !refresh) {
            return known.clone();
        }
        let error = match lookup(&ep.host, ep.port, known.map(|_| REFRESH_TIMEOUT)) {
            Ok(a) if !a.is_empty() => {
                self.known.insert(key, a.clone());
                return a;
            }
            Ok(_) => "the name has no addresses".to_owned(),
            Err(e) => e.to_string(),
        };
        if let Some(known) = known {
            info!(host = %ep.host, %error, "could not look the endpoint up again; using its last known address");
            return known.clone();
        }
        warn!(host = %ep.host, %error, "could not resolve the endpoint");
        Vec::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config(endpoint: &str) -> TunnelConfig {
        let k = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
        format!(
            "[Interface]\nPrivateKey={k}\nAddress=10.0.0.2/24\n\
             [Peer]\nPublicKey={k}\nAllowedIPs=0.0.0.0/0\nEndpoint={endpoint}\n"
        )
        .parse()
        .unwrap()
    }

    fn addrs(list: &[&str]) -> Vec<SocketAddr> {
        list.iter().map(|a| a.parse().unwrap()).collect()
    }

    fn blocked(_: &str, _: u16, _: Option<Duration>) -> io::Result<Vec<SocketAddr>> {
        Err(io::Error::other("blocked"))
    }

    #[test]
    fn keeps_the_last_known_address_when_dns_is_blocked() {
        let c = config("vpn.example.com:51820");
        let mut e = Endpoints::default();
        let first = addrs(&["203.0.113.10:51820", "203.0.113.11:51820"]);
        let (r, all) = e.resolve(&c, true, |_, _, _| Ok(first.clone()));
        assert_eq!(all, first);
        assert_eq!(r.peers[0].endpoint.as_ref().unwrap().host, "203.0.113.10");

        for refresh in [true, false] {
            let (r, all) = e.resolve(&c, refresh, blocked);
            assert_eq!(all, first);
            assert_eq!(r.peers[0].endpoint.as_ref().unwrap().host, "203.0.113.10");
        }
        // Reachable again, with a new address.
        let new = addrs(&["198.51.100.7:51820"]);
        assert_eq!(e.resolve(&c, true, |_, _, _| Ok(new.clone())).1, new);
        assert_eq!(e.resolve(&c, true, blocked).1, new);
    }

    #[test]
    fn addresses_need_no_lookup_and_unknown_names_stay() {
        let mut e = Endpoints::default();
        let no_lookup = |_: &str, _: u16, _: Option<Duration>| panic!("no lookup needed");
        let (r, all) = e.resolve(&config("[2001:db8::1]:443"), true, no_lookup);
        assert_eq!(all, addrs(&["[2001:db8::1]:443"]));
        assert_eq!(r, config("[2001:db8::1]:443"));

        let c = config("vpn.example.com:51820");
        let (r, all) = e.resolve(&c, true, blocked);
        assert!(all.is_empty());
        assert_eq!(r, c);
    }
}
