//! Parser for `scutil --dns` output, for the DNS leak test. Plain text, so it is built and
//! tested on every system.

use oxiwg_platform::SystemResolver;

/// Every `nameserver[N]` of every resolver (default and scoped), with the adapter from its
/// `if_index` line when it has one.
pub fn parse(out: &str) -> Vec<SystemResolver> {
    let mut found: Vec<SystemResolver> = Vec::new();
    // Servers of the resolver being read; its interface comes after them, on `if_index`.
    let mut servers = Vec::new();
    let mut interface = None;
    for line in out.lines().chain(["resolver #end"]) {
        let line = line.trim();
        if line.starts_with("resolver #") || line.starts_with("DNS configuration") {
            for address in servers.drain(..) {
                let r = SystemResolver {
                    address,
                    interface: interface.clone(),
                };
                if !found.contains(&r) {
                    found.push(r);
                }
            }
            interface = None;
            continue;
        }
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        let (key, value) = (key.trim(), value.trim());
        if key.starts_with("nameserver[") {
            // IPv6 link-local servers carry a `%en0` zone.
            if let Ok(ip) = value.split('%').next().unwrap_or(value).parse() {
                servers.push(ip);
            }
        } else if key == "if_index" {
            // `6 (en0)`
            interface = value
                .split_once('(')
                .and_then(|(_, rest)| rest.strip_suffix(')'))
                .map(str::to_owned);
        }
    }
    found
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_default_and_scoped_resolvers() {
        let out = "DNS configuration\n\n\
            resolver #1\n  search domain[0] : lan\n  nameserver[0] : 192.168.1.1\n  \
            nameserver[1] : fe80::1%en0\n  if_index : 6 (en0)\n  flags    : Request A records\n\n\
            resolver #2\n  domain   : local\n  options  : mdns\n\n\
            resolver #3\n  nameserver[0] : 10.0.0.1\n  if_index : 14 (utun4)\n\n\
            DNS configuration (for scoped queries)\n\n\
            resolver #1\n  nameserver[0] : 192.168.1.1\n  if_index : 6 (en0)\n";
        let parsed = parse(out);
        let got: Vec<(String, Option<&str>)> = parsed
            .iter()
            .map(|r| (r.address.to_string(), r.interface.as_deref()))
            .collect();
        assert_eq!(
            got,
            [
                ("192.168.1.1".into(), Some("en0")),
                ("fe80::1".into(), Some("en0")),
                ("10.0.0.1".into(), Some("utun4")),
            ]
        );
    }
}
