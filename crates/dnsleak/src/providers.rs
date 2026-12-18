//! Well-known public DNS resolvers.
//!
//! A public resolver such as `1.1.1.1` is anycast: the server that finally asks the test
//! domain's DNS is one of the provider's own, on the provider's network, not on the tunnel's
//! exit network. Seeing it in the online test is expected when the tunnel's `DNS =` points at
//! that provider, so the verdict needs to know which addresses and networks belong together.

use std::net::IpAddr;

/// A public DNS provider: the addresses users configure and the networks (ASNs) its
/// resolvers query from.
#[derive(Debug)]
pub struct Provider {
    pub name: &'static str,
    /// Service addresses, as CIDR prefixes.
    pub addresses: &'static [&'static str],
    /// Autonomous systems its resolvers send queries from.
    pub asns: &'static [u32],
}

impl Provider {
    /// Whether the network the test service named (`"AS13335 CloudFlare Inc"`, `"13335"`,
    /// `"Cloudflare, Inc."`) is one of this provider's.
    pub fn runs(&self, network: &str) -> bool {
        match asn_number(network) {
            Some(n) => self.asns.contains(&n),
            None => {
                let word = self
                    .name
                    .split_whitespace()
                    .next()
                    .unwrap_or(self.name)
                    .to_lowercase();
                network.to_lowercase().contains(&word)
            }
        }
    }
}

pub const PROVIDERS: &[Provider] = &[
    Provider {
        name: "Cloudflare",
        addresses: &["1.1.1.0/24", "1.0.0.0/24", "2606:4700:4700::/48"],
        asns: &[13335],
    },
    Provider {
        name: "Google",
        addresses: &["8.8.8.8/32", "8.8.4.4/32", "2001:4860:4860::/48"],
        asns: &[15169],
    },
    Provider {
        name: "Quad9",
        addresses: &[
            "9.9.9.0/24",
            "149.112.112.0/24",
            "149.112.149.0/24",
            "2620:fe::/48",
        ],
        // Quad9 runs on Packet Clearing House's network (WoodyNet, AS42) in many places.
        asns: &[19281, 42],
    },
    Provider {
        name: "OpenDNS",
        addresses: &["208.67.216.0/21", "2620:119:35::/48", "2620:119:53::/48"],
        asns: &[36692],
    },
    Provider {
        name: "AdGuard DNS",
        addresses: &["94.140.14.0/23", "2a10:50c0::/29"],
        asns: &[212772],
    },
    Provider {
        name: "NextDNS",
        addresses: &["45.90.28.0/22", "2a07:a8c0::/29", "2a07:a8c1::/32"],
        asns: &[34939],
    },
    Provider {
        name: "Mullvad DNS",
        addresses: &["194.242.2.0/24", "2a07:e340::/32"],
        asns: &[39351],
    },
];

fn contains(cidr: &str, ip: IpAddr) -> bool {
    let Some((net, len)) = cidr.split_once('/') else {
        return false;
    };
    let (Ok(net), Ok(len)) = (net.parse::<IpAddr>(), len.parse::<u32>()) else {
        return false;
    };
    match (net, ip) {
        (IpAddr::V4(n), IpAddr::V4(a)) if len <= 32 => {
            let mask = u32::MAX.checked_shl(32 - len).unwrap_or(0);
            u32::from(n) & mask == u32::from(a) & mask
        }
        (IpAddr::V6(n), IpAddr::V6(a)) if len <= 128 => {
            let mask = u128::MAX.checked_shl(128 - len).unwrap_or(0);
            u128::from(n) & mask == u128::from(a) & mask
        }
        _ => false,
    }
}

/// The provider a configured DNS server address belongs to.
pub fn by_address(address: &str) -> Option<&'static Provider> {
    let ip: IpAddr = address.trim().parse().ok()?;
    PROVIDERS
        .iter()
        .find(|p| p.addresses.iter().any(|c| contains(c, ip)))
}

/// The AS number in a network name as the test service gives it ("AS13335 CloudFlare Inc",
/// "13335").
pub fn asn_number(asn: &str) -> Option<u32> {
    let first = asn.split_whitespace().next()?;
    let digits = first
        .strip_prefix("AS")
        .or_else(|| first.strip_prefix("as"))
        .unwrap_or(first);
    digits.parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_providers_by_address() {
        assert_eq!(by_address("1.1.1.1").unwrap().name, "Cloudflare");
        assert_eq!(by_address("1.0.0.3").unwrap().name, "Cloudflare");
        assert_eq!(by_address("2606:4700:4700::1111").unwrap().name, "Cloudflare");
        assert_eq!(by_address("8.8.4.4").unwrap().name, "Google");
        assert_eq!(by_address("9.9.9.9").unwrap().name, "Quad9");
        assert_eq!(by_address("208.67.222.222").unwrap().name, "OpenDNS");
        assert_eq!(by_address("94.140.15.15").unwrap().name, "AdGuard DNS");
        assert!(by_address("8.8.8.9").is_none());
        assert!(by_address("10.0.0.1").is_none());
        assert!(by_address("fd00::1").is_none());
        assert!(by_address("not an address").is_none());
    }

    #[test]
    fn reads_asn_numbers() {
        assert_eq!(asn_number("AS13335 CloudFlare Inc"), Some(13335));
        assert_eq!(asn_number("13335"), Some(13335));
        assert_eq!(asn_number("Example VPN GmbH"), None);
        assert_eq!(asn_number(""), None);
    }

    #[test]
    fn matches_networks() {
        let cf = by_address("1.1.1.1").unwrap();
        assert!(cf.runs("AS13335 CloudFlare Inc"));
        assert!(cf.runs("13335"));
        assert!(cf.runs("Cloudflare, Inc."));
        assert!(!cf.runs("AS15169 Google LLC"));
        assert!(!cf.runs("Some ISP"));
        assert!(by_address("9.9.9.9").unwrap().runs("AS42 WoodyNet"));
    }
}
