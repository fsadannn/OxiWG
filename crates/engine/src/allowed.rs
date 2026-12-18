use std::net::IpAddr;

use ipnet::IpNet;

/// `AllowedIPs` table: decides which peer each packet goes to (longest prefix wins).
#[derive(Debug, Clone, Default)]
pub struct AllowedIps {
    /// Sorted from longest to shortest prefix.
    entries: Vec<(IpNet, usize)>,
}

impl AllowedIps {
    pub fn insert(&mut self, net: IpNet, peer: usize) {
        let net = net.trunc();
        self.entries.retain(|(n, _)| *n != net); // like WireGuard: the last one wins
        let pos = self
            .entries
            .partition_point(|(n, _)| n.prefix_len() >= net.prefix_len());
        self.entries.insert(pos, (net, peer));
    }

    pub fn lookup(&self, ip: IpAddr) -> Option<usize> {
        self.entries
            .iter()
            .find(|(n, _)| n.contains(&ip))
            .map(|&(_, p)| p)
    }

    /// `true` if `ip` is allowed as a source for `peer` (inbound filter).
    pub fn allows(&self, peer: usize, ip: IpAddr) -> bool {
        self.lookup(ip) == Some(peer)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn longest_prefix_wins() {
        let mut t = AllowedIps::default();
        t.insert("0.0.0.0/0".parse().unwrap(), 0);
        t.insert("10.1.0.0/16".parse().unwrap(), 1);
        t.insert("10.1.3.0/24".parse().unwrap(), 2);
        assert_eq!(t.lookup("10.1.3.5".parse().unwrap()), Some(2));
        assert_eq!(t.lookup("10.1.9.9".parse().unwrap()), Some(1));
        assert_eq!(t.lookup("8.8.8.8".parse().unwrap()), Some(0));
        assert_eq!(t.lookup("::1".parse().unwrap()), None);
        assert!(t.allows(1, "10.1.9.9".parse().unwrap()));
        assert!(!t.allows(0, "10.1.9.9".parse().unwrap()));
    }

    #[test]
    fn same_network_moves_to_last_peer() {
        let mut t = AllowedIps::default();
        t.insert("10.0.0.0/8".parse().unwrap(), 0);
        t.insert("10.0.0.1/8".parse().unwrap(), 1);
        assert_eq!(t.lookup("10.2.3.4".parse().unwrap()), Some(1));
    }
}
