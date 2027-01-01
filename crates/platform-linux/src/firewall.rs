//! Kill switch and DNS protection with nftables: a dedicated `inet oxiwg` table that is
//! replaced atomically on every change and deleted on disable.

use std::net::{IpAddr, SocketAddr};

use ipnet::IpNet;

use oxiwg_platform::{Firewall, FirewallPolicy, LOCAL_IPV6, Result};
use tracing::info;

use crate::cmd::run_stdin;

const TABLE: &str = "oxiwg";

#[derive(Debug, Default)]
pub struct NftFirewall {
    enabled: bool,
}

fn set<T: ToString>(items: &[T]) -> String {
    format!(
        "{{ {} }}",
        items
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(", ")
    )
}

/// DNS protection rules for one family: port 53 only towards `servers`.
fn dns_rules(out: &mut Vec<String>, family: &str, servers: &[IpAddr]) {
    let (nf, addr) = if family == "ip" {
        ("ipv4", "ip")
    } else {
        ("ipv6", "ip6")
    };
    if servers.is_empty() {
        out.push(format!(
            "meta nfproto {nf} meta l4proto {{ tcp, udp }} th dport 53 drop"
        ));
    } else {
        out.push(format!(
            "meta nfproto {nf} meta l4proto {{ tcp, udp }} th dport 53 {addr} daddr != {} drop",
            set(servers)
        ));
    }
}

fn endpoint_rule(ep: &SocketAddr) -> String {
    let family = if ep.is_ipv4() { "ip" } else { "ip6" };
    format!("{family} daddr {} udp dport {} accept", ep.ip(), ep.port())
}

/// Builds the `nft` script for the policy.
pub fn ruleset(policy: &FirewallPolicy) -> String {
    let mut rules = vec!["oif \"lo\" accept".to_owned()];
    if let Some(servers) = &policy.dns_servers {
        rules.extend(policy.endpoints_on_dns_port().map(endpoint_rule));
        // Allowed adapters (e.g. another VPN client's) keep their own DNS.
        for i in &policy.allowed_interfaces {
            rules.push(format!("oif {i} meta l4proto {{ tcp, udp }} th dport 53 accept"));
        }
        let (v4, v6): (Vec<IpAddr>, Vec<IpAddr>) = servers.iter().partition(|ip| ip.is_ipv4());
        dns_rules(&mut rules, "ip", &v4);
        dns_rules(&mut rules, "ip6", &v6);
    }
    if policy.kill_switch {
        rules.push(format!("oif {} accept", policy.tunnel_interface));
        for i in &policy.allowed_interfaces {
            rules.push(format!("oif {i} accept"));
        }
        rules.extend(policy.allowed_endpoints.iter().map(endpoint_rule));
        let (v4, v6): (Vec<&IpNet>, Vec<&IpNet>) =
            policy.allowed_networks.iter().partition(|n| n.addr().is_ipv4());
        if !v4.is_empty() {
            rules.push(format!("ip daddr {} accept", set(&v4)));
        }
        if !v6.is_empty() {
            rules.push(format!("ip6 daddr {} accept", set(&v6)));
        }
        // The minimum for the physical network to keep working: DHCP and IPv6 neighbor discovery.
        rules.push("udp sport 68 udp dport 67 accept".into());
        rules.push("udp sport 546 udp dport 547 accept".into());
        rules
            .push("icmpv6 type { nd-router-solicit, nd-neighbor-solicit, nd-neighbor-advert } accept".into());
    }
    if policy.block_ipv6 && !policy.kill_switch {
        for i in std::iter::once(&policy.tunnel_interface).chain(&policy.allowed_interfaces) {
            rules.push(format!("oif {i} accept"));
        }
        let v6 = policy.allowed_endpoints.iter().filter(|e| e.is_ipv6());
        rules.extend(v6.map(endpoint_rule));
        rules.push(format!("ip6 daddr {} accept", set(&LOCAL_IPV6)));
        // Reject, not drop: programs fall back to IPv4 at once instead of waiting.
        rules.push("meta nfproto ipv6 reject with icmpv6 type admin-prohibited".into());
    }
    let policy_word = if policy.kill_switch { "drop" } else { "accept" };
    let body: String = rules.iter().map(|r| format!("        {r}\n")).collect();
    // Creating and deleting first makes the replace work whether or not the table exists, in one transaction.
    format!(
        "table inet {TABLE} {{}}\ndelete table inet {TABLE}\ntable inet {TABLE} {{\n    chain output {{\n        type filter hook output priority 0; policy {policy_word};\n{body}    }}\n}}\n"
    )
}

const DELETE: &str = "table inet oxiwg {}\ndelete table inet oxiwg\n";

/// Deletes the `inet oxiwg` table if a previous run left it behind.
pub fn remove_stale() -> Result<()> {
    if crate::cmd::run("nft", &["list", "table", "inet", TABLE]).is_ok() {
        info!("removing leftover nftables rules");
        run_stdin("nft", &["-f", "-"], DELETE)?;
    }
    Ok(())
}

impl Firewall for NftFirewall {
    fn enable(&mut self, policy: &FirewallPolicy) -> Result<()> {
        run_stdin("nft", &["-f", "-"], &ruleset(policy))?;
        self.enabled = true;
        info!(
            kill_switch = policy.kill_switch,
            dns = policy.dns_servers.is_some(),
            ipv6_blocked = policy.block_ipv6,
            "nftables rules applied"
        );
        Ok(())
    }

    fn disable(&mut self) -> Result<()> {
        if std::mem::take(&mut self.enabled) {
            run_stdin("nft", &["-f", "-"], DELETE)?;
        }
        Ok(())
    }

    fn is_enabled(&self) -> bool {
        self.enabled
    }
}

impl Drop for NftFirewall {
    fn drop(&mut self) {
        let _ = self.disable();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_wireguard_server_on_the_dns_port_is_reachable() {
        let p = FirewallPolicy {
            allowed_endpoints: vec![
                "203.0.113.10:53".parse().unwrap(),
                "203.0.113.11:51820".parse().unwrap(),
            ],
            dns_servers: Some(vec!["10.0.0.1".parse().unwrap()]),
            ..Default::default()
        };
        let r = ruleset(&p);
        let server = r.find("ip daddr 203.0.113.10 udp dport 53 accept").unwrap();
        assert!(server < r.find("th dport 53 ip daddr").unwrap());
        assert!(!r.contains("203.0.113.11"));
    }

    #[test]
    fn kill_switch_ruleset() {
        let p = FirewallPolicy {
            kill_switch: true,
            tunnel_interface: 9,
            allowed_interfaces: vec![12],
            allowed_endpoints: vec!["203.0.113.10:51820".parse().unwrap()],
            dns_servers: Some(vec!["10.0.0.1".parse().unwrap()]),
            allowed_networks: vec!["192.168.0.0/16".parse().unwrap(), "fe80::/10".parse().unwrap()],
            block_ipv6: true,
        };
        let r = ruleset(&p);
        assert!(r.contains("policy drop;"));
        // The kill switch blocks IPv6 already.
        assert!(!r.contains("reject"));
        assert!(r.contains("ip daddr { 192.168.0.0/16 } accept"));
        assert!(r.contains("ip6 daddr { fe80::/10 } accept"));
        assert!(r.contains("oif 9 accept") && r.contains("oif 12 accept"));
        assert!(r.contains("ip daddr 203.0.113.10 udp dport 51820 accept"));
        assert!(r.contains("th dport 53 ip daddr != { 10.0.0.1 } drop"));
        // The allowed adapter's DNS passes before the DNS block.
        let allowed_dns = r
            .find("oif 12 meta l4proto { tcp, udp } th dport 53 accept")
            .unwrap();
        assert!(allowed_dns < r.find("th dport 53 ip daddr").unwrap());
        // Without IPv6 servers, all DNS over IPv6 is blocked.
        assert!(r.contains("meta nfproto ipv6 meta l4proto { tcp, udp } th dport 53 drop"));
    }

    #[test]
    fn dns_protection_only_keeps_policy_accept() {
        let p = FirewallPolicy {
            dns_servers: Some(vec![]),
            ..Default::default()
        };
        let r = ruleset(&p);
        assert!(r.contains("policy accept;"));
        assert!(!r.contains("oif 0 accept"));
        assert!(!r.contains("reject"));
    }

    #[test]
    fn blocks_ipv6_outside_an_ipv4_only_tunnel() {
        let p = FirewallPolicy {
            block_ipv6: true,
            tunnel_interface: 9,
            allowed_interfaces: vec![12],
            allowed_endpoints: vec![
                "203.0.113.10:51820".parse().unwrap(),
                "[2001:db8::1]:51820".parse().unwrap(),
            ],
            ..Default::default()
        };
        assert!(!p.is_noop());
        let r = ruleset(&p);
        assert!(r.contains("policy accept;"));
        let reject = r.find("meta nfproto ipv6 reject").unwrap();
        for allowed in [
            "oif 9 accept",
            "oif 12 accept",
            "ip6 daddr 2001:db8::1 udp dport 51820 accept",
            "ip6 daddr { fc00::/7, fe80::/10, ff00::/8 } accept",
        ] {
            assert!(r.find(allowed).unwrap() < reject, "{allowed}");
        }
        // IPv4 is the tunnel's business.
        assert!(!r.contains("ip daddr"));
    }
}
