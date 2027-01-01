//! pf rules for the kill switch and DNS protection. Pure text generation, so it builds and
//! is tested on every OS; `firewall.rs` loads the result on macOS.
//!
//! Every rule is `quick`, so the first match wins and the order below is the priority:
//! loopback, a WireGuard server on the DNS port, DNS protection (allowed adapters keep their DNS), then (kill switch only) the tunnel, allowed adapters,
//! endpoints, DHCP and IPv6 neighbor discovery, and finally block everything else.

use std::net::{IpAddr, SocketAddr};

use oxiwg_platform::{FirewallPolicy, LOCAL_IPV6};

fn list<T: ToString>(items: &[T]) -> String {
    let items: Vec<String> = items.iter().map(ToString::to_string).collect();
    format!("{{ {} }}", items.join(", "))
}

/// DNS protection for one family (`inet` or `inet6`): port 53 only towards the tunnel's servers,
/// and with the kill switch only through `tunnel`.
fn dns_rules(out: &mut Vec<String>, family: &str, servers: &[IpAddr], policy: &FirewallPolicy, tunnel: &str) {
    let (inside, anywhere): (Vec<IpAddr>, Vec<IpAddr>) =
        servers.iter().partition(|ip| policy.only_through_tunnel(**ip));
    for (servers, on) in [(inside, format!("on {tunnel} ")), (anywhere, String::new())] {
        if !servers.is_empty() {
            out.push(format!(
                "pass out quick {on}{family} proto {{ tcp, udp }} from any to {} port 53",
                list(&servers)
            ));
        }
    }
    out.push(format!(
        "block drop out quick {family} proto {{ tcp, udp }} from any to any port 53"
    ));
}

fn endpoint_rule(ep: &SocketAddr) -> String {
    let family = if ep.is_ipv4() { "inet" } else { "inet6" };
    format!(
        "pass out quick {family} proto udp from any to {} port {}",
        ep.ip(),
        ep.port()
    )
}

/// Builds the anchor ruleset. `tunnel` and `allowed` are interface names (`utun5`, `en0`…).
pub fn ruleset(policy: &FirewallPolicy, tunnel: &str, allowed: &[String]) -> String {
    let mut rules = vec!["pass out quick on lo0 all".to_owned()];
    if let Some(servers) = &policy.dns_servers {
        rules.extend(policy.endpoints_on_dns_port().map(endpoint_rule));
        // Allowed adapters (e.g. another VPN client's) keep their own DNS.
        rules.extend(
            allowed
                .iter()
                .map(|i| format!("pass out quick on {i} proto {{ tcp, udp }} from any to any port 53")),
        );
        let (v4, v6): (Vec<IpAddr>, Vec<IpAddr>) = servers.iter().partition(|ip| ip.is_ipv4());
        dns_rules(&mut rules, "inet", &v4, policy, tunnel);
        dns_rules(&mut rules, "inet6", &v6, policy, tunnel);
    }
    if policy.kill_switch {
        rules.push(format!("pass out quick on {tunnel} all"));
        rules.extend(allowed.iter().map(|i| format!("pass out quick on {i} all")));
        rules.extend(policy.allowed_endpoints.iter().map(endpoint_rule));
        if !policy.allowed_networks.is_empty() {
            rules.push(format!(
                "pass out quick from any to {}",
                list(&policy.allowed_networks)
            ));
        }
        // The minimum for the physical network to keep working: DHCP and IPv6 neighbor discovery.
        rules.push("pass out quick inet proto udp from any port 68 to any port 67".into());
        rules.push("pass out quick inet6 proto udp from any port 546 to any port 547".into());
        rules.push(
            "pass out quick inet6 proto icmp6 from any to any icmp6-type { routersol, neighbrsol, neighbradv }"
                .into(),
        );
        rules.push("block drop out quick all".into());
    }
    if policy.block_ipv6 && !policy.kill_switch {
        rules.push(format!("pass out quick on {tunnel} inet6 all"));
        rules.extend(allowed.iter().map(|i| format!("pass out quick on {i} inet6 all")));
        let v6 = policy.allowed_endpoints.iter().filter(|e| e.is_ipv6());
        rules.extend(v6.map(endpoint_rule));
        rules.push(format!("pass out quick inet6 from any to {}", list(&LOCAL_IPV6)));
        // Return, not drop: programs fall back to IPv4 at once instead of waiting.
        rules.push("block return out quick inet6 all".into());
    }
    rules.iter().map(|r| format!("{r}\n")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kill_switch_ruleset() {
        let p = FirewallPolicy {
            kill_switch: true,
            tunnel_interface: 9,
            allowed_interfaces: vec![12],
            allowed_endpoints: vec![
                "203.0.113.10:51820".parse().unwrap(),
                "[2001:db8::1]:443".parse().unwrap(),
            ],
            dns_servers: Some(vec!["10.0.0.1".parse().unwrap()]),
            allowed_networks: vec!["192.168.0.0/16".parse().unwrap(), "fe80::/10".parse().unwrap()],
            block_ipv6: true,
        };
        let r = ruleset(&p, "utun5", &["en7".into()]);
        assert!(r.contains("pass out quick from any to { 192.168.0.0/16, fe80::/10 }"));
        let lines: Vec<&str> = r.lines().collect();
        assert_eq!(lines.first(), Some(&"pass out quick on lo0 all"));
        assert_eq!(lines.last(), Some(&"block drop out quick all"));
        assert!(r.contains("pass out quick on utun5 all") && r.contains("pass out quick on en7 all"));
        assert!(r.contains("pass out quick inet proto udp from any to 203.0.113.10 port 51820"));
        assert!(r.contains("pass out quick inet6 proto udp from any to 2001:db8::1 port 443"));
        // Only through the tunnel, also while it is being rebuilt.
        assert!(
            r.contains("pass out quick on utun5 inet proto { tcp, udp } from any to { 10.0.0.1 } port 53")
        );
        assert!(!r.contains("pass out quick inet proto { tcp, udp }"));
        // DNS rules come before the tunnel pass, so DNS can't escape to another server even through it.
        let block_dns = lines
            .iter()
            .position(|l| l.starts_with("block drop out quick inet proto"))
            .unwrap();
        let tunnel = lines
            .iter()
            .position(|l| *l == "pass out quick on utun5 all")
            .unwrap();
        assert!(block_dns < tunnel);
        // The allowed adapter's DNS passes before the DNS block.
        let allowed_dns = lines
            .iter()
            .position(|l| *l == "pass out quick on en7 proto { tcp, udp } from any to any port 53")
            .unwrap();
        assert!(allowed_dns < block_dns);
        // Without IPv6 servers, all DNS over IPv6 is blocked.
        assert!(r.contains("block drop out quick inet6 proto { tcp, udp } from any to any port 53"));
        assert!(!r.contains("inet6 proto { tcp, udp } from any to {"));
    }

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
        let r = ruleset(&p, "utun5", &[]);
        let server = r
            .find("pass out quick inet proto udp from any to 203.0.113.10 port 53")
            .unwrap();
        assert!(server < r.find("block drop out quick inet proto").unwrap());
        assert!(!r.contains("203.0.113.11"));
    }

    #[test]
    fn a_dns_server_of_the_allowed_local_network_is_reachable() {
        let p = FirewallPolicy {
            kill_switch: true,
            dns_servers: Some(vec!["10.0.0.1".parse().unwrap(), "192.168.1.1".parse().unwrap()]),
            allowed_networks: vec!["192.168.0.0/16".parse().unwrap()],
            ..Default::default()
        };
        let r = ruleset(&p, "utun5", &[]);
        assert!(r.contains("on utun5 inet proto { tcp, udp } from any to { 10.0.0.1 } port 53"));
        assert!(r.contains("pass out quick inet proto { tcp, udp } from any to { 192.168.1.1 } port 53"));
    }

    #[test]
    fn dns_protection_only_blocks_nothing_else() {
        let p = FirewallPolicy {
            dns_servers: Some(vec!["10.0.0.1".parse().unwrap()]),
            ..Default::default()
        };
        let r = ruleset(&p, "utun5", &[]);
        assert!(!r.contains("block drop out quick all"));
        assert!(!r.contains("utun5"));
        assert!(r.contains("port 53"));
    }

    #[test]
    fn blocks_ipv6_outside_an_ipv4_only_tunnel() {
        let p = FirewallPolicy {
            block_ipv6: true,
            allowed_endpoints: vec![
                "203.0.113.10:51820".parse().unwrap(),
                "[2001:db8::1]:51820".parse().unwrap(),
            ],
            ..Default::default()
        };
        assert_eq!(
            ruleset(&p, "utun5", &["en7".into()]),
            "pass out quick on lo0 all\n\
             pass out quick on utun5 inet6 all\n\
             pass out quick on en7 inet6 all\n\
             pass out quick inet6 proto udp from any to 2001:db8::1 port 51820\n\
             pass out quick inet6 from any to { fc00::/7, fe80::/10, ff00::/8 }\n\
             block return out quick inet6 all\n"
        );
    }
}
