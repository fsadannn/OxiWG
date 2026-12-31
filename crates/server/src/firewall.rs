//! Keeps the devices of the VPN from reaching each other, in an nftables table of its own.
//!
//! In nftables, what one table accepts still goes through the others, and what one drops is
//! dropped. So this can only take away: whatever other rules there are (iptables included), they
//! go on deciding about everything else. It only looks at what comes from the interface and goes
//! back into it: the way out to the Internet and to the server itself isn't touched.

use std::collections::BTreeMap;

use ipnet::IpNet;
use sha2::{Digest, Sha256};

use crate::error::Result;
use crate::live::run;
use crate::settings::Isolation;

/// A device as far as isolation goes: whose it is, and its networks.
pub(crate) type Owned<'a> = (Option<&'a str>, &'a [IpNet]);

fn table(interface: &str) -> String {
    // Names of interfaces can have characters that nftables doesn't take.
    let plain = |c: char| {
        if c.is_ascii_alphanumeric() {
            c.to_string()
        } else {
            format!("_{:x}_", u32::from(c))
        }
    };
    format!(
        "oxiwg_server_{}",
        interface.chars().map(plain).collect::<String>()
    )
}

/// Rules that let the devices of each person reach each other.
fn people(devices: &[Owned<'_>]) -> String {
    let mut people: BTreeMap<String, Vec<IpNet>> = BTreeMap::new();
    for (person, nets) in devices {
        if let Some(person) = person {
            people.entry(person.to_lowercase()).or_default().extend(*nets);
        }
    }
    let mut rules = String::new();
    for nets in people.values() {
        // nftables doesn't take networks that overlap.
        let nets = IpNet::aggregate(nets);
        for (family, v4) in [("ip", true), ("ip6", false)] {
            let nets = nets.iter().filter(|n| n.addr().is_ipv4() == v4);
            let set = nets.map(ToString::to_string).collect::<Vec<_>>().join(", ");
            if !set.is_empty() {
                rules += &format!("    {family} saddr {{ {set} }} {family} daddr {{ {set} }} accept\n");
            }
        }
    }
    rules
}

/// The table for `nft`, and the name of an empty chain in it that tells which rules it has.
pub(crate) fn rules(interface: &str, isolate: Isolation, devices: &[Owned<'_>]) -> Option<(String, String)> {
    let people = match isolate {
        Isolation::Off => return None,
        Isolation::People => people(devices),
        Isolation::Devices => String::new(),
    };
    let chain = format!(
        "  chain forward {{\n    type filter hook forward priority -10; policy accept;\n    \
         iifname != \"{interface}\" accept\n    oifname != \"{interface}\" accept\n    \
         ct status dnat accept comment \"ports forwarded on purpose\"\n{people}    drop\n  }}\n"
    );
    let digest = Sha256::digest(&chain);
    let mark = digest
        .iter()
        .take(8)
        .fold("rules_".to_owned(), |s, b| s + &format!("{b:02x}"));
    let table = table(interface);
    // All in one step, so there is no moment without rules.
    let text = format!(
        "add table inet {table}\ndelete table inet {table}\ntable inet {table} {{\n  chain {mark} {{ }}\n{chain}}}\n"
    );
    Some((text, mark))
}

pub(crate) fn has(interface: &str, mark: &str) -> bool {
    let args = ["list", "chain", "inet", &table(interface), mark];
    run("nft", &args, None).is_ok()
}

pub(crate) fn set(text: &str) -> Result<()> {
    run("nft", &["-f", "-"], Some(text)).map(drop)
}

pub(crate) fn clear(interface: &str) -> Result<()> {
    let table = table(interface);
    set(&format!("add table inet {table}\ndelete table inet {table}\n"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lets_each_person_reach_their_own() {
        let nets = |list: &[&str]| list.iter().map(|n| n.parse().unwrap()).collect::<Vec<IpNet>>();
        let (a, b, c) = (
            nets(&["10.8.0.2/32", "fd00::2/128"]),
            nets(&["10.8.0.4/32", "192.168.7.0/24", "192.168.7.9/32"]),
            nets(&["10.8.0.9/32"]),
        );
        let devices: [Owned<'_>; 3] = [(Some("Ana"), &a), (Some("ana"), &b), (None, &c)];
        let (text, mark) = rules("wg0", Isolation::People, &devices).unwrap();
        let set = "{ 10.8.0.2/32, 10.8.0.4/32, 192.168.7.0/24 }";
        assert!(
            text.contains(&format!("ip saddr {set} ip daddr {set} accept")),
            "{text}"
        );
        assert!(text.contains("ip6 saddr { fd00::2/128 }") && !text.contains("10.8.0.9"));
        let (all, other) = rules("wg0", Isolation::Devices, &devices).unwrap();
        assert!(!all.contains("saddr") && mark != other);
        assert!(rules("wg0", Isolation::Off, &devices).is_none());
        assert_eq!(table("wg-a.1"), "oxiwg_server_wg_2d_a_2e_1");
    }
}
