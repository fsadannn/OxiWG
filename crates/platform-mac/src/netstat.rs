//! Parser for `netstat -rn` output, for the routes view. Plain text, so it is built and
//! tested on every system.

use oxiwg_platform::RouteEntry;

/// Rows of the `Internet:` and `Internet6:` sections.
pub fn parse(out: &str) -> Vec<RouteEntry> {
    let mut v6 = false;
    let mut rows = Vec::new();
    for line in out.lines() {
        let line = line.trim();
        match line {
            "Internet:" => v6 = false,
            "Internet6:" => v6 = true,
            _ if line.is_empty() || line.starts_with("Routing tables") || line.starts_with("Destination") => {
            }
            _ => {
                let cols: Vec<&str> = line.split_whitespace().collect();
                if cols.len() < 4 {
                    continue;
                }
                let (dst, gw, netif) = (cols[0], cols[1], cols[3]);
                let destination = match dst {
                    "default" if v6 => "::/0".to_owned(),
                    "default" => "0.0.0.0/0".to_owned(),
                    d => d.to_owned(),
                };
                // On-link entries show `link#N` or the neighbour's MAC address instead of a
                // next hop.
                let gateway = (!gw.starts_with("link#") && !is_mac(gw)).then(|| gw.to_owned());
                rows.push(RouteEntry {
                    destination,
                    gateway,
                    interface: netif.to_owned(),
                    metric: None,
                    table: None,
                });
            }
        }
    }
    rows
}

fn is_mac(s: &str) -> bool {
    let parts: Vec<&str> = s.split(':').collect();
    parts.len() == 6
        && parts
            .iter()
            .all(|p| !p.is_empty() && p.len() <= 2 && p.chars().all(|c| c.is_ascii_hexdigit()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_both_sections() {
        let out = "Routing tables

Internet:
Destination        Gateway            Flags               Netif Expire
default            192.168.1.1        UGScg                 en0
10.0.0/24          link#20            UCS                 utun4
192.168.1.1/32     link#11            UCS                   en0      !
192.168.1.20       a4:83:e7:1:2:3     UHLWIi                en0   1185

Internet6:
Destination                             Gateway                         Flags               Netif Expire
default                                 fe80::%utun0                    UGcIg               utun0
fd00::/64                               link#20                         UC                  utun4
";
        let r = parse(out);
        assert_eq!(r.len(), 6);
        assert_eq!(r[0].destination, "0.0.0.0/0");
        assert_eq!(r[0].gateway.as_deref(), Some("192.168.1.1"));
        assert_eq!(r[1].gateway, None);
        assert_eq!(r[1].interface, "utun4");
        assert_eq!(r[3].gateway, None, "a MAC is not a next hop");
        assert_eq!(r[4].destination, "::/0");
        assert_eq!(r[4].gateway.as_deref(), Some("fe80::%utun0"));
        assert_eq!(r[5].gateway, None);
    }
}
