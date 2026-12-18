//! Ethernet frames, ARP and ICMPv6 Neighbor Discovery: only the few messages the virtual
//! gateway needs, parsed and built by hand.

use std::net::{Ipv4Addr, Ipv6Addr};

pub type Mac = [u8; 6];

/// The virtual gateway's MAC: locally administered, unicast ("\x02oxiwg").
pub const GATEWAY_MAC: Mac = [0x02, 0x6f, 0x78, 0x69, 0x77, 0x67];

pub const ETH_HEADER: usize = 14;
pub const ETHERTYPE_IPV4: u16 = 0x0800;
pub const ETHERTYPE_ARP: u16 = 0x0806;
pub const ETHERTYPE_IPV6: u16 = 0x86dd;

const ICMPV6: u8 = 58;
const NEIGHBOR_SOLICITATION: u8 = 135;
const NEIGHBOR_ADVERTISEMENT: u8 = 136;

/// Writes an Ethernet header into `out[..14]`.
pub fn write_header(out: &mut [u8], dst: Mac, src: Mac, ethertype: u16) {
    out[0..6].copy_from_slice(&dst);
    out[6..12].copy_from_slice(&src);
    out[12..14].copy_from_slice(&ethertype.to_be_bytes());
}

pub fn ethertype(frame: &[u8]) -> Option<u16> {
    Some(u16::from_be_bytes(frame.get(12..14)?.try_into().ok()?))
}

/// Length of the IP packet at the start of `payload`, from its own header: Ethernet pads short
/// frames, and the padding must not reach WireGuard.
pub fn ip_len(payload: &[u8]) -> Option<usize> {
    let len = match payload.first()? >> 4 {
        4 => usize::from(u16::from_be_bytes(payload.get(2..4)?.try_into().ok()?)),
        6 => 40 + usize::from(u16::from_be_bytes(payload.get(4..6)?.try_into().ok()?)),
        _ => return None,
    };
    (len <= payload.len()).then_some(len)
}

/// An ARP request for an IPv4 address on Ethernet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ArpRequest {
    pub sender_mac: Mac,
    pub sender_ip: Ipv4Addr,
    pub target_ip: Ipv4Addr,
}

/// Parses an ARP request (`payload` is what follows the Ethernet header).
pub fn parse_arp_request(payload: &[u8]) -> Option<ArpRequest> {
    let p = payload.get(..28)?;
    // Ethernet hardware (1), IPv4 protocol, 6-byte MACs, 4-byte addresses, operation 1 (request).
    if p[0..8] != [0, 1, 0x08, 0x00, 6, 4, 0, 1] {
        return None;
    }
    Some(ArpRequest {
        sender_mac: p[8..14].try_into().ok()?,
        sender_ip: Ipv4Addr::from(<[u8; 4]>::try_from(&p[14..18]).ok()?),
        target_ip: Ipv4Addr::from(<[u8; 4]>::try_from(&p[24..28]).ok()?),
    })
}

/// A full Ethernet frame answering `req`: `target_ip` is at `mac`.
pub fn arp_reply(req: &ArpRequest, mac: Mac) -> Vec<u8> {
    let mut f = vec![0u8; ETH_HEADER + 28];
    write_header(&mut f, req.sender_mac, mac, ETHERTYPE_ARP);
    let p = &mut f[ETH_HEADER..];
    p[0..8].copy_from_slice(&[0, 1, 0x08, 0x00, 6, 4, 0, 2]);
    p[8..14].copy_from_slice(&mac);
    p[14..18].copy_from_slice(&req.target_ip.octets());
    p[18..24].copy_from_slice(&req.sender_mac);
    p[24..28].copy_from_slice(&req.sender_ip.octets());
    f
}

/// An IPv6 Neighbor Solicitation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NeighborSolicitation {
    pub source: Ipv6Addr,
    pub target: Ipv6Addr,
}

/// Parses a Neighbor Solicitation (`payload` is the IPv6 packet).
pub fn parse_neighbor_solicitation(payload: &[u8]) -> Option<NeighborSolicitation> {
    // Fixed IPv6 header (no extension headers: NDP never uses them), hop limit 255 (RFC 4861).
    if payload.len() < 40 + 24 || payload[0] >> 4 != 6 || payload[6] != ICMPV6 || payload[7] != 255 {
        return None;
    }
    let icmp = &payload[40..];
    if icmp[0] != NEIGHBOR_SOLICITATION || icmp[1] != 0 {
        return None;
    }
    Some(NeighborSolicitation {
        source: Ipv6Addr::from(<[u8; 16]>::try_from(&payload[8..24]).ok()?),
        target: Ipv6Addr::from(<[u8; 16]>::try_from(&icmp[8..24]).ok()?),
    })
}

/// RFC 1071 checksum over the IPv6 pseudo-header and the ICMPv6 message.
fn icmpv6_checksum(src: &Ipv6Addr, dst: &Ipv6Addr, icmp: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut add = |bytes: &[u8]| {
        for chunk in bytes.chunks(2) {
            let word = u16::from_be_bytes([chunk[0], *chunk.get(1).unwrap_or(&0)]);
            sum += u32::from(word);
        }
    };
    add(&src.octets());
    add(&dst.octets());
    add(&(icmp.len() as u32).to_be_bytes());
    add(&[0, 0, 0, ICMPV6]);
    add(icmp);
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// A full Ethernet frame with the Neighbor Advertisement answering `ns`: `target` is at `mac`,
/// a router (so the system may use it as a next hop).
pub fn neighbor_advertisement(ns: &NeighborSolicitation, from_mac: Mac, to_mac: Mac) -> Vec<u8> {
    let icmp_len = 32;
    let mut f = vec![0u8; ETH_HEADER + 40 + icmp_len];
    write_header(&mut f, to_mac, from_mac, ETHERTYPE_IPV6);
    let ip = &mut f[ETH_HEADER..];
    ip[0] = 0x60;
    ip[4..6].copy_from_slice(&(icmp_len as u16).to_be_bytes());
    ip[6] = ICMPV6;
    ip[7] = 255;
    ip[8..24].copy_from_slice(&ns.target.octets());
    ip[24..40].copy_from_slice(&ns.source.octets());
    let icmp = &mut ip[40..];
    icmp[0] = NEIGHBOR_ADVERTISEMENT;
    // Router, Solicited, Override.
    icmp[4] = 0xe0;
    icmp[8..24].copy_from_slice(&ns.target.octets());
    // Option 2: target link-layer address, length 1 (8 bytes).
    icmp[24] = 2;
    icmp[25] = 1;
    icmp[26..32].copy_from_slice(&from_mac);
    let sum = icmpv6_checksum(&ns.target, &ns.source, icmp);
    icmp[2..4].copy_from_slice(&sum.to_be_bytes());
    f
}

#[cfg(test)]
mod tests {
    use super::*;

    const HOST: Mac = [0x00, 0xff, 0xa8, 0x88, 0x53, 0x0b];

    fn arp_request(sender: [u8; 4], target: [u8; 4]) -> Vec<u8> {
        let mut p = vec![0, 1, 0x08, 0x00, 6, 4, 0, 1];
        p.extend(HOST);
        p.extend(sender);
        p.extend([0; 6]);
        p.extend(target);
        p.extend([0; 18]); // Ethernet padding up to the minimum frame size
        p
    }

    #[test]
    fn arp_request_and_reply() {
        let req = parse_arp_request(&arp_request([10, 0, 0, 2], [10, 0, 0, 1])).unwrap();
        assert_eq!(req.sender_ip, Ipv4Addr::new(10, 0, 0, 2));
        assert_eq!(req.target_ip, Ipv4Addr::new(10, 0, 0, 1));
        let reply = arp_reply(&req, GATEWAY_MAC);
        assert_eq!(&reply[0..6], &HOST);
        assert_eq!(&reply[6..12], &GATEWAY_MAC);
        assert_eq!(ethertype(&reply), Some(ETHERTYPE_ARP));
        let p = &reply[ETH_HEADER..];
        assert_eq!(&p[6..8], &[0, 2]);
        assert_eq!(&p[8..14], &GATEWAY_MAC);
        assert_eq!(&p[14..18], &[10, 0, 0, 1]);
        assert_eq!(&p[18..24], &HOST);
        assert_eq!(&p[24..28], &[10, 0, 0, 2]);
    }

    #[test]
    fn arp_reply_is_not_a_request() {
        let mut p = arp_request([10, 0, 0, 2], [10, 0, 0, 1]);
        p[7] = 2;
        assert_eq!(parse_arp_request(&p), None);
    }

    #[test]
    fn ip_len_ignores_padding() {
        let mut v4 = vec![0x45, 0, 0, 28];
        v4.resize(46, 0);
        assert_eq!(ip_len(&v4), Some(28));
        let mut v6 = vec![0x60, 0, 0, 0, 0, 8];
        v6.resize(60, 0);
        assert_eq!(ip_len(&v6), Some(48));
        assert_eq!(ip_len(&[0x45, 0, 0, 200]), None, "longer than the frame");
    }

    fn solicitation(src: Ipv6Addr, target: Ipv6Addr) -> Vec<u8> {
        let mut ip = vec![0x60, 0, 0, 0, 0, 32, ICMPV6, 255];
        ip.extend(src.octets());
        // Solicited-node multicast destination.
        ip.extend("ff02::1:ff00:1".parse::<Ipv6Addr>().unwrap().octets());
        let mut icmp = vec![NEIGHBOR_SOLICITATION, 0, 0, 0, 0, 0, 0, 0];
        icmp.extend(target.octets());
        icmp.extend([1, 1]);
        icmp.extend(HOST);
        ip.extend(icmp);
        ip
    }

    #[test]
    fn neighbor_solicitation_and_advertisement() {
        let src: Ipv6Addr = "fe80::2ff:a8ff:fe88:530b".parse().unwrap();
        let target: Ipv6Addr = "fe80::1".parse().unwrap();
        let ns = parse_neighbor_solicitation(&solicitation(src, target)).unwrap();
        assert_eq!((ns.source, ns.target), (src, target));

        let na = neighbor_advertisement(&ns, GATEWAY_MAC, HOST);
        assert_eq!(&na[0..6], &HOST);
        assert_eq!(ethertype(&na), Some(ETHERTYPE_IPV6));
        let ip = &na[ETH_HEADER..];
        assert_eq!(ip_len(ip), Some(ip.len()));
        assert_eq!(&ip[8..24], &target.octets());
        assert_eq!(&ip[24..40], &src.octets());
        let icmp = &ip[40..];
        assert_eq!(icmp[0], NEIGHBOR_ADVERTISEMENT);
        assert_eq!(&icmp[26..32], &GATEWAY_MAC);
        // A correct checksum makes the sum over the whole message (pseudo-header included) zero.
        assert_eq!(icmpv6_checksum(&target, &src, icmp), 0);
    }

    #[test]
    fn checksum_matches_a_known_value() {
        // Echo request fe80::1 -> fe80::2, id 1, seq 1, no data; value computed separately.
        let src: Ipv6Addr = "fe80::1".parse().unwrap();
        let dst: Ipv6Addr = "fe80::2".parse().unwrap();
        let icmp = [128, 0, 0, 0, 0, 1, 0, 1];
        assert_eq!(icmpv6_checksum(&src, &dst, &icmp), 0x82b6);
    }
}
