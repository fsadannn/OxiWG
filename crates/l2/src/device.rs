//! [`EthernetDevice`]: an IP [`Device`] over an Ethernet [`FrameDevice`].

use std::net::IpAddr;
use std::sync::Mutex;

use oxiwg_platform::{Device, EthernetLink, Result};
use tracing::{debug, trace};

use crate::frame::{
    ETH_HEADER, ETHERTYPE_ARP, ETHERTYPE_IPV4, ETHERTYPE_IPV6, GATEWAY_MAC, Mac, arp_reply, ethertype,
    ip_len, neighbor_advertisement, parse_arp_request, parse_neighbor_solicitation, write_header,
};

/// An Ethernet adapter: TAP-Windows6, or a Linux TAP.
pub trait FrameDevice: Send + Sync {
    /// Reads one Ethernet frame into `buf`. Like [`Device::read_packet`], returns `Ok(0)` when
    /// nothing arrives within a few hundred milliseconds.
    fn read_frame(&self, buf: &mut [u8]) -> Result<usize>;
    fn write_frame(&self, frame: &[u8]) -> Result<()>;
    /// The adapter's own MAC address (the system's side of the link).
    fn mac(&self) -> Mac;
    /// The adapter's IP MTU.
    fn mtu(&self) -> u16;
    /// Like [`Device::interrupt`]: ends a waiting `read_frame`.
    fn interrupt(&self) {}
}

/// Turns an Ethernet adapter into an IP device for the WireGuard core, playing the virtual
/// gateway on the link (see the crate docs).
pub struct EthernetDevice<F> {
    inner: F,
    /// The adapter's addresses: never answered for, or the system would see a conflict.
    own: Vec<IpAddr>,
    host_mac: Mac,
    frame: Mutex<Vec<u8>>,
    /// Buffer for frames going to the adapter, reused instead of one allocation per packet.
    out: Mutex<Vec<u8>>,
}

impl<F> std::fmt::Debug for EthernetDevice<F> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EthernetDevice")
            .field("own", &self.own)
            .field("host_mac", &self.host_mac)
            .finish_non_exhaustive()
    }
}

impl<F: FrameDevice> EthernetDevice<F> {
    pub fn new(inner: F, link: &EthernetLink) -> Self {
        let host_mac = inner.mac();
        EthernetDevice {
            own: link.addresses.iter().map(|n| n.addr()).collect(),
            host_mac,
            frame: Mutex::new(vec![0; ETH_HEADER + usize::from(u16::MAX)]),
            out: Mutex::new(Vec::with_capacity(ETH_HEADER + usize::from(u16::MAX))),
            inner,
        }
    }

    pub fn inner(&self) -> &F {
        &self.inner
    }

    /// Answers ARP and Neighbor Solicitations; everything else that isn't IP is dropped.
    fn control(&self, frame: &[u8]) -> Result<()> {
        let payload = &frame[ETH_HEADER..];
        match ethertype(frame) {
            Some(ETHERTYPE_ARP) => {
                let Some(req) = parse_arp_request(payload) else {
                    return Ok(());
                };
                // Probes (sender 0.0.0.0) and announcements (sender == target) check for
                // conflicts: answering them would make the system drop its own address.
                if req.sender_ip.is_unspecified()
                    || req.sender_ip == req.target_ip
                    || self.own.contains(&IpAddr::V4(req.target_ip))
                {
                    return Ok(());
                }
                trace!(target = %req.target_ip, "ARP reply");
                self.inner.write_frame(&arp_reply(&req, GATEWAY_MAC))
            }
            _ => Ok(()),
        }
    }

    /// Handles a Neighbor Solicitation; `false` if the packet is something else. Solicitations
    /// never go into the tunnel, answered or not.
    fn neighbor(&self, frame: &[u8], ip: &[u8]) -> Result<bool> {
        let Some(ns) = parse_neighbor_solicitation(ip) else {
            return Ok(false);
        };
        // Duplicate address detection (source ::) and our own addresses: stay silent.
        if !ns.source.is_unspecified() && !self.own.contains(&IpAddr::V6(ns.target)) {
            let asker: Mac = frame[6..12].try_into().expect("6 bytes");
            trace!(target = %ns.target, "neighbor advertisement");
            self.inner
                .write_frame(&neighbor_advertisement(&ns, GATEWAY_MAC, asker))?;
        }
        Ok(true)
    }
}

impl<F: FrameDevice> Device for EthernetDevice<F> {
    fn read_packet(&self, buf: &mut [u8]) -> Result<usize> {
        let mut frame = self.frame.lock().unwrap_or_else(|e| e.into_inner());
        let n = self.inner.read_frame(&mut frame)?;
        if n < ETH_HEADER {
            return Ok(0);
        }
        let frame = &frame[..n];
        let ip = &frame[ETH_HEADER..];
        match ethertype(frame) {
            Some(ETHERTYPE_IPV4 | ETHERTYPE_IPV6) => {
                if ethertype(frame) == Some(ETHERTYPE_IPV6) && self.neighbor(frame, ip)? {
                    return Ok(0);
                }
                let Some(len) = ip_len(ip) else {
                    debug!(bytes = n, "malformed IP frame dropped");
                    return Ok(0);
                };
                if len > buf.len() {
                    debug!(len, "IP packet larger than the buffer dropped");
                    return Ok(0);
                }
                buf[..len].copy_from_slice(&ip[..len]);
                Ok(len)
            }
            // Nothing for WireGuard: the engine calls again.
            _ => self.control(frame).map(|()| 0),
        }
    }

    fn write_packet(&self, packet: &[u8]) -> Result<()> {
        let ethertype = match packet.first().map(|b| b >> 4) {
            Some(4) => ETHERTYPE_IPV4,
            Some(6) => ETHERTYPE_IPV6,
            _ => return Ok(()),
        };
        let mut f = self.out.lock().unwrap_or_else(|e| e.into_inner());
        f.clear();
        f.resize(ETH_HEADER, 0);
        write_header(&mut f, self.host_mac, GATEWAY_MAC, ethertype);
        f.extend_from_slice(packet);
        self.inner.write_frame(&f)
    }

    fn mtu(&self) -> u16 {
        self.inner.mtu()
    }

    fn interrupt(&self) {
        self.inner.interrupt();
    }
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::net::Ipv6Addr;

    use super::*;
    use crate::ethernet_link;

    const HOST: Mac = [0x00, 0xff, 0xa8, 0x88, 0x53, 0x0b];

    #[derive(Default)]
    struct Fake {
        incoming: Mutex<VecDeque<Vec<u8>>>,
        written: Mutex<Vec<Vec<u8>>>,
    }

    impl FrameDevice for &Fake {
        fn read_frame(&self, buf: &mut [u8]) -> Result<usize> {
            Ok(match self.incoming.lock().unwrap().pop_front() {
                Some(f) => {
                    buf[..f.len()].copy_from_slice(&f);
                    f.len()
                }
                None => 0,
            })
        }
        fn write_frame(&self, frame: &[u8]) -> Result<()> {
            self.written.lock().unwrap().push(frame.to_vec());
            Ok(())
        }
        fn mac(&self) -> Mac {
            HOST
        }
        fn mtu(&self) -> u16 {
            1420
        }
    }

    fn device(fake: &Fake) -> EthernetDevice<&Fake> {
        let link = ethernet_link(&["10.0.0.2/24".parse().unwrap(), "fd00::2/64".parse().unwrap()]);
        EthernetDevice::new(fake, &link)
    }

    fn frame(ethertype: u16, payload: &[u8]) -> Vec<u8> {
        let mut f = vec![0u8; ETH_HEADER];
        write_header(&mut f, GATEWAY_MAC, HOST, ethertype);
        f.extend(payload);
        f
    }

    fn arp(sender: [u8; 4], target: [u8; 4]) -> Vec<u8> {
        let mut p = vec![0, 1, 0x08, 0x00, 6, 4, 0, 1];
        p.extend(HOST);
        p.extend(sender);
        p.extend([0; 6]);
        p.extend(target);
        frame(ETHERTYPE_ARP, &p)
    }

    fn read(d: &EthernetDevice<&Fake>) -> Vec<u8> {
        let mut buf = [0u8; 2000];
        let n = d.read_packet(&mut buf).unwrap();
        buf[..n].to_vec()
    }

    #[test]
    fn ip_frames_lose_their_header_and_padding() {
        let fake = Fake::default();
        let mut ip = vec![0x45, 0, 0, 20];
        ip.resize(20, 0);
        let mut padded = ip.clone();
        padded.resize(46, 0);
        fake.incoming
            .lock()
            .unwrap()
            .push_back(frame(ETHERTYPE_IPV4, &padded));
        assert_eq!(read(&device(&fake)), ip);
    }

    #[test]
    fn packets_from_the_tunnel_come_from_the_gateway() {
        let fake = Fake::default();
        let d = device(&fake);
        let ip = [0x60u8; 40];
        d.write_packet(&ip).unwrap();
        let w = fake.written.lock().unwrap();
        assert_eq!(&w[0][0..6], &HOST);
        assert_eq!(&w[0][6..12], &GATEWAY_MAC);
        assert_eq!(ethertype(&w[0]), Some(ETHERTYPE_IPV6));
        assert_eq!(&w[0][ETH_HEADER..], &ip);
    }

    #[test]
    fn arp_is_answered_except_for_own_address_and_probes() {
        let fake = Fake::default();
        let d = device(&fake);
        for f in [
            arp([10, 0, 0, 2], [10, 0, 0, 1]),  // the gateway
            arp([10, 0, 0, 2], [10, 0, 0, 77]), // any other host (proxy ARP)
            arp([0, 0, 0, 0], [10, 0, 0, 2]),   // probe for our address
            arp([10, 0, 0, 2], [10, 0, 0, 2]),  // announcement
        ] {
            fake.incoming.lock().unwrap().push_back(f);
            assert!(read(&d).is_empty(), "ARP never reaches WireGuard");
        }
        let w = fake.written.lock().unwrap();
        assert_eq!(w.len(), 2);
        assert_eq!(&w[0][ETH_HEADER + 14..ETH_HEADER + 18], &[10, 0, 0, 1]);
        assert_eq!(&w[1][ETH_HEADER + 14..ETH_HEADER + 18], &[10, 0, 0, 77]);
    }

    fn solicitation(src: &str, target: &str) -> Vec<u8> {
        let mut ip = vec![0x60, 0, 0, 0, 0, 24, 58, 255];
        ip.extend(src.parse::<Ipv6Addr>().unwrap().octets());
        ip.extend("ff02::1:ff00:1".parse::<Ipv6Addr>().unwrap().octets());
        ip.extend([135, 0, 0, 0, 0, 0, 0, 0]);
        ip.extend(target.parse::<Ipv6Addr>().unwrap().octets());
        frame(ETHERTYPE_IPV6, &ip)
    }

    #[test]
    fn neighbor_solicitations_are_answered_except_dad() {
        let fake = Fake::default();
        let d = device(&fake);
        for f in [
            solicitation("fe80::2ff:a8ff:fe88:530b", "fe80::1"), // the gateway
            solicitation("::", "fd00::2"),                       // duplicate address detection
            solicitation("fe80::2ff:a8ff:fe88:530b", "fd00::2"), // our own address
        ] {
            fake.incoming.lock().unwrap().push_back(f);
            assert!(read(&d).is_empty());
        }
        let w = fake.written.lock().unwrap();
        assert_eq!(w.len(), 1);
        assert_eq!(&w[0][0..6], &HOST);
    }
}
