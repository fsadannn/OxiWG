//! TUN segmentation offload (`IFF_VNET_HDR` + `TUNSETOFFLOAD`).
//!
//! With offload on, the kernel hands the TUN reader TCP "super-packets" of up to 64 KiB with
//! a `virtio_net_hdr` in front, instead of one packet per MSS, and may leave checksums for
//! the reader to finish. [`split`] turns such a read back into ordinary IP packets, so the
//! engine encrypts them one by one but gets them with one system call, and sends them with
//! one UDP GSO call.
//!
//! On by default; `OXIWG_TUN_OFFLOAD=0` turns it off. It pays off together with the
//! engine's separate device-writer thread: alone, with one thread doing all the receive work,
//! it measured slower.

use oxiwg_platform::PacketBatch;

/// Size of `struct virtio_net_hdr`, in front of every read and write.
pub const VNET_HDR_LEN: usize = 10;

/// Header for writing a decrypted packet: no offload, and `VIRTIO_NET_HDR_F_DATA_VALID` so the
/// kernel skips verifying the checksum. WireGuard already authenticated the packet; the
/// kernel's own WireGuard marks its packets the same way.
pub const WRITE_HDR: [u8; VNET_HDR_LEN] = [2, 0, 0, 0, 0, 0, 0, 0, 0, 0];

const F_NEEDS_CSUM: u8 = 1;
const GSO_NONE: u8 = 0;
const GSO_TCPV4: u8 = 1;
const GSO_TCPV6: u8 = 4;
const GSO_ECN: u8 = 0x80;

const TCP_FIN: u8 = 0x01;
const TCP_PSH: u8 = 0x08;
const TCP_CWR: u8 = 0x80;

/// `struct virtio_net_hdr`, in native byte order (what the TUN driver uses by default).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VnetHdr {
    pub flags: u8,
    pub gso_type: u8,
    pub hdr_len: u16,
    pub gso_size: u16,
    pub csum_start: u16,
    pub csum_offset: u16,
}

impl VnetHdr {
    pub fn parse(b: &[u8]) -> Option<Self> {
        let b: &[u8; VNET_HDR_LEN] = b.get(..VNET_HDR_LEN)?.try_into().ok()?;
        let u16_at = |i: usize| u16::from_ne_bytes([b[i], b[i + 1]]);
        Some(Self {
            flags: b[0],
            gso_type: b[1],
            hdr_len: u16_at(2),
            gso_size: u16_at(4),
            csum_start: u16_at(6),
            csum_offset: u16_at(8),
        })
    }
}

/// Adds `data` to a running ones'-complement sum (of big-endian 16-bit words).
///
/// Sums 32-bit words into a 64-bit accumulator, which folds to the same result and is several
/// times faster than going 16 bits at a time.
fn sum(acc: u32, data: &[u8]) -> u32 {
    let mut wide = u64::from(acc);
    let mut chunks = data.chunks_exact(8);
    for c in &mut chunks {
        let w = u64::from_be_bytes([c[0], c[1], c[2], c[3], c[4], c[5], c[6], c[7]]);
        wide += (w >> 32) + (w & 0xffff_ffff);
    }
    let mut rest = chunks.remainder().chunks_exact(2);
    for c in &mut rest {
        wide += u64::from(u16::from_be_bytes([c[0], c[1]]));
    }
    if let [last] = rest.remainder() {
        wide += u64::from(*last) << 8;
    }
    while wide > 0xffff_ffff {
        wide = (wide & 0xffff_ffff) + (wide >> 32);
    }
    wide as u32
}

fn fold(mut acc: u32) -> u16 {
    while acc > 0xffff {
        acc = (acc & 0xffff) + (acc >> 16);
    }
    acc as u16
}

/// Pseudo-header sum for TCP over IPv4 or IPv6 (`ip` is the packet's IP header).
fn pseudo(ip: &[u8], proto: u8, len: usize) -> u32 {
    let mut acc = u32::from(proto) + (len as u32 & 0xffff) + (len as u32 >> 16);
    if ip[0] >> 4 == 4 {
        acc = sum(acc, &ip[12..20]);
    } else {
        acc = sum(acc, &ip[8..40]);
    }
    acc
}

/// Finishes a checksum the kernel left partial: the field at `start + offset` holds the
/// pseudo-header sum, and the transport checksum covers everything from `start` on.
fn finish_checksum(packet: &mut [u8], start: usize, offset: usize) -> bool {
    let at = start + offset;
    if at + 2 > packet.len() {
        return false;
    }
    let c = !fold(sum(0, &packet[start..]));
    // UDP sends a zero checksum as 0xffff; TCP never computes 0 with a non-zero sum anyway.
    let c = if c == 0 { 0xffff } else { c };
    packet[at..at + 2].copy_from_slice(&c.to_be_bytes());
    true
}

fn ipv4_checksum(header: &mut [u8]) {
    header[10..12].fill(0);
    let c = !fold(sum(0, header));
    header[10..12].copy_from_slice(&c.to_be_bytes());
}

/// Appends the IP packets in one TUN read (after its `virtio_net_hdr`) to `batch`.
/// Returns `false` if the read was malformed and was dropped.
pub fn split(hdr: VnetHdr, packet: &mut [u8], batch: &mut PacketBatch) -> bool {
    match hdr.gso_type & !GSO_ECN {
        GSO_NONE => {
            if hdr.flags & F_NEEDS_CSUM != 0
                && !finish_checksum(packet, usize::from(hdr.csum_start), usize::from(hdr.csum_offset))
            {
                return false;
            }
            batch.push(packet);
            true
        }
        GSO_TCPV4 | GSO_TCPV6 => split_tcp(hdr, packet, batch),
        _ => false, // UDP segmentation is not enabled, so the kernel never sends it
    }
}

fn split_tcp(hdr: VnetHdr, packet: &[u8], batch: &mut PacketBatch) -> bool {
    let v4 = packet.first().map(|b| b >> 4) == Some(4);
    let ip_len = usize::from(hdr.csum_start);
    if (v4 && (ip_len < 20 || ip_len != usize::from(packet[0] & 0x0f) * 4)) || (!v4 && ip_len < 40) {
        return false;
    }
    let Some(&doff) = packet.get(ip_len + 12) else {
        return false;
    };
    let tcp_len = usize::from(doff >> 4) * 4;
    let headers = ip_len + tcp_len;
    let mss = usize::from(hdr.gso_size);
    if tcp_len < 20 || packet.len() < headers || mss == 0 {
        return false;
    }
    let payload = &packet[headers..];
    let seq = u32::from_be_bytes(packet[ip_len + 4..ip_len + 8].try_into().unwrap_or_default());
    let id = u16::from_be_bytes([packet[4], packet[5]]);
    let count = payload.len().div_ceil(mss).max(1);
    for (k, chunk) in payload
        .chunks(mss)
        .chain((payload.is_empty()).then_some(&[][..]))
        .enumerate()
    {
        let total = headers + chunk.len();
        let out = batch.spare(total);
        out[..headers].copy_from_slice(&packet[..headers]);
        out[headers..].copy_from_slice(chunk);
        if v4 {
            out[2..4].copy_from_slice(&(total as u16).to_be_bytes());
            out[4..6].copy_from_slice(&id.wrapping_add(k as u16).to_be_bytes());
            ipv4_checksum(&mut out[..ip_len]);
        } else {
            out[4..6].copy_from_slice(&((total - 40) as u16).to_be_bytes());
        }
        let tcp = ip_len;
        out[tcp + 4..tcp + 8].copy_from_slice(&seq.wrapping_add((k * mss) as u32).to_be_bytes());
        if k + 1 < count {
            out[tcp + 13] &= !(TCP_FIN | TCP_PSH);
        }
        if k > 0 {
            out[tcp + 13] &= !TCP_CWR;
        }
        out[tcp + 16..tcp + 18].fill(0);
        let acc = sum(pseudo(&out[..ip_len], 6, total - ip_len), &out[tcp..]);
        out[tcp + 16..tcp + 18].copy_from_slice(&(!fold(acc)).to_be_bytes());
        batch.commit(total);
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tcp_checksum_ok(p: &[u8]) -> bool {
        let ip_len = if p[0] >> 4 == 4 {
            usize::from(p[0] & 0x0f) * 4
        } else {
            40
        };
        fold(sum(pseudo(&p[..ip_len], 6, p.len() - ip_len), &p[ip_len..])) == 0xffff
    }

    fn ipv4_tcp(payload: usize, flags: u8) -> Vec<u8> {
        let total = 20 + 20 + payload;
        let mut p = vec![0u8; total];
        p[0] = 0x45;
        p[2..4].copy_from_slice(&(total as u16).to_be_bytes());
        p[4..6].copy_from_slice(&0xfffeu16.to_be_bytes());
        p[8] = 64;
        p[9] = 6;
        p[12..16].copy_from_slice(&[10, 0, 0, 2]);
        p[16..20].copy_from_slice(&[10, 0, 0, 1]);
        p[20..22].copy_from_slice(&40000u16.to_be_bytes());
        p[22..24].copy_from_slice(&5201u16.to_be_bytes());
        p[24..28].copy_from_slice(&0xffff_ff00u32.to_be_bytes());
        p[32] = 5 << 4;
        p[33] = flags;
        for (i, b) in p[40..].iter_mut().enumerate() {
            *b = i as u8;
        }
        p
    }

    #[test]
    fn splits_a_tcp_v4_burst_into_valid_segments() {
        let p = ipv4_tcp(3000, 0x18 | TCP_FIN | TCP_CWR);
        let hdr = VnetHdr {
            flags: F_NEEDS_CSUM,
            gso_type: GSO_TCPV4,
            hdr_len: 40,
            gso_size: 1400,
            csum_start: 20,
            csum_offset: 16,
        };
        let mut batch = PacketBatch::default();
        assert!(split(hdr, &mut p.clone(), &mut batch));
        let segs: Vec<&[u8]> = batch.iter().collect();
        assert_eq!(
            segs.iter().map(|s| s.len()).collect::<Vec<_>>(),
            [1440, 1440, 240]
        );
        let mut payload = Vec::new();
        for (k, s) in segs.iter().enumerate() {
            assert_eq!(usize::from(u16::from_be_bytes([s[2], s[3]])), s.len());
            assert_eq!(u16::from_be_bytes([s[4], s[5]]), 0xfffeu16.wrapping_add(k as u16));
            assert_eq!(fold(sum(0, &s[..20])), 0xffff, "IPv4 header checksum");
            assert!(tcp_checksum_ok(s), "TCP checksum of segment {k}");
            let seq = u32::from_be_bytes(s[24..28].try_into().unwrap());
            assert_eq!(seq, 0xffff_ff00u32.wrapping_add(k as u32 * 1400));
            let last = k == 2;
            assert_eq!(s[33] & TCP_FIN != 0, last);
            assert_eq!(s[33] & TCP_PSH != 0, last);
            assert_eq!(s[33] & TCP_CWR != 0, k == 0);
            payload.extend_from_slice(&s[40..]);
        }
        assert_eq!(payload, p[40..]);
    }

    #[test]
    fn splits_tcp_v6() {
        let payload = 2500;
        let mut p = vec![0u8; 40 + 20 + payload];
        p[0] = 0x60;
        p[4..6].copy_from_slice(&((20 + payload) as u16).to_be_bytes());
        p[6] = 6;
        p[7] = 64;
        p[8..24].copy_from_slice(&[0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
        p[24..40].copy_from_slice(&[0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        p[52] = 5 << 4;
        p[53] = 0x10;
        let hdr = VnetHdr {
            flags: F_NEEDS_CSUM,
            gso_type: GSO_TCPV6,
            hdr_len: 60,
            gso_size: 1200,
            csum_start: 40,
            csum_offset: 16,
        };
        let mut batch = PacketBatch::default();
        assert!(split(hdr, &mut p, &mut batch));
        let lens: Vec<usize> = batch.iter().map(<[u8]>::len).collect();
        assert_eq!(lens, [1260, 1260, 160]);
        for s in batch.iter() {
            assert_eq!(usize::from(u16::from_be_bytes([s[4], s[5]])), s.len() - 40);
            assert!(tcp_checksum_ok(s));
        }
    }

    #[test]
    fn finishes_a_partial_checksum() {
        let mut p = ipv4_tcp(100, 0x18);
        // What the kernel leaves: the pseudo-header sum, not complemented.
        let seed = fold(pseudo(&p[..20], 6, p.len() - 20));
        p[36..38].copy_from_slice(&seed.to_be_bytes());
        let hdr = VnetHdr {
            flags: F_NEEDS_CSUM,
            gso_type: GSO_NONE,
            hdr_len: 0,
            gso_size: 0,
            csum_start: 20,
            csum_offset: 16,
        };
        let mut batch = PacketBatch::default();
        assert!(split(hdr, &mut p, &mut batch));
        assert!(tcp_checksum_ok(batch.iter().next().unwrap()));
    }

    #[test]
    fn fast_sum_matches_the_textbook_one() {
        let data: Vec<u8> = (0..1001u32).map(|i| (i * 7919 % 251) as u8).collect();
        for len in [0, 1, 2, 7, 8, 9, 15, 16, 17, 1000, 1001] {
            let mut naive = 0x1234u32;
            for c in data[..len].chunks(2) {
                naive += u32::from(c[0]) << 8 | u32::from(*c.get(1).unwrap_or(&0));
            }
            assert_eq!(fold(sum(0x1234, &data[..len])), fold(naive), "length {len}");
        }
    }

    #[test]
    fn rejects_garbage() {
        let hdr = VnetHdr::parse(&[0, GSO_TCPV4, 0, 0, 0x78, 5, 20, 0, 16, 0]).unwrap();
        let mut batch = PacketBatch::default();
        assert!(!split(hdr, &mut [0x45, 0, 0], &mut batch));
        assert!(batch.is_empty());
    }
}
