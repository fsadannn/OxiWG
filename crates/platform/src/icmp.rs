//! ICMP echo ("ping") over a raw socket, for Linux and macOS. The service runs as root, which
//! raw sockets need. IPv4 replies come with their IP header; ICMPv6 ones without, and the
//! kernel fills in the ICMPv6 checksum.

#![allow(unsafe_code)]

use std::io;
use std::net::IpAddr;
use std::time::{Duration, Instant};

use crate::{PlatformError, Result};

const ECHO_REQUEST_V4: u8 = 8;
const ECHO_REPLY_V4: u8 = 0;
const ECHO_REQUEST_V6: u8 = 128;
const ECHO_REPLY_V6: u8 = 129;

fn checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = data
        .chunks(2)
        .map(|c| u32::from(u16::from_be_bytes([c[0], *c.get(1).unwrap_or(&0)])))
        .sum();
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// Echo request: type, code, checksum, identifier, sequence, then a fixed payload.
fn request(v6: bool, id: u16, seq: u16) -> Vec<u8> {
    let mut p = vec![if v6 { ECHO_REQUEST_V6 } else { ECHO_REQUEST_V4 }, 0, 0, 0];
    p.extend_from_slice(&id.to_be_bytes());
    p.extend_from_slice(&seq.to_be_bytes());
    p.extend_from_slice(b"oxiwg-latency-probe-0123456789ab");
    if !v6 {
        let c = checksum(&p);
        p[2..4].copy_from_slice(&c.to_be_bytes());
    }
    p
}

/// Whether `buf` (as read from the raw socket) is the reply to our request.
fn is_reply(buf: &[u8], v6: bool, id: u16, seq: u16) -> bool {
    let icmp = if v6 {
        buf
    } else {
        let ihl = usize::from(buf.first().map_or(0, |b| b & 0x0f)) * 4;
        buf.get(ihl..).unwrap_or(&[])
    };
    icmp.len() >= 8
        && icmp[0] == if v6 { ECHO_REPLY_V6 } else { ECHO_REPLY_V4 }
        && icmp[4..6] == id.to_be_bytes()
        && icmp[6..8] == seq.to_be_bytes()
}

struct Fd(libc::c_int);

impl Drop for Fd {
    fn drop(&mut self) {
        // SAFETY: the descriptor is ours and closed once.
        unsafe { libc::close(self.0) };
    }
}

pub fn ping(target: IpAddr, timeout: Duration) -> Result<Duration> {
    let v6 = target.is_ipv6();
    let (family, proto) = if v6 {
        (libc::AF_INET6, libc::IPPROTO_ICMPV6)
    } else {
        (libc::AF_INET, libc::IPPROTO_ICMP)
    };
    // SAFETY: plain socket call; the result is checked.
    let fd = unsafe { libc::socket(family, libc::SOCK_RAW, proto) };
    if fd < 0 {
        return Err(PlatformError::Io(io::Error::last_os_error()));
    }
    let fd = Fd(fd);

    static SEQ: std::sync::atomic::AtomicU16 = std::sync::atomic::AtomicU16::new(1);
    let seq = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let id = (std::process::id() as u16) ^ 0x4f58;
    let packet = request(v6, id, seq);

    // SAFETY: zeroed sockaddr structs are valid; each is filled for its family and passed with
    // its own size.
    let sent = unsafe {
        match target {
            IpAddr::V4(a) => {
                let mut sa: libc::sockaddr_in = std::mem::zeroed();
                sa.sin_family = libc::AF_INET as _;
                sa.sin_addr.s_addr = u32::from_ne_bytes(a.octets());
                libc::sendto(
                    fd.0,
                    packet.as_ptr().cast(),
                    packet.len(),
                    0,
                    (&raw const sa).cast(),
                    size_of::<libc::sockaddr_in>() as _,
                )
            }
            IpAddr::V6(a) => {
                let mut sa: libc::sockaddr_in6 = std::mem::zeroed();
                sa.sin6_family = libc::AF_INET6 as _;
                sa.sin6_addr.s6_addr = a.octets();
                libc::sendto(
                    fd.0,
                    packet.as_ptr().cast(),
                    packet.len(),
                    0,
                    (&raw const sa).cast(),
                    size_of::<libc::sockaddr_in6>() as _,
                )
            }
        }
    };
    let start = Instant::now();
    if sent < 0 {
        return Err(PlatformError::Io(io::Error::last_os_error()));
    }

    let mut buf = [0u8; 1500];
    loop {
        let left = timeout.saturating_sub(start.elapsed());
        if left.is_zero() {
            return Err(PlatformError::Other(format!("no reply from {target}")));
        }
        let tv = libc::timeval {
            tv_sec: left.as_secs() as _,
            tv_usec: left.subsec_micros().max(1) as _,
        };
        // SAFETY: `tv` outlives the call; the option size matches.
        unsafe {
            libc::setsockopt(
                fd.0,
                libc::SOL_SOCKET,
                libc::SO_RCVTIMEO,
                (&raw const tv).cast(),
                size_of::<libc::timeval>() as _,
            );
        }
        // SAFETY: the buffer is valid for its length.
        let n = unsafe { libc::recv(fd.0, buf.as_mut_ptr().cast(), buf.len(), 0) };
        if n < 0 {
            let e = io::Error::last_os_error();
            if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut) {
                return Err(PlatformError::Other(format!("no reply from {target}")));
            }
            if e.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(PlatformError::Io(e));
        }
        if is_reply(&buf[..n as usize], v6, id, seq) {
            return Ok(start.elapsed());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checksum_and_reply_matching() {
        let p = request(false, 0x1234, 7);
        // A correct checksum makes the whole packet sum to zero.
        assert_eq!(checksum(&p), 0);
        // An IPv4 reply: 20-byte header, then type 0 with our id and sequence.
        let mut reply = vec![0x45; 1];
        reply.resize(20, 0);
        reply.extend_from_slice(&[ECHO_REPLY_V4, 0, 0, 0, 0x12, 0x34, 0, 7]);
        assert!(is_reply(&reply, false, 0x1234, 7));
        assert!(!is_reply(&reply, false, 0x1234, 8));
        assert!(is_reply(&[ECHO_REPLY_V6, 0, 0, 0, 0, 1, 0, 2], true, 1, 2));
    }

    #[test]
    #[ignore = "needs root and a reachable 127.0.0.1"]
    fn pings_localhost() {
        assert!(ping("127.0.0.1".parse().unwrap(), Duration::from_secs(1)).is_ok());
    }
}
