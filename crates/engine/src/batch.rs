//! Batched UDP I/O on Linux and Android: `recvmmsg` with UDP GRO for receiving, `sendmsg` with UDP GSO
//! (`UDP_SEGMENT`) for sending. Each turns many datagrams into one system call.
#![allow(unsafe_code)]

use std::io;
use std::mem::{size_of, zeroed};
use std::net::{SocketAddr, SocketAddrV4, SocketAddrV6, UdpSocket};
use std::os::fd::AsRawFd;
use std::ptr;

/// Messages per `recvmmsg` call.
const RECV_MSGS: usize = 8;
/// With GRO one message can hold up to 64 KiB of coalesced datagrams.
const RECV_BUF: usize = 65536;
/// Room for one `UDP_GRO` control message (a `cmsghdr` and an `int`), 8-byte aligned.
const CMSG_SPACE: usize = 32;

fn set_int(socket: &UdpSocket, level: libc::c_int, option: libc::c_int, value: libc::c_int) -> bool {
    // SAFETY: a valid socket and a c_int option value of the right length.
    unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            level,
            option,
            (&value as *const libc::c_int).cast(),
            size_of::<libc::c_int>() as libc::socklen_t,
        ) == 0
    }
}

/// Asks the kernel to coalesce incoming datagrams (Linux 5.0+); `false` if unsupported.
pub fn enable_gro(socket: &UdpSocket) -> bool {
    set_int(socket, libc::SOL_UDP, libc::UDP_GRO, 1)
}

/// Whether the kernel knows UDP GSO (Linux 4.18+). It must be asked: an older one (4.14 is common
/// on Android phones) ignores `UDP_SEGMENT` without an error and sends the whole run as a single
/// fragmented datagram.
pub fn gso_supported(socket: &UdpSocket) -> bool {
    let mut value: libc::c_int = 0;
    let mut len = size_of::<libc::c_int>() as libc::socklen_t;
    // SAFETY: a valid socket, and a c_int with its length for the answer.
    unsafe {
        libc::getsockopt(
            socket.as_raw_fd(),
            libc::SOL_UDP,
            libc::UDP_SEGMENT,
            (&mut value as *mut libc::c_int).cast(),
            &mut len,
        ) == 0
    }
}

fn to_std(addr: &libc::sockaddr_storage) -> Option<SocketAddr> {
    match libc::c_int::from(addr.ss_family) {
        libc::AF_INET => {
            // SAFETY: the family says the storage holds a sockaddr_in.
            let a = unsafe { &*(addr as *const libc::sockaddr_storage).cast::<libc::sockaddr_in>() };
            let ip = std::net::Ipv4Addr::from(u32::from_be(a.sin_addr.s_addr));
            Some(SocketAddr::V4(SocketAddrV4::new(ip, u16::from_be(a.sin_port))))
        }
        libc::AF_INET6 => {
            // SAFETY: the family says the storage holds a sockaddr_in6.
            let a = unsafe { &*(addr as *const libc::sockaddr_storage).cast::<libc::sockaddr_in6>() };
            let ip = std::net::Ipv6Addr::from(a.sin6_addr.s6_addr);
            Some(SocketAddr::V6(SocketAddrV6::new(
                ip,
                u16::from_be(a.sin6_port),
                u32::from_be(a.sin6_flowinfo),
                a.sin6_scope_id,
            )))
        }
        _ => None,
    }
}

fn from_std(addr: SocketAddr) -> (libc::sockaddr_storage, libc::socklen_t) {
    // SAFETY: sockaddr_storage is plain data; all zeros is valid.
    let mut storage: libc::sockaddr_storage = unsafe { zeroed() };
    let len = match addr {
        SocketAddr::V4(a) => {
            // SAFETY: sockaddr_storage is large and aligned enough for a sockaddr_in.
            let sin =
                unsafe { &mut *(&mut storage as *mut libc::sockaddr_storage).cast::<libc::sockaddr_in>() };
            sin.sin_family = libc::AF_INET as libc::sa_family_t;
            sin.sin_port = a.port().to_be();
            sin.sin_addr.s_addr = u32::from(*a.ip()).to_be();
            size_of::<libc::sockaddr_in>()
        }
        SocketAddr::V6(a) => {
            // SAFETY: sockaddr_storage is large and aligned enough for a sockaddr_in6.
            let sin =
                unsafe { &mut *(&mut storage as *mut libc::sockaddr_storage).cast::<libc::sockaddr_in6>() };
            sin.sin6_family = libc::AF_INET6 as libc::sa_family_t;
            sin.sin6_port = a.port().to_be();
            sin.sin6_flowinfo = a.flowinfo().to_be();
            sin.sin6_addr.s6_addr = a.ip().octets();
            sin.sin6_scope_id = a.scope_id();
            size_of::<libc::sockaddr_in6>()
        }
    };
    (storage, len as libc::socklen_t)
}

/// One received message: a datagram, or several of `segment` bytes each coalesced by GRO.
#[derive(Debug, Clone, Copy)]
struct Received {
    len: usize,
    segment: usize,
    from: Option<SocketAddr>,
}

/// Buffers for `recvmmsg`, reused across calls.
pub struct RecvBatch {
    bufs: Vec<Box<[u8]>>,
    addrs: Vec<libc::sockaddr_storage>,
    cmsgs: Vec<[u64; CMSG_SPACE / 8]>,
    iovs: Vec<libc::iovec>,
    msgs: Vec<libc::mmsghdr>,
    got: Vec<Received>,
}

impl std::fmt::Debug for RecvBatch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RecvBatch")
            .field("received", &self.got.len())
            .finish()
    }
}

impl Default for RecvBatch {
    fn default() -> Self {
        Self {
            bufs: (0..RECV_MSGS)
                .map(|_| vec![0u8; RECV_BUF].into_boxed_slice())
                .collect(),
            // SAFETY: sockaddr_storage is plain data; all zeros is valid.
            addrs: vec![unsafe { zeroed() }; RECV_MSGS],
            cmsgs: vec![[0; CMSG_SPACE / 8]; RECV_MSGS],
            iovs: Vec::with_capacity(RECV_MSGS),
            msgs: Vec::with_capacity(RECV_MSGS),
            got: Vec::with_capacity(RECV_MSGS),
        }
    }
}

impl RecvBatch {
    /// Waits for at least one message and takes whatever else is already queued.
    pub fn recv(&mut self, socket: &UdpSocket) -> io::Result<usize> {
        self.got.clear();
        // The headers point into this struct's buffers; they are rebuilt on every call (no
        // allocation: the vectors keep their capacity) so they never dangle.
        self.iovs.clear();
        self.iovs.extend(self.bufs.iter_mut().map(|b| libc::iovec {
            iov_base: b.as_mut_ptr().cast(),
            iov_len: b.len(),
        }));
        self.msgs.clear();
        // SAFETY: mmsghdr is plain data; all zeros is valid (null pointers, zero lengths).
        self.msgs
            .extend((0..RECV_MSGS).map(|_| unsafe { zeroed::<libc::mmsghdr>() }));
        let (msgs, iovs) = (&mut self.msgs, &mut self.iovs);
        for (i, m) in msgs.iter_mut().enumerate() {
            m.msg_hdr.msg_name = (&mut self.addrs[i] as *mut libc::sockaddr_storage).cast();
            m.msg_hdr.msg_namelen = size_of::<libc::sockaddr_storage>() as libc::socklen_t;
            m.msg_hdr.msg_iov = &mut iovs[i];
            m.msg_hdr.msg_iovlen = 1;
            m.msg_hdr.msg_control = self.cmsgs[i].as_mut_ptr().cast();
            m.msg_hdr.msg_controllen = CMSG_SPACE as _;
        }
        // SAFETY: every pointer in msgs points into buffers owned by self, which outlive the
        // call; the lengths match the buffers.
        let n = unsafe {
            libc::recvmmsg(
                socket.as_raw_fd(),
                msgs.as_mut_ptr(),
                RECV_MSGS as libc::c_uint,
                libc::MSG_WAITFORONE as _,
                ptr::null_mut(),
            )
        };
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        for (i, m) in msgs.iter().take(n as usize).enumerate() {
            let len = m.msg_len as usize;
            let mut segment = len;
            // SAFETY: the kernel filled msg_control with msg_controllen bytes of cmsgs.
            unsafe {
                let mut c = libc::CMSG_FIRSTHDR(&m.msg_hdr);
                while !c.is_null() {
                    if (*c).cmsg_level == libc::SOL_UDP && (*c).cmsg_type == libc::UDP_GRO {
                        let size = ptr::read_unaligned(libc::CMSG_DATA(c).cast::<libc::c_int>());
                        if size > 0 {
                            segment = size as usize;
                        }
                    }
                    c = libc::CMSG_NXTHDR(&m.msg_hdr, c);
                }
            }
            self.got.push(Received {
                len,
                segment,
                from: to_std(&self.addrs[i]),
            });
        }
        Ok(self.got.len())
    }

    /// Total length of what the last [`recv`](Self::recv) returned.
    #[cfg(feature = "parallel-crypto")]
    pub fn bytes(&self) -> usize {
        self.got.iter().map(|r| r.len).sum()
    }

    /// Calls `f` with each datagram of the last [`recv`](Self::recv) and its sender.
    pub fn for_each(&self, mut f: impl FnMut(&[u8], SocketAddr)) {
        for (r, buf) in self.got.iter().zip(&self.bufs) {
            let Some(from) = r.from else { continue };
            if r.len == 0 {
                f(&[], from);
                continue;
            }
            for chunk in buf[..r.len].chunks(r.segment.max(1)) {
                f(chunk, from);
            }
        }
    }
}

/// Sends `data`, a run of datagrams of `segment` bytes each (the last may be shorter), to
/// `to` with one `sendmsg` using UDP GSO.
pub fn send_segments(socket: &UdpSocket, data: &[u8], segment: usize, to: SocketAddr) -> io::Result<()> {
    send_pieces(socket, &[io::IoSlice::new(data)], segment, to)
}

/// Like [`send_segments`], with the run spread over several buffers.
pub fn send_pieces(
    socket: &UdpSocket,
    data: &[io::IoSlice<'_>],
    segment: usize,
    to: SocketAddr,
) -> io::Result<()> {
    let (mut addr, addr_len) = from_std(to);
    let len: usize = data.iter().map(|d| d.len()).sum();
    let mut cmsg = [0u64; CMSG_SPACE / 8];
    // SAFETY: msghdr is plain data; all zeros is valid.
    let mut msg: libc::msghdr = unsafe { zeroed() };
    msg.msg_name = (&mut addr as *mut libc::sockaddr_storage).cast();
    msg.msg_namelen = addr_len;
    // IoSlice has the layout of an iovec, and sendmsg doesn't write through it.
    msg.msg_iov = data.as_ptr().cast::<libc::iovec>().cast_mut();
    msg.msg_iovlen = data.len() as _;
    if len > segment {
        msg.msg_control = cmsg.as_mut_ptr().cast();
        // SAFETY: CMSG_SPACE is a pure computation.
        msg.msg_controllen = unsafe { libc::CMSG_SPACE(size_of::<u16>() as u32) } as _;
        // SAFETY: msg_control points to CMSG_SPACE writable bytes, enough for one cmsg
        // holding a u16.
        unsafe {
            let c = libc::CMSG_FIRSTHDR(&msg);
            (*c).cmsg_level = libc::SOL_UDP;
            (*c).cmsg_type = libc::UDP_SEGMENT;
            (*c).cmsg_len = libc::CMSG_LEN(size_of::<u16>() as u32) as _;
            ptr::write_unaligned(libc::CMSG_DATA(c).cast::<u16>(), segment as u16);
        }
    }
    // SAFETY: msg points to the address, the iovecs in `data` and the cmsg buffer, all alive
    // for the call.
    if unsafe { libc::sendmsg(socket.as_raw_fd(), &msg, 0) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gso_send_arrives_as_separate_datagrams() {
        let rx = UdpSocket::bind("127.0.0.1:0").unwrap();
        let tx = UdpSocket::bind("127.0.0.1:0").unwrap();
        assert!(gso_supported(&tx));
        let mut data = Vec::new();
        for i in 0..5u8 {
            data.extend(std::iter::repeat_n(i, if i == 4 { 300 } else { 1000 }));
        }
        send_segments(&tx, &data, 1000, rx.local_addr().unwrap()).unwrap();
        let mut got = Vec::new();
        let mut batch = RecvBatch::default();
        while got.len() < 5 {
            batch.recv(&rx).unwrap();
            batch.for_each(|d, from| {
                assert_eq!(from, tx.local_addr().unwrap());
                got.push((d[0], d.len()));
            });
        }
        assert_eq!(got, vec![(0, 1000), (1, 1000), (2, 1000), (3, 1000), (4, 300)]);
    }

    #[test]
    fn gro_splits_coalesced_datagrams() {
        let rx = UdpSocket::bind("127.0.0.1:0").unwrap();
        if !enable_gro(&rx) {
            return; // kernel without UDP GRO
        }
        let tx = UdpSocket::bind("127.0.0.1:0").unwrap();
        let data: Vec<u8> = (0..8000u32).map(|i| (i / 800) as u8).collect();
        send_segments(&tx, &data, 800, rx.local_addr().unwrap()).unwrap();
        let mut got = Vec::new();
        let mut batch = RecvBatch::default();
        while got.len() < 10 {
            batch.recv(&rx).unwrap();
            batch.for_each(|d, _| got.push((d[0], d.len())));
        }
        assert_eq!(got, (0..10u8).map(|i| (i, 800)).collect::<Vec<_>>());
    }
}
