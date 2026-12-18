//! `SO_RCVBUFFORCE` / `SO_SNDBUFFORCE` (Linux), which std and socket2 don't expose.
#![allow(unsafe_code)]

use std::net::UdpSocket;
use std::os::fd::AsRawFd;

fn set(socket: &UdpSocket, option: libc::c_int, size: usize) -> bool {
    let size = libc::c_int::try_from(size).unwrap_or(libc::c_int::MAX);
    // SAFETY: a valid socket and a c_int option value of the right length.
    unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            libc::SOL_SOCKET,
            option,
            (&size as *const libc::c_int).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        ) == 0
    }
}

/// Sets both buffers past `net.core.[rw]mem_max`; `false` without CAP_NET_ADMIN.
pub fn force_buffers(socket: &UdpSocket, size: usize) -> bool {
    set(socket, libc::SO_RCVBUFFORCE, size) && set(socket, libc::SO_SNDBUFFORCE, size)
}
