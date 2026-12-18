//! System `utunN` interface. Each packet is prefixed with 4 bytes holding the family (AF_INET/AF_INET6).

use std::ffi::CStr;
use std::io;
use std::mem::{size_of, zeroed};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

use oxiwg_platform::{Device, PlatformError, Result};
use tracing::info;

use crate::cmd::run;

const UTUN_CONTROL: &[u8] = b"com.apple.net.utun_control";
const HEADER: usize = 4;

#[derive(Debug)]
pub struct UtunDevice {
    fd: OwnedFd,
    waker: oxiwg_platform::waker::Waker,
    name: String,
    index: u32,
    mtu: u16,
}

fn check(ret: libc::c_int) -> Result<()> {
    if ret < 0 {
        let err = io::Error::last_os_error();
        return Err(match err.raw_os_error() {
            Some(libc::EPERM | libc::EACCES) => PlatformError::PermissionDenied,
            _ => err.into(),
        });
    }
    Ok(())
}

impl UtunDevice {
    /// Creates a new `utunN` interface (the system picks N). Requires root.
    pub fn create(mtu: u16) -> Result<Self> {
        // SAFETY: system calls with zero-initialized plain-data structs.
        unsafe {
            let raw = libc::socket(libc::PF_SYSTEM, libc::SOCK_DGRAM, libc::SYSPROTO_CONTROL);
            check(raw)?;
            let fd = OwnedFd::from_raw_fd(raw);

            let mut info: libc::ctl_info = zeroed();
            for (dst, &src) in info.ctl_name.iter_mut().zip(UTUN_CONTROL) {
                *dst = src as libc::c_char;
            }
            check(libc::ioctl(fd.as_raw_fd(), libc::CTLIOCGINFO, &mut info))?;

            let mut addr: libc::sockaddr_ctl = zeroed();
            addr.sc_len = size_of::<libc::sockaddr_ctl>() as u8;
            addr.sc_family = libc::AF_SYSTEM as u8;
            addr.ss_sysaddr = libc::AF_SYS_CONTROL as u16;
            addr.sc_id = info.ctl_id;
            addr.sc_unit = 0; // 0 = next free utun
            check(libc::connect(
                fd.as_raw_fd(),
                (&raw const addr).cast(),
                size_of::<libc::sockaddr_ctl>() as libc::socklen_t,
            ))?;
            check(libc::fcntl(fd.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC))?;

            let mut name = [0 as libc::c_char; libc::IFNAMSIZ];
            let mut len = name.len() as libc::socklen_t;
            check(libc::getsockopt(
                fd.as_raw_fd(),
                libc::SYSPROTO_CONTROL,
                libc::UTUN_OPT_IFNAME,
                name.as_mut_ptr().cast(),
                &mut len,
            ))?;
            let name = CStr::from_ptr(name.as_ptr()).to_string_lossy().into_owned();
            let cname =
                std::ffi::CString::new(name.clone()).map_err(|e| PlatformError::Other(e.to_string()))?;
            let index = libc::if_nametoindex(cname.as_ptr());
            if index == 0 {
                return Err(io::Error::last_os_error().into());
            }

            run("ifconfig", &[&name, "mtu", &mtu.to_string(), "up"])?;
            info!(%name, index, mtu, "utun interface created");
            Ok(Self {
                fd,
                waker: oxiwg_platform::waker::Waker::new()?,
                name,
                index,
                mtu,
            })
        }
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn index(&self) -> u32 {
        self.index
    }

    fn readable(&self) -> Result<bool> {
        Ok(self.waker.wait_readable(self.fd.as_raw_fd())?)
    }
}

impl Device for UtunDevice {
    fn read_packet(&self, buf: &mut [u8]) -> Result<usize> {
        if !self.readable()? {
            return Ok(0);
        }
        let mut hdr = [0u8; HEADER];
        let mut iov = [
            libc::iovec {
                iov_base: hdr.as_mut_ptr().cast(),
                iov_len: HEADER,
            },
            libc::iovec {
                iov_base: buf.as_mut_ptr().cast(),
                iov_len: buf.len(),
            },
        ];
        // SAFETY: the iovecs point to live buffers of the given size.
        let n = unsafe { libc::readv(self.fd.as_raw_fd(), iov.as_mut_ptr(), 2) };
        if n < 0 {
            return Err(io::Error::last_os_error().into());
        }
        Ok((n as usize).saturating_sub(HEADER))
    }

    fn write_packet(&self, packet: &[u8]) -> Result<()> {
        let family = match packet.first().map(|b| b >> 4) {
            Some(4) => libc::AF_INET,
            Some(6) => libc::AF_INET6,
            _ => return Ok(()), // not IP: dropped
        };
        let hdr = (family as u32).to_be_bytes();
        let iov = [
            libc::iovec {
                iov_base: hdr.as_ptr() as *mut _,
                iov_len: HEADER,
            },
            libc::iovec {
                iov_base: packet.as_ptr() as *mut _,
                iov_len: packet.len(),
            },
        ];
        // SAFETY: the iovecs point to live buffers; writev doesn't modify them.
        let n = unsafe { libc::writev(self.fd.as_raw_fd(), iov.as_ptr(), 2) };
        if n < 0 {
            return Err(io::Error::last_os_error().into());
        }
        Ok(())
    }

    fn mtu(&self) -> u16 {
        self.mtu
    }

    fn interrupt(&self) {
        self.waker.wake();
    }
}
