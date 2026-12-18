//! `/dev/net/tun` devices: [`TunDevice`] in `IFF_TUN | IFF_NO_PI` mode (IP packets), with
//! segmentation offload when the kernel allows it (see [`crate::offload`]), and [`TapDevice`]
//! in `IFF_TAP | IFF_NO_PI` mode (Ethernet frames).

use std::ffi::CString;
use std::fs::{File, OpenOptions};
use std::io::{self, IoSlice, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::OpenOptionsExt;
use std::sync::Mutex;

use oxiwg_platform::{Device, PacketBatch, PlatformError, Result};
use tracing::{debug, info};

use crate::offload::{self, VNET_HDR_LEN, VnetHdr};

/// One offloaded read: the `virtio_net_hdr` and up to 64 KiB of packet.
const OFFLOAD_READ: usize = VNET_HDR_LEN + 65535;

#[derive(Debug)]
pub struct TunDevice {
    file: File,
    waker: oxiwg_platform::waker::Waker,
    name: String,
    index: u32,
    mtu: u16,
    /// Reads and writes carry a `virtio_net_hdr` (offload on).
    vnet: bool,
    /// Buffer for offloaded reads (only the engine's device thread reads).
    scratch: Mutex<Vec<u8>>,
}

fn ifreq(name: &str) -> Result<libc::ifreq> {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() >= libc::IFNAMSIZ {
        return Err(PlatformError::Other(format!("invalid interface name: {name}")));
    }
    // SAFETY: ifreq is a plain-data C struct; all zeros is a valid value.
    let mut req: libc::ifreq = unsafe { std::mem::zeroed() };
    for (dst, &src) in req.ifr_name.iter_mut().zip(bytes) {
        *dst = src as libc::c_char;
    }
    Ok(req)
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

/// Helper socket for interface ioctls (MTU, flags).
fn control_socket() -> Result<OwnedFd> {
    // SAFETY: simple call; the descriptor is closed when OwnedFd is dropped.
    let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
    check(fd)?;
    // SAFETY: fd is a freshly created, valid descriptor.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

impl TunDevice {
    /// Creates (or opens) the TUN interface, sets its MTU and brings it up. Requires CAP_NET_ADMIN.
    ///
    /// Segmentation offload is on unless `OXIWG_TUN_OFFLOAD=0` (see `crate::offload`).
    pub fn create(name: &str, mtu: u16) -> Result<Self> {
        let offload = std::env::var("OXIWG_TUN_OFFLOAD").map_or(true, |v| v != "0");
        Self::open(name, mtu, libc::IFF_TUN, offload)
    }

    fn open(name: &str, mtu: u16, mode: libc::c_int, offload: bool) -> Result<Self> {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_CLOEXEC)
            .open("/dev/net/tun")
            .map_err(|e| match e.kind() {
                io::ErrorKind::NotFound => PlatformError::MissingDriver("/dev/net/tun".into()),
                io::ErrorKind::PermissionDenied => PlatformError::PermissionDenied,
                _ => e.into(),
            })?;

        let mut req = ifreq(name)?;
        let vnet = if offload { libc::IFF_VNET_HDR } else { 0 };
        req.ifr_ifru.ifru_flags = (mode | libc::IFF_NO_PI | vnet) as libc::c_short;
        // SAFETY: TUNSETIFF gets a pointer to an ifreq valid for the call.
        check(unsafe { libc::ioctl(file.as_raw_fd(), libc::TUNSETIFF, &mut req) })?;
        let vnet = vnet != 0;
        if vnet {
            let flags = libc::TUN_F_CSUM | libc::TUN_F_TSO4 | libc::TUN_F_TSO6;
            // SAFETY: TUNSETOFFLOAD takes the flags by value.
            if unsafe { libc::ioctl(file.as_raw_fd(), libc::TUNSETOFFLOAD, flags as libc::c_ulong) } < 0 {
                // The header stays; the kernel just never hands over a super-packet.
                debug!(error = %io::Error::last_os_error(), "TUN segmentation offload unavailable");
            }
        }
        // The kernel may have completed the name (e.g. "oxiwg%d").
        let name: String = req
            .ifr_name
            .iter()
            .take_while(|&&c| c != 0)
            .map(|&c| c as u8 as char)
            .collect();

        let sock = control_socket()?;
        let mut req = ifreq(&name)?;
        req.ifr_ifru.ifru_mtu = libc::c_int::from(mtu);
        // SAFETY: valid pointer to ifreq.
        check(unsafe { libc::ioctl(sock.as_raw_fd(), libc::SIOCSIFMTU, &mut req) })?;

        let mut req = ifreq(&name)?;
        // SAFETY: valid pointer to ifreq.
        check(unsafe { libc::ioctl(sock.as_raw_fd(), libc::SIOCGIFFLAGS, &mut req) })?;
        // SAFETY: SIOCGIFFLAGS just filled ifru_flags.
        unsafe { req.ifr_ifru.ifru_flags |= (libc::IFF_UP | libc::IFF_RUNNING) as libc::c_short };
        // SAFETY: valid pointer to ifreq.
        check(unsafe { libc::ioctl(sock.as_raw_fd(), libc::SIOCSIFFLAGS, &mut req) })?;

        let cname = CString::new(name.clone()).map_err(|e| PlatformError::Other(e.to_string()))?;
        // SAFETY: cname is a valid C string.
        let index = unsafe { libc::if_nametoindex(cname.as_ptr()) };
        if index == 0 {
            return Err(io::Error::last_os_error().into());
        }
        info!(%name, index, mtu, tap = mode == libc::IFF_TAP, offload = vnet, "interface created");
        Ok(Self {
            file,
            waker: oxiwg_platform::waker::Waker::new()?,
            name,
            index,
            mtu,
            vnet,
            scratch: Mutex::new(Vec::new()),
        })
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn index(&self) -> u32 {
        self.index
    }

    /// Waits for something to read, until [`Device::interrupt`] or a couple of seconds.
    fn readable(&self) -> Result<bool> {
        Ok(self.waker.wait_readable(self.file.as_raw_fd())?)
    }
}

impl Device for TunDevice {
    fn read_packet(&self, buf: &mut [u8]) -> Result<usize> {
        if self.vnet {
            // One read may hold several packets; this path keeps only the first. The engine
            // uses read_packets.
            let mut batch = PacketBatch::default();
            self.read_packets(&mut batch)?;
            let Some(p) = batch.iter().next() else {
                return Ok(0);
            };
            let n = p.len().min(buf.len());
            buf[..n].copy_from_slice(&p[..n]);
            return Ok(n);
        }
        if !self.readable()? {
            return Ok(0);
        }
        Ok((&self.file).read(buf)?)
    }

    fn read_packets(&self, batch: &mut PacketBatch) -> Result<()> {
        if !self.vnet {
            batch.clear();
            let room = usize::from(self.mtu) + 256;
            let n = self.read_packet(batch.spare(room))?;
            batch.commit(n);
            return Ok(());
        }
        batch.clear();
        if !self.readable()? {
            return Ok(());
        }
        let mut buf = self.scratch.lock().unwrap_or_else(|e| e.into_inner());
        buf.resize(OFFLOAD_READ, 0);
        let n = (&self.file).read(&mut buf)?;
        let Some(hdr) = VnetHdr::parse(&buf[..n]) else {
            return Ok(());
        };
        if !offload::split(hdr, &mut buf[VNET_HDR_LEN..n], batch) {
            debug!(?hdr, len = n, "malformed offloaded TUN read dropped");
        }
        Ok(())
    }

    fn write_packet(&self, packet: &[u8]) -> Result<()> {
        if self.vnet {
            let hdr = offload::WRITE_HDR;
            let n = (&self.file).write_vectored(&[IoSlice::new(&hdr), IoSlice::new(packet)])?;
            if n != VNET_HDR_LEN + packet.len() {
                return Err(io::Error::new(io::ErrorKind::WriteZero, "short TUN write").into());
            }
            return Ok(());
        }
        (&self.file).write_all(packet)?;
        Ok(())
    }

    fn mtu(&self) -> u16 {
        self.mtu
    }

    fn interrupt(&self) {
        self.waker.wake();
    }
}

/// A Linux TAP interface: Ethernet frames, for the TAP engine (through `oxiwg-l2`).
#[derive(Debug)]
pub struct TapDevice {
    dev: TunDevice,
    mac: [u8; 6],
}

impl TapDevice {
    /// Creates the TAP interface with an IP MTU of `mtu`, and brings it up.
    pub fn create(name: &str, mtu: u16) -> Result<Self> {
        let dev = TunDevice::open(name, mtu, libc::IFF_TAP, false)?;
        let sock = control_socket()?;
        let mut req = ifreq(dev.name())?;
        // SAFETY: valid pointer to ifreq.
        check(unsafe { libc::ioctl(sock.as_raw_fd(), libc::SIOCGIFHWADDR, &mut req) })?;
        // SAFETY: SIOCGIFHWADDR just filled ifru_hwaddr.
        let data = unsafe { req.ifr_ifru.ifru_hwaddr.sa_data };
        let mut mac = [0u8; 6];
        for (m, d) in mac.iter_mut().zip(data) {
            *m = d as u8;
        }
        Ok(TapDevice { dev, mac })
    }

    pub fn index(&self) -> u32 {
        self.dev.index()
    }
}

impl oxiwg_l2::FrameDevice for TapDevice {
    fn read_frame(&self, buf: &mut [u8]) -> Result<usize> {
        self.dev.read_packet(buf)
    }

    fn write_frame(&self, frame: &[u8]) -> Result<()> {
        self.dev.write_packet(frame)
    }

    fn mac(&self) -> oxiwg_l2::Mac {
        self.mac
    }

    fn interrupt(&self) {
        self.dev.interrupt();
    }

    fn mtu(&self) -> u16 {
        self.dev.mtu()
    }
}
