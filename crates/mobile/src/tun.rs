use std::fs::File;
use std::io::{self, ErrorKind, Read, Write};
use std::os::fd::{AsRawFd, OwnedFd};

use oxiwg_platform::waker::Waker;
use oxiwg_platform::{Device, PacketBatch, Result};

/// Most packets taken in one go before they are encrypted and sent.
const MAX_BATCH: usize = 64;

/// A TUN the system created and configured, one IP packet per read or write.
#[derive(Debug)]
pub struct TunFd {
    file: File,
    waker: Waker,
    mtu: u16,
}

impl TunFd {
    /// Takes the descriptor over (it is closed with the device) and makes it non-blocking.
    pub fn new(fd: OwnedFd, mtu: u16) -> io::Result<Self> {
        set_nonblocking(&fd)?;
        Ok(TunFd {
            file: File::from(fd),
            waker: Waker::new()?,
            mtu,
        })
    }

    /// Makes the device wait for packets again after an engine that used it stopped.
    pub fn resume(&self) {
        self.waker.clear();
    }

    /// The next packet, or 0 if there is none right now.
    fn try_read(&self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            match (&self.file).read(buf) {
                Err(e) if e.kind() == ErrorKind::WouldBlock => return Ok(0),
                Err(e) if e.kind() == ErrorKind::Interrupted => {}
                other => return other,
            }
        }
    }
}

#[allow(unsafe_code)]
fn set_nonblocking(fd: &OwnedFd) -> io::Result<()> {
    // SAFETY: fcntl on a descriptor we own.
    unsafe {
        let flags = libc::fcntl(fd.as_raw_fd(), libc::F_GETFL);
        if flags < 0 || libc::fcntl(fd.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK) < 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

impl Device for TunFd {
    fn read_packet(&self, buf: &mut [u8]) -> Result<usize> {
        if !self.waker.wait_readable(self.file.as_raw_fd())? {
            return Ok(0);
        }
        Ok(self.try_read(buf)?)
    }

    fn read_packets(&self, batch: &mut PacketBatch) -> Result<()> {
        batch.clear();
        if !self.waker.wait_readable(self.file.as_raw_fd())? {
            return Ok(());
        }
        let room = usize::from(self.mtu) + 256;
        // One wait for everything that is queued. No offload on a phone's TUN: a packet per read.
        while batch.len() < MAX_BATCH {
            let n = self.try_read(batch.spare(room))?;
            if n == 0 {
                break;
            }
            batch.commit(n);
        }
        Ok(())
    }

    fn write_packet(&self, packet: &[u8]) -> Result<()> {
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
