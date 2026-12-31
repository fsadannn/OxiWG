//! Unix: a self-pipe that wakes a thread blocked in `poll()` on a device, so devices can wait
//! for packets without a timeout and still stop at once.
#![allow(unsafe_code)]

use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

/// How long a device waits for a packet before returning `Ok(0)` anyway. Only a safety net:
/// [`Waker::wake`] ends the wait when the engine stops.
pub const IDLE_WAIT_MS: libc::c_int = 2_000;

#[derive(Debug)]
pub struct Waker {
    read: OwnedFd,
    write: OwnedFd,
}

fn nonblocking_cloexec(fd: libc::c_int) -> io::Result<()> {
    // SAFETY: fcntl on a descriptor we own.
    unsafe {
        let fl = libc::fcntl(fd, libc::F_GETFL);
        if fl < 0 || libc::fcntl(fd, libc::F_SETFL, fl | libc::O_NONBLOCK) < 0 {
            return Err(io::Error::last_os_error());
        }
        let fd_flags = libc::fcntl(fd, libc::F_GETFD);
        if fd_flags < 0 || libc::fcntl(fd, libc::F_SETFD, fd_flags | libc::FD_CLOEXEC) < 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

impl Waker {
    pub fn new() -> io::Result<Self> {
        let mut fds = [0 as libc::c_int; 2];
        // SAFETY: `fds` has room for the two descriptors pipe() writes.
        if unsafe { libc::pipe(fds.as_mut_ptr()) } != 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: pipe() just created both descriptors; they are owned from here on.
        let (read, write) = unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) };
        nonblocking_cloexec(read.as_raw_fd())?;
        nonblocking_cloexec(write.as_raw_fd())?;
        Ok(Waker { read, write })
    }

    /// Makes [`wait_readable`](Self::wait_readable) return. Stays signalled.
    pub fn wake(&self) {
        // SAFETY: one byte from a valid buffer; a full pipe (EAGAIN) is already signalled.
        unsafe { libc::write(self.write.as_raw_fd(), [1u8].as_ptr().cast(), 1) };
    }

    /// Takes earlier wake-ups back, so waiting works again: for a device that outlives the
    /// engine that was stopped.
    pub fn clear(&self) {
        let mut buf = [0u8; 64];
        // SAFETY: reads into a valid buffer of that length; the pipe is non-blocking.
        while unsafe { libc::read(self.read.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len()) } > 0 {}
    }

    /// Waits until `fd` is readable (`true`), or the waker was woken or [`IDLE_WAIT_MS`] passed
    /// (`false`).
    pub fn wait_readable(&self, fd: libc::c_int) -> io::Result<bool> {
        let mut fds = [
            libc::pollfd {
                fd,
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: self.read.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            },
        ];
        // SAFETY: two valid pollfds.
        let n = unsafe { libc::poll(fds.as_mut_ptr(), 2, IDLE_WAIT_MS) };
        if n < 0 {
            let err = io::Error::last_os_error();
            return if err.kind() == io::ErrorKind::Interrupted {
                Ok(false)
            } else {
                Err(err)
            };
        }
        if fds[1].revents != 0 {
            return Ok(false);
        }
        Ok(fds[0].revents != 0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, Instant};

    #[test]
    fn wake_ends_the_wait() {
        let w = std::sync::Arc::new(Waker::new().unwrap());
        // The read end of another pipe that never gets data.
        let idle = Waker::new().unwrap();
        let w2 = w.clone();
        let t = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(50));
            w2.wake();
        });
        let start = Instant::now();
        assert!(!w.wait_readable(idle.read.as_raw_fd()).unwrap());
        assert!(start.elapsed() < Duration::from_millis(1000));
        t.join().unwrap();

        // Stays signalled until cleared; then it waits for the descriptor again.
        assert!(!w.wait_readable(idle.read.as_raw_fd()).unwrap());
        w.clear();
        idle.wake();
        assert!(w.wait_readable(idle.read.as_raw_fd()).unwrap());
    }
}
