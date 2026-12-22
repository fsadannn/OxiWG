//! Wintun adapter as a [`Device`]. `wintun.dll` is embedded in the executable (see `dlls.rs`).

use std::sync::Arc;

use oxiwg_platform::{Device, PacketBatch, PlatformError, Result};
use tracing::info;
use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, WAIT_OBJECT_0};
use windows_sys::Win32::System::Threading::{CreateEventW, SetEvent, WaitForMultipleObjects};

/// Fixed GUID: Windows always recognizes the same adapter and doesn't create "Network 2", "Network 3"…
const ADAPTER_GUID: u128 = 0x6f78_6977_672d_4f78_9757_4721_0000_0001;
/// How long a read waits for a packet before returning `Ok(0)` anyway; only a safety net, as
/// [`Device::interrupt`] ends the wait when the engine stops.
const WAIT_MS: u32 = 2_000;
/// Most packets (and bytes) taken from the ring in one [`Device::read_packets`] call.
const BATCH_PACKETS: usize = 64;
const BATCH_BYTES: usize = 256 * 1024;

pub struct WintunDevice {
    session: Arc<wintun::Session>,
    adapter: Arc<wintun::Adapter>,
    mtu: u16,
    /// Manual-reset event set by `interrupt`.
    stop: HANDLE,
}

// SAFETY: the event handle is only waited on and set, both thread-safe.
unsafe impl Send for WintunDevice {}
// SAFETY: as above.
unsafe impl Sync for WintunDevice {}

impl std::fmt::Debug for WintunDevice {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WintunDevice")
            .field("luid", &self.luid())
            .field("mtu", &self.mtu)
            .finish()
    }
}

fn err(e: wintun::Error) -> PlatformError {
    PlatformError::Other(format!("wintun: {e}"))
}

impl WintunDevice {
    pub fn create(name: &str, mtu: u16) -> Result<Self> {
        let path = crate::dlls::wintun()?;
        // SAFETY: full path to the official DLL, just verified by SHA-256.
        let wintun = unsafe { wintun::load_from_path(&path) }
            .map_err(|e| PlatformError::MissingDriver(format!("wintun.dll ({e})")))?;
        // Usually there is no adapter to open, and Wintun logs an error for trying.
        let exists = crate::net::interfaces().map_or(true, |all| all.iter().any(|i| i.name == name));
        let opened = exists
            .then(|| wintun::Adapter::open(&wintun, name).ok())
            .flatten();
        let adapter = match opened {
            Some(a) => a,
            None => wintun::Adapter::create(&wintun, name, "OxiWG", Some(ADAPTER_GUID)).map_err(err)?,
        };
        adapter.set_mtu(usize::from(mtu)).map_err(err)?;
        let session = Arc::new(adapter.start_session(wintun::MAX_RING_CAPACITY).map_err(err)?);
        // SAFETY: an unnamed manual-reset event, initially unset; closed in Drop.
        let stop = unsafe { CreateEventW(std::ptr::null(), 1, 0, std::ptr::null()) };
        if stop.is_null() {
            return Err(std::io::Error::last_os_error().into());
        }
        let dev = Self {
            session,
            adapter,
            mtu,
            stop,
        };
        info!(%name, luid = dev.luid(), mtu, "Wintun adapter ready");
        Ok(dev)
    }

    /// Adapter LUID, for IP Helper.
    pub fn luid(&self) -> u64 {
        // SAFETY: NET_LUID_LH is a union whose Value field covers all its bits.
        unsafe { self.adapter.get_luid().Value }
    }
}

impl WintunDevice {
    /// Waits until the ring has a packet; `false` on timeout or [`Device::interrupt`].
    fn wait_readable(&self) -> Result<bool> {
        let event = self.session.get_read_wait_event().map_err(err)?;
        let handles = [event as HANDLE, self.stop];
        // SAFETY: both events are alive: the session's, and ours until Drop.
        Ok(unsafe { WaitForMultipleObjects(2, handles.as_ptr(), 0, WAIT_MS) } == WAIT_OBJECT_0)
    }
}

impl Device for WintunDevice {
    fn read_packet(&self, buf: &mut [u8]) -> Result<usize> {
        loop {
            if let Some(packet) = self.session.try_receive().map_err(err)? {
                let bytes = packet.bytes();
                let n = bytes.len().min(buf.len());
                buf[..n].copy_from_slice(&bytes[..n]);
                return Ok(n);
            }
            if !self.wait_readable()? {
                return Ok(0);
            }
        }
    }

    /// Takes everything already in the ring (up to a limit), waiting only when it is empty.
    fn read_packets(&self, batch: &mut PacketBatch) -> Result<()> {
        batch.clear();
        let mut bytes = 0;
        loop {
            while batch.len() < BATCH_PACKETS && bytes < BATCH_BYTES {
                let Some(packet) = self.session.try_receive().map_err(err)? else {
                    break;
                };
                bytes += packet.bytes().len();
                batch.push(packet.bytes());
            }
            if !batch.is_empty() || !self.wait_readable()? {
                return Ok(());
            }
        }
    }

    fn write_packet(&self, packet: &[u8]) -> Result<()> {
        let len = u16::try_from(packet.len()).map_err(|_| PlatformError::Other("packet too large".into()))?;
        let mut out = self.session.allocate_send_packet(len).map_err(err)?;
        out.bytes_mut().copy_from_slice(packet);
        self.session.send_packet(out);
        Ok(())
    }

    fn mtu(&self) -> u16 {
        self.mtu
    }

    fn interrupt(&self) {
        // SAFETY: our event, alive until Drop.
        unsafe { SetEvent(self.stop) };
    }
}

impl Drop for WintunDevice {
    fn drop(&mut self) {
        let _ = self.session.shutdown();
        // SAFETY: created in `create`, not used after this.
        unsafe { CloseHandle(self.stop) };
    }
}
