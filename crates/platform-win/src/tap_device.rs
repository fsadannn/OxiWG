//! TAP-Windows6 (`tap0901`, the OpenVPN TAP driver): an Ethernet adapter for the TAP engine.
//!
//! OxiWG uses a `tap0901` adapter that is already there. If the driver isn't installed, it
//! runs the embedded, hash-checked TAP-Windows6 installer from OpenVPN silently (the
//! privileged helper already runs as administrator), which installs the driver and creates
//! one adapter; it can be removed later from "Installed apps" ("TAP-Windows"). The adapter is found in the network adapter class
//! key of the registry, opened as `\\.\Global\{GUID}.tap`, set "connected" with an IOCTL and
//! read/written with overlapped I/O. When adapters exist but none answers like a TAP-Windows6
//! adapter (an old NDIS 5 `tap0901` driver left by another program, say), the embedded
//! installer runs once more: finding `tap0901` adapters, it updates their driver. Ethernet framing, ARP and Neighbor Discovery are done by
//! `oxiwg-l2` on top of it.

use std::mem::zeroed;
use std::net::{IpAddr, Ipv4Addr};
use std::os::windows::process::CommandExt;
use std::process::Command;
use std::ptr::{null, null_mut};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use ipnet::IpNet;
use oxiwg_l2::{FrameDevice, Mac};
use oxiwg_platform::{EthernetLink, PlatformError, Result};
use tracing::{info, warn};
use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_ACCESS_DENIED, ERROR_DEVICE_NOT_CONNECTED, ERROR_FILE_NOT_FOUND, ERROR_GEN_FAILURE,
    ERROR_IO_PENDING, ERROR_PATH_NOT_FOUND, ERROR_SHARING_VIOLATION, ERROR_SUCCESS, GENERIC_READ,
    GENERIC_WRITE, GetLastError, HANDLE, INVALID_HANDLE_VALUE, WAIT_OBJECT_0,
};
use windows_sys::Win32::NetworkManagement::IpHelper::ConvertInterfaceGuidToLuid;
use windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH;
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_ATTRIBUTE_SYSTEM, FILE_FLAG_OVERLAPPED, OPEN_EXISTING, ReadFile, WriteFile,
};
use windows_sys::Win32::System::IO::{CancelIoEx, DeviceIoControl, GetOverlappedResult, OVERLAPPED};
use windows_sys::Win32::System::Registry::{
    HKEY, HKEY_LOCAL_MACHINE, KEY_READ, RRF_RT_REG_SZ, RegCloseKey, RegEnumKeyExW, RegGetValueW,
    RegOpenKeyExW,
};
use windows_sys::Win32::System::Threading::{
    CreateEventW, INFINITE, SetEvent, WaitForMultipleObjects, WaitForSingleObject,
};
use windows_sys::core::GUID;

/// Where to get the driver by hand, for the error when installing it failed.
pub const DRIVER_HINT: &str = "install \"TAP-Windows\" from https://build.openvpn.net/downloads/releases/ \
     (tap-windows-9.24.x) or with OpenVPN, then try again";

/// The installer normally takes a few seconds; past this it is considered stuck.
const INSTALL_TIMEOUT: Duration = Duration::from_secs(180);
/// How long to wait for the new adapter to show up in the registry after the installer ends.
const ADAPTER_WAIT: Duration = Duration::from_secs(15);
const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const ERROR_ELEVATION_REQUIRED: i32 = 740;

/// Network adapters' device class.
const NET_CLASS: &str = r"SYSTEM\CurrentControlSet\Control\Class\{4d36e972-e325-11ce-bfc1-08002be10318}";
const COMPONENT_IDS: &[&str] = &["tap0901", "root\\tap0901"];

/// Wait for a frame at most this long before returning `Ok(0)`; only a safety net, as
/// `interrupt` ends the wait when the engine stops.
const READ_TIMEOUT_MS: u32 = 2_000;
/// Writes in flight at once: a frame is handed to the driver without waiting for the one
/// before it, and a slot is only waited for when it comes round again.
const WRITE_SLOTS: usize = 8;

const fn tap_ioctl(request: u32) -> u32 {
    // CTL_CODE(FILE_DEVICE_UNKNOWN, request, METHOD_BUFFERED, FILE_ANY_ACCESS)
    (0x22 << 16) | (request << 2)
}
const TAP_IOCTL_GET_MAC: u32 = tap_ioctl(1);
const TAP_IOCTL_GET_VERSION: u32 = tap_ioctl(2);
const TAP_IOCTL_SET_MEDIA_STATUS: u32 = tap_ioctl(6);
const TAP_IOCTL_CONFIG_DHCP_MASQ: u32 = tap_ioctl(7);
/// TAP-Windows6 (the NDIS 6 driver) starts at 9.21; older `tap0901` drivers are NDIS 5.
const MIN_DRIVER: (u32, u32) = (9, 21);

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(Some(0)).collect()
}

fn last_error(what: &str) -> PlatformError {
    PlatformError::Other(format!("{what}: {}", std::io::Error::last_os_error()))
}

/// Reads a REG_SZ value of `key\sub`.
fn reg_string(key: HKEY, sub: &[u16], name: &str) -> Option<String> {
    let name = wide(name);
    let mut buf = [0u16; 256];
    let mut size = (buf.len() * 2) as u32;
    // SAFETY: valid key, NUL-terminated names and a buffer of `size` bytes.
    let code = unsafe {
        RegGetValueW(
            key,
            sub.as_ptr(),
            name.as_ptr(),
            RRF_RT_REG_SZ,
            null_mut(),
            buf.as_mut_ptr().cast(),
            &mut size,
        )
    };
    (code == ERROR_SUCCESS).then(|| {
        let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
        String::from_utf16_lossy(&buf[..len])
    })
}

/// The installed `tap0901` adapters; if there are none, installs TAP-Windows6 with the
/// embedded installer and waits for its adapter.
/// Two tunnels starting at once must not run the installer twice.
static INSTALLING: Mutex<()> = Mutex::new(());

fn ensure_driver() -> Result<Vec<String>> {
    let _guard = INSTALLING.lock().unwrap_or_else(|e| e.into_inner());
    let adapters = tap_adapters();
    if !adapters.is_empty() {
        return Ok(adapters);
    }
    let version = crate::dlls::TAP_WINDOWS_VERSION;
    info!(version, "TAP-Windows6 (tap0901) is not installed; installing it");
    install_driver().map_err(|e| {
        PlatformError::MissingDriver(format!(
            "TAP-Windows6 (tap0901) is not installed and installing TAP-Windows {version} failed ({e}): {DRIVER_HINT}"
        ))
    })?;
    let deadline = Instant::now() + ADAPTER_WAIT;
    loop {
        let adapters = tap_adapters();
        if !adapters.is_empty() {
            info!(version, count = adapters.len(), "TAP-Windows6 installed");
            return Ok(adapters);
        }
        if Instant::now() >= deadline {
            return Err(PlatformError::MissingDriver(format!(
                "TAP-Windows {version} was installed but no tap0901 adapter showed up: {DRIVER_HINT}"
            )));
        }
        std::thread::sleep(Duration::from_millis(250));
    }
}

/// Runs the embedded installer over adapters that don't work: it finds `tap0901` adapters
/// and updates their driver instead of adding one. Only once per service run; `None` when
/// that was already done.
fn repair_driver() -> Option<Result<()>> {
    static REPAIRED: AtomicBool = AtomicBool::new(false);
    let _guard = INSTALLING.lock().unwrap_or_else(|e| e.into_inner());
    if REPAIRED.swap(true, Ordering::SeqCst) {
        return None;
    }
    let version = crate::dlls::TAP_WINDOWS_VERSION;
    info!(
        version,
        "no TAP adapter works; reinstalling TAP-Windows to update their driver"
    );
    let result = install_driver();
    match &result {
        Ok(()) => info!(version, "TAP-Windows reinstalled"),
        Err(e) => warn!(version, error = %e, "reinstalling TAP-Windows failed"),
    }
    Some(result)
}

/// Runs the embedded TAP-Windows6 installer silently (`/S`) and waits for it.
fn install_driver() -> Result<()> {
    let installer = crate::dlls::tap_windows_installer()?;
    let mut child = Command::new(&installer)
        .arg("/S")
        .creation_flags(CREATE_NO_WINDOW)
        .spawn()
        .map_err(|e| match e.raw_os_error() {
            Some(ERROR_ELEVATION_REQUIRED) => PlatformError::PermissionDenied,
            _ => PlatformError::Other(format!("starting {}: {e}", installer.display())),
        })?;
    let deadline = Instant::now() + INSTALL_TIMEOUT;
    let status = loop {
        if let Some(status) = child.try_wait()? {
            break status;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            return Err(PlatformError::Other(format!(
                "the installer did not finish in {} s",
                INSTALL_TIMEOUT.as_secs()
            )));
        }
        std::thread::sleep(Duration::from_millis(250));
    };
    if !status.success() {
        return Err(PlatformError::Other(format!(
            "the installer exited with {status}"
        )));
    }
    Ok(())
}

/// The interface GUIDs (`{…}`) of every installed `tap0901` adapter.
fn tap_adapters() -> Vec<String> {
    let mut out = Vec::new();
    let path = wide(NET_CLASS);
    let mut class: HKEY = null_mut();
    // SAFETY: valid path; the key is closed below.
    if unsafe { RegOpenKeyExW(HKEY_LOCAL_MACHINE, path.as_ptr(), 0, KEY_READ, &mut class) } != ERROR_SUCCESS {
        return out;
    }
    for i in 0.. {
        let mut name = [0u16; 64];
        let mut len = name.len() as u32;
        // SAFETY: valid key and buffer of `len` characters.
        let code = unsafe {
            RegEnumKeyExW(
                class,
                i,
                name.as_mut_ptr(),
                &mut len,
                null(),
                null_mut(),
                null_mut(),
                null_mut(),
            )
        };
        if code != ERROR_SUCCESS {
            break;
        }
        let sub: Vec<u16> = name[..len as usize].iter().copied().chain(Some(0)).collect();
        let is_tap = reg_string(class, &sub, "ComponentId")
            .is_some_and(|id| COMPONENT_IDS.iter().any(|c| id.eq_ignore_ascii_case(c)));
        if is_tap && let Some(guid) = reg_string(class, &sub, "NetCfgInstanceId") {
            out.push(guid);
        }
    }
    // SAFETY: opened above.
    unsafe { RegCloseKey(class) };
    out
}

/// LUIDs of every `tap0901` adapter.
pub(crate) fn tap_luids() -> Vec<u64> {
    tap_adapters().iter().filter_map(|g| guid_luid(g)).collect()
}

/// The adapter's LUID, from its interface GUID.
fn guid_luid(guid: &str) -> Option<u64> {
    let g = parse_guid(guid)?;
    let mut luid: NET_LUID_LH = NET_LUID_LH { Value: 0 };
    // SAFETY: valid pointers for the call.
    let code = unsafe { ConvertInterfaceGuidToLuid(&g, &mut luid) };
    // SAFETY: the union's Value covers the whole LUID.
    (code == ERROR_SUCCESS).then_some(unsafe { luid.Value })
}

/// `(LUID, "Name (description)")` of every adapter, to name adapters in errors the way the
/// user sees them in Network Connections.
fn adapter_names() -> Vec<(u64, String)> {
    crate::net::interfaces()
        .unwrap_or_default()
        .into_iter()
        .map(|i| (i.index, format!("\"{}\" ({})", i.name, i.description)))
        .collect()
}

/// Why an adapter could not be used.
#[derive(Debug)]
enum Failure {
    /// Another program has it open (the driver allows one handle per adapter).
    InUse,
    /// Nothing to open: the adapter is disabled or being removed.
    Unavailable(String),
    /// It opened but doesn't answer like a TAP-Windows6 adapter: an old or another
    /// program's TAP driver, or a driver in a bad state.
    Broken(String),
}

impl std::fmt::Display for Failure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Failure::InUse => f.write_str("in use by another program"),
            Failure::Unavailable(e) => write!(f, "disabled or not ready ({e})"),
            Failure::Broken(e) => f.write_str(e),
        }
    }
}

struct AdapterFailure {
    name: String,
    kind: Failure,
}

/// The error when no adapter could be used: each adapter's reason, then what to do.
/// `repair` is the outcome of reinstalling the driver, when that was tried.
fn no_adapter_error(
    failures: &[AdapterFailure],
    repair: Option<std::result::Result<(), String>>,
) -> PlatformError {
    let mut msg = String::from("no TAP-Windows adapter could be used: ");
    let list: Vec<String> = failures
        .iter()
        .map(|f| format!("{}: {}", f.name, f.kind))
        .collect();
    msg.push_str(&list.join("; "));
    if failures.iter().all(|f| matches!(f.kind, Failure::InUse)) {
        msg.push_str(
            ". Another VPN program (such as OpenVPN) is using them: close it and try again, \
             or add another TAP adapter",
        );
    } else if failures.iter().any(|f| matches!(f.kind, Failure::Broken(_))) {
        let version = crate::dlls::TAP_WINDOWS_VERSION;
        match repair {
            Some(Ok(())) => msg.push_str(&format!(
                ". Reinstalling TAP-Windows {version} did not fix it: restart Windows, or remove \
                 these adapters in Device Manager (Network adapters) and connect again so OxiWG \
                 installs a fresh one"
            )),
            Some(Err(e)) => msg.push_str(&format!(
                ". Reinstalling TAP-Windows {version} failed ({e}): {DRIVER_HINT}"
            )),
            None => msg.push_str(
                ". These adapters likely belong to an old or another program's TAP driver: \
                 remove them in Device Manager (Network adapters) and connect again so OxiWG \
                 installs a fresh one, or restart Windows",
            ),
        }
    } else {
        msg.push_str(". Enable the adapter in Network Connections and try again");
    }
    PlatformError::Other(msg)
}

/// Parses `{xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx}`.
fn parse_guid(s: &str) -> Option<GUID> {
    let hex: String = s
        .trim_matches(|c| c == '{' || c == '}')
        .chars()
        .filter(|&c| c != '-')
        .collect();
    (hex.len() == 32).then_some(())?;
    Some(GUID::from_u128(u128::from_str_radix(&hex, 16).ok()?))
}

/// IPv4 DHCP answers from the driver itself (OpenVPN's "DHCP masquerade"): if Windows asks for
/// an address over DHCP, it gets the same one OxiWG sets, never an APIPA 169.254.x.x.
fn dhcp_masq(handle: HANDLE, link: &EthernetLink) {
    let (Some(IpNet::V4(net)), Some(IpAddr::V4(server))) = (
        link.addresses.iter().find(|a| a.addr().is_ipv4()).copied(),
        link.gateway_v4,
    ) else {
        return;
    };
    let be = |ip: Ipv4Addr| u32::from_ne_bytes(ip.octets());
    // address, netmask, DHCP server, lease time (seconds): all in network byte order but the lease.
    let args: [u32; 4] = [be(net.addr()), be(net.netmask()), be(server), 365 * 24 * 3600];
    if let Err(e) = ioctl(
        handle,
        TAP_IOCTL_CONFIG_DHCP_MASQ,
        "TAP_IOCTL_CONFIG_DHCP_MASQ",
        &args,
        &mut [],
    ) {
        warn!(error = %e, "could not configure the TAP adapter's DHCP answers");
    }
}

/// `name` is the request's name, for the error: "DeviceIoControl" alone doesn't say which
/// request a driver refused.
fn ioctl<I: Copy>(handle: HANDLE, code: u32, name: &str, input: &[I], output: &mut [u8]) -> Result<u32> {
    let mut returned = 0u32;
    // SAFETY: an event-less OVERLAPPED on the stack, waited for before returning.
    unsafe {
        let mut ov: OVERLAPPED = zeroed();
        ov.hEvent = CreateEventW(null(), 1, 0, null());
        if ov.hEvent.is_null() {
            return Err(last_error("CreateEventW"));
        }
        let ok = DeviceIoControl(
            handle,
            code,
            input.as_ptr().cast(),
            size_of_val(input) as u32,
            output.as_mut_ptr().cast(),
            output.len() as u32,
            &mut returned,
            &mut ov,
        );
        let result = if ok != 0
            || (GetLastError() == ERROR_IO_PENDING && {
                GetOverlappedResult(handle, &ov, &mut returned, 1) != 0
            }) {
            Ok(returned)
        } else {
            Err(last_error(name))
        };
        CloseHandle(ov.hEvent);
        result
    }
}

/// An overlapped operation whose buffer and OVERLAPPED stay put while it's pending.
struct Pending {
    ov: Box<OVERLAPPED>,
    buf: Box<[u8]>,
    busy: bool,
}

impl Pending {
    fn new(size: usize) -> Result<Self> {
        // SAFETY: plain-data struct; the event is closed in TapDevice's Drop.
        let mut ov: Box<OVERLAPPED> = Box::new(unsafe { zeroed() });
        // SAFETY: plain call (manual-reset event, initially clear).
        ov.hEvent = unsafe { CreateEventW(null(), 1, 0, null()) };
        if ov.hEvent.is_null() {
            return Err(last_error("CreateEventW"));
        }
        Ok(Pending {
            ov,
            buf: vec![0; size].into_boxed_slice(),
            busy: false,
        })
    }
}

pub struct TapDevice {
    handle: HANDLE,
    guid: String,
    luid: u64,
    mac: Mac,
    mtu: u16,
    read: Mutex<Pending>,
    /// Ring of [`WRITE_SLOTS`] writes; the `usize` is the next slot to use.
    write: Mutex<(Vec<Pending>, usize)>,
    /// Manual-reset event set by `interrupt`.
    stop: HANDLE,
}

// SAFETY: the file HANDLE may be used from any thread; each direction has its own Mutex.
unsafe impl Send for TapDevice {}
// SAFETY: see above.
unsafe impl Sync for TapDevice {}

impl std::fmt::Debug for TapDevice {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TapDevice")
            .field("guid", &self.guid)
            .field("luid", &self.luid)
            .field("mtu", &self.mtu)
            .finish_non_exhaustive()
    }
}

impl TapDevice {
    /// Opens the first `tap0901` adapter that isn't in use (each one can be opened only once),
    /// sets it connected and sets its IP MTU.
    /// Installs the driver first if there is no adapter at all. If adapters exist but none
    /// answers like a TAP-Windows6 adapter (an old or another program's TAP driver), runs the
    /// embedded installer once, which updates the driver of every `tap0901` adapter, and
    /// tries again.
    pub fn open(mtu: u16, link: &EthernetLink) -> Result<Self> {
        let adapters = ensure_driver()?;
        let failures = match Self::open_first(&adapters, mtu, link) {
            Ok(dev) => return Ok(dev),
            Err(f) => f,
        };
        let broken = failures.iter().any(|f| matches!(f.kind, Failure::Broken(_)));
        let in_use = failures.iter().any(|f| matches!(f.kind, Failure::InUse));
        if !broken || in_use {
            return Err(no_adapter_error(&failures, None));
        }
        let repaired = match repair_driver() {
            Some(Ok(())) => Ok(()),
            Some(Err(e)) => Err(e.to_string()),
            // Already tried since the service started: don't reinstall on every connect.
            None => return Err(no_adapter_error(&failures, None)),
        };
        if repaired.is_err() {
            return Err(no_adapter_error(&failures, Some(repaired)));
        }
        // The update restarts the adapters; give them a moment to come back.
        let deadline = Instant::now() + ADAPTER_WAIT;
        loop {
            std::thread::sleep(Duration::from_millis(500));
            let failures = match Self::open_first(&tap_adapters(), mtu, link) {
                Ok(dev) => return Ok(dev),
                Err(f) => f,
            };
            if Instant::now() >= deadline {
                return Err(no_adapter_error(&failures, Some(Ok(()))));
            }
        }
    }

    /// Longest [`open`](Self::open) should take: with no adapter it runs the installer first.
    /// Repairing a broken driver runs it too, but there it only takes a few seconds.
    pub fn open_limit() -> Duration {
        if tap_adapters().is_empty() {
            INSTALL_TIMEOUT + ADAPTER_WAIT + Duration::from_secs(30)
        } else {
            Duration::from_secs(90)
        }
    }

    /// Tries each adapter in turn; on failure, why each one failed.
    fn open_first(
        adapters: &[String],
        mtu: u16,
        link: &EthernetLink,
    ) -> std::result::Result<Self, Vec<AdapterFailure>> {
        let names = adapter_names();
        let mut failures = Vec::new();
        for guid in adapters {
            match Self::open_one(guid, mtu, link) {
                Ok(dev) => return Ok(dev),
                Err(kind) => {
                    let name = guid_luid(guid)
                        .and_then(|l| names.iter().find(|(luid, _)| *luid == l))
                        .map(|(_, n)| n.clone())
                        .unwrap_or_else(|| guid.clone());
                    warn!(%guid, adapter = %name, error = %kind, "TAP adapter not usable");
                    failures.push(AdapterFailure { name, kind });
                }
            }
        }
        Err(failures)
    }

    fn open_one(guid: &str, mtu: u16, link: &EthernetLink) -> std::result::Result<Self, Failure> {
        let path = wide(&format!(r"\\.\Global\{guid}.tap"));
        // SAFETY: valid path; the handle is owned by the returned TapDevice.
        let handle = unsafe {
            CreateFileW(
                path.as_ptr(),
                GENERIC_READ | GENERIC_WRITE,
                0,
                null(),
                OPEN_EXISTING,
                FILE_ATTRIBUTE_SYSTEM | FILE_FLAG_OVERLAPPED,
                null_mut(),
            )
        };
        if handle == INVALID_HANDLE_VALUE {
            let e = std::io::Error::last_os_error();
            return Err(match e.raw_os_error().map(|c| c as u32) {
                // The driver lets one handle per adapter: someone else has it open
                // (STATUS_UNSUCCESSFUL comes back as ERROR_GEN_FAILURE).
                Some(ERROR_GEN_FAILURE | ERROR_ACCESS_DENIED | ERROR_SHARING_VIOLATION) => Failure::InUse,
                // No device behind the name: the adapter is disabled or being removed.
                Some(ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND | ERROR_DEVICE_NOT_CONNECTED) => {
                    Failure::Unavailable(e.to_string())
                }
                _ => Failure::Broken(format!("opening it: {e}")),
            });
        }
        let other = |e: PlatformError| Failure::Broken(e.to_string());
        // From here on, Drop closes the handle if anything fails.
        let mut dev = TapDevice {
            handle,
            guid: guid.to_owned(),
            luid: 0,
            mac: [0; 6],
            mtu,
            read: Mutex::new(Pending::new(65536).map_err(other)?),
            write: Mutex::new((
                (0..WRITE_SLOTS)
                    .map(|_| Pending::new(usize::from(mtu) + 64))
                    .collect::<Result<_>>()
                    .map_err(other)?,
                0,
            )),
            // SAFETY: plain call (manual-reset event, initially clear); closed in Drop.
            stop: unsafe { CreateEventW(null(), 1, 0, null()) },
        };
        if dev.stop.is_null() {
            return Err(other(last_error("CreateEventW")));
        }

        let mut version = [0u8; 12];
        ioctl(
            handle,
            TAP_IOCTL_GET_VERSION,
            "TAP_IOCTL_GET_VERSION",
            &[0u8; 0],
            &mut version,
        )
        .map_err(other)?;
        let v = |i: usize| u32::from_ne_bytes(version[i..i + 4].try_into().expect("4 bytes"));
        let driver = (v(0), v(4));
        if driver < MIN_DRIVER {
            return Err(Failure::Broken(format!(
                "its driver is TAP-Windows {}.{}, older than the TAP-Windows6 {}.{} OxiWG needs",
                driver.0, driver.1, MIN_DRIVER.0, MIN_DRIVER.1
            )));
        }
        let mut mac = [0u8; 6];
        ioctl(
            handle,
            TAP_IOCTL_GET_MAC,
            "TAP_IOCTL_GET_MAC",
            &[0u8; 0],
            &mut mac,
        )
        .map_err(other)?;
        dev.mac = mac;

        dev.luid = guid_luid(guid).ok_or_else(|| Failure::Broken(format!("no LUID for adapter {guid}")))?;

        dhcp_masq(handle, link);
        crate::net::set_ip_mtu(dev.luid, mtu).map_err(other)?;
        ioctl(
            handle,
            TAP_IOCTL_SET_MEDIA_STATUS,
            "TAP_IOCTL_SET_MEDIA_STATUS",
            &[1u32],
            &mut [],
        )
        .map_err(other)?;
        info!(
            %guid,
            luid = dev.luid,
            // In the usual form, so the usage log hides the device's part.
            mac = %dev.mac.map(|b| format!("{b:02x}")).join(":"),
            mtu,
            driver = format!("{}.{}", driver.0, driver.1),
            "TAP adapter ready"
        );
        Ok(dev)
    }

    pub fn luid(&self) -> u64 {
        self.luid
    }
}

impl FrameDevice for TapDevice {
    fn read_frame(&self, out: &mut [u8]) -> Result<usize> {
        let mut p = self.read.lock().unwrap_or_else(|e| e.into_inner());
        let p = &mut *p;
        let mut n = 0u32;
        if !p.busy {
            // SAFETY: buffer and OVERLAPPED are boxed and live until the read completes (Drop
            // cancels and waits for a pending one).
            let ok = unsafe {
                ReadFile(
                    self.handle,
                    p.buf.as_mut_ptr(),
                    p.buf.len() as u32,
                    &mut n,
                    &mut *p.ov,
                )
            };
            // SAFETY: plain call.
            if ok == 0 && unsafe { GetLastError() } != ERROR_IO_PENDING {
                return Err(last_error("reading from the TAP adapter"));
            }
            p.busy = true;
        }
        let events = [p.ov.hEvent, self.stop];
        // SAFETY: this OVERLAPPED's event and ours, both alive.
        if unsafe { WaitForMultipleObjects(2, events.as_ptr(), 0, READ_TIMEOUT_MS) } != WAIT_OBJECT_0 {
            return Ok(0); // still pending (or stopping): picked up on the next call
        }
        p.busy = false;
        // SAFETY: the operation completed (its event is set).
        if unsafe { GetOverlappedResult(self.handle, &*p.ov, &mut n, 0) } == 0 {
            return Err(last_error("reading from the TAP adapter"));
        }
        let n = (n as usize).min(out.len());
        out[..n].copy_from_slice(&p.buf[..n]);
        Ok(n)
    }

    fn write_frame(&self, frame: &[u8]) -> Result<()> {
        let mut ring = self.write.lock().unwrap_or_else(|e| e.into_inner());
        let (slots, next) = &mut *ring;
        let p = &mut slots[*next];
        *next = (*next + 1) % WRITE_SLOTS;
        let mut n = 0u32;
        if p.busy {
            p.busy = false;
            // SAFETY: the slot's earlier write; its buffer and OVERLAPPED are still alive.
            if unsafe { GetOverlappedResult(self.handle, &*p.ov, &mut n, 1) } == 0 {
                warn!(error = %last_error("an earlier TAP write"), "TAP write failed");
            }
        }
        let len = frame.len().min(p.buf.len());
        p.buf[..len].copy_from_slice(&frame[..len]);
        // SAFETY: buffer and OVERLAPPED are boxed and live until the write completes: the slot
        // is waited for before reuse, and Drop waits for every busy slot.
        unsafe {
            if WriteFile(self.handle, p.buf.as_ptr(), len as u32, &mut n, &mut *p.ov) == 0 {
                if GetLastError() != ERROR_IO_PENDING {
                    return Err(last_error("writing to the TAP adapter"));
                }
                p.busy = true;
            }
        }
        Ok(())
    }

    fn mac(&self) -> Mac {
        self.mac
    }

    fn mtu(&self) -> u16 {
        self.mtu
    }

    fn interrupt(&self) {
        // SAFETY: our event, alive until Drop.
        unsafe { SetEvent(self.stop) };
    }
}

impl Drop for TapDevice {
    fn drop(&mut self) {
        // SAFETY: our handle and events; a pending read is cancelled and waited for before
        // its buffer is freed.
        unsafe {
            let _ = ioctl(
                self.handle,
                TAP_IOCTL_SET_MEDIA_STATUS,
                "TAP_IOCTL_SET_MEDIA_STATUS",
                &[0u32],
                &mut [],
            );
            let read = self.read.get_mut().unwrap_or_else(|e| e.into_inner());
            let (writes, _) = self.write.get_mut().unwrap_or_else(|e| e.into_inner());
            for p in std::iter::once(read).chain(writes.iter_mut()) {
                if p.busy {
                    CancelIoEx(self.handle, &*p.ov);
                    WaitForSingleObject(p.ov.hEvent, INFINITE);
                }
                CloseHandle(p.ov.hEvent);
            }
            if !self.stop.is_null() {
                CloseHandle(self.stop);
            }
            CloseHandle(self.handle);
        }
        info!(guid = %self.guid, "TAP adapter released");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guid_parses() {
        let g = parse_guid("{6F786977-672D-4677-7000-000000000001}").unwrap();
        assert_eq!(g.data1, 0x6f786977);
        assert_eq!(g.data2, 0x672d);
        assert_eq!(g.data4[7], 1);
        assert!(parse_guid("{nope}").is_none());
    }

    #[test]
    fn ioctl_codes_match_the_driver() {
        // Values from tap-windows6's tap-windows.h.
        assert_eq!(TAP_IOCTL_GET_MAC, 0x0022_0004);
        assert_eq!(TAP_IOCTL_SET_MEDIA_STATUS, 0x0022_0018);
        assert_eq!(TAP_IOCTL_CONFIG_DHCP_MASQ, 0x0022_001c);
    }
}
