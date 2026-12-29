//! Windows: WireGuardNT, Wintun, WFP, IP Helper and Windows service.
//!
//! Only compiled on Windows; on other systems the crate is empty.
//! The interface index used by `Route` and `TunnelBackend` is the adapter's **LUID**.
#![cfg(windows)]
// Windows API calls need `unsafe`; it stays in `net.rs`, `firewall.rs`, `wintun_device.rs`,
// `tap_device.rs` and `kernel.rs`.
#![allow(unsafe_code)]

mod dlls;
mod firewall;
mod kernel;
mod net;
mod tap_device;
mod wintun_device;

use std::sync::Arc;

use oxiwg_engine::{CreatedDevice, UserspaceBackend};
use oxiwg_platform::{Device, Dns, Engine, Firewall, Platform, Result, Routes, TunnelBackend};

pub use kernel::KernelBackend;
pub use tap_device::TapDevice;
pub use wintun_device::WintunDevice;

/// Name of the adapter the Userspace engine creates.
pub const ADAPTER_NAME: &str = "OxiWG";
const DEFAULT_MTU: u16 = 1420;

#[derive(Debug, Default)]
pub struct OsPlatform;

impl Platform for OsPlatform {
    fn engines(&self) -> &'static [Engine] {
        &[Engine::Kernel, Engine::Userspace, Engine::Tap]
    }

    fn backend(&self, engine: Engine) -> Result<Box<dyn TunnelBackend>> {
        match engine {
            Engine::Userspace => Ok(Box::new(UserspaceBackend::new(Box::new(|config| {
                let mtu = config.interface.mtu.unwrap_or(DEFAULT_MTU);
                let dev = WintunDevice::create(ADAPTER_NAME, mtu)?;
                let luid = Some(dev.luid());
                Ok(CreatedDevice::l3(Arc::new(dev) as Arc<dyn Device>, luid))
            })))),
            Engine::Kernel => Ok(Box::new(kernel::KernelBackend::new(ADAPTER_NAME))),
            // Installs TAP-Windows6 with the embedded installer if the driver is missing.
            Engine::Tap => Ok(Box::new(
                UserspaceBackend::with_engine(
                    Engine::Tap,
                    Box::new(|config| {
                        let mtu = config.interface.mtu.unwrap_or(DEFAULT_MTU);
                        let link = oxiwg_l2::ethernet_link(&config.interface.addresses);
                        let tap = TapDevice::open(mtu, &link)?;
                        let luid = Some(tap.luid());
                        Ok(CreatedDevice {
                            device: Arc::new(oxiwg_l2::EthernetDevice::new(tap, &link)) as Arc<dyn Device>,
                            index: luid,
                            link: Some(link),
                        })
                    }),
                )
                .with_up_limit(TapDevice::open_limit()),
            )),
        }
    }

    fn routes(&self) -> Box<dyn Routes> {
        Box::new(net::IpHelperRoutes)
    }

    fn dns(&self) -> Box<dyn Dns> {
        Box::new(net::InterfaceDns::default())
    }

    fn interfaces(&self) -> Result<Vec<oxiwg_platform::NetInterface>> {
        net::interfaces()
    }

    fn firewall(&self) -> Box<dyn Firewall> {
        Box::new(firewall::WfpFirewall::default())
    }

    fn cleanup_stale(&self) -> Result<()> {
        firewall::remove_stale()
    }

    fn route_table(&self) -> Result<Vec<oxiwg_platform::RouteEntry>> {
        net::route_table()
    }

    fn system_resolvers(&self) -> Result<Vec<oxiwg_platform::SystemResolver>> {
        net::system_resolvers()
    }

    fn ping(&self, target: std::net::IpAddr, timeout: std::time::Duration) -> Result<std::time::Duration> {
        net::ping(target, timeout)
    }

    fn path_probe(&self) -> Box<dyn oxiwg_platform::PathProbe> {
        Box::new(net::IcmpProbe)
    }

    fn tcp_connect(&self, target: std::net::SocketAddr, timeout: std::time::Duration) -> std::io::Result<()> {
        net::tcp_connect(target, timeout)
    }

    fn diagnostic_commands(&self) -> &'static [&'static [&'static str]] {
        const PS: &str = "powershell";
        &[
            &[
                PS,
                "-NoProfile",
                "-Command",
                "Get-NetAdapter | Format-Table -AutoSize Name,InterfaceDescription,ifIndex,Status,MacAddress,LinkSpeed",
            ],
            &["ipconfig", "/all"],
            &["netsh", "interface", "ipv4", "show", "subinterfaces"],
            &["route", "print"],
            &[
                PS,
                "-NoProfile",
                "-Command",
                // Only the TAP adapters' neighbors (the TAP engine's virtual gateway), not every
                // device of the user's LAN. The Kernel and Userspace adapters have no link
                // layer: their "neighbors" are just the addresses the user visited.
                "$i = (Get-NetAdapter | Where-Object InterfaceDescription -match 'TAP-Windows').ifIndex; \
                 if ($i) { Get-NetNeighbor -InterfaceIndex $i | Where-Object State -ne Unreachable | Format-Table -AutoSize } \
                 else { 'no TAP adapter' }",
            ],
            &[
                PS,
                "-NoProfile",
                "-Command",
                "Get-DnsClientServerAddress | Where-Object ServerAddresses | Format-Table -AutoSize",
            ],
        ]
    }
}
