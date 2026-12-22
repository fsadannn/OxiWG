//! Linux: kernel WireGuard over netlink, TUN, nftables, rtnetlink and systemd-resolved.
//!
//! Only compiled on its own OS; elsewhere the crate is empty.
#![cfg(target_os = "linux")]
// System calls (ioctl, poll) need `unsafe`; it stays confined to `tun.rs` and `net.rs`.
#![allow(unsafe_code)]

mod cmd;
mod firewall;
mod kernel;
mod net;
mod offload;
mod tun;

use std::sync::Arc;

use oxiwg_engine::{CreatedDevice, UserspaceBackend};
use oxiwg_platform::{Device, Dns, Engine, Firewall, Platform, Result, Routes, TunnelBackend};

pub use firewall::NftFirewall;
pub use kernel::KernelBackend;
pub use tun::{TapDevice, TunDevice};

/// Name of the adapter the Userspace engine creates.
pub const INTERFACE_NAME: &str = "oxiwg0";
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
                let dev = TunDevice::create(INTERFACE_NAME, mtu)?;
                let index = Some(u64::from(dev.index()));
                Ok(CreatedDevice::l3(Arc::new(dev) as Arc<dyn Device>, index))
            })))),
            Engine::Kernel => Ok(Box::new(kernel::KernelBackend::new(INTERFACE_NAME))),
            Engine::Tap => Ok(Box::new(UserspaceBackend::with_engine(
                Engine::Tap,
                Box::new(|config| {
                    let mtu = config.interface.mtu.unwrap_or(DEFAULT_MTU);
                    let tap = TapDevice::create(INTERFACE_NAME, mtu)?;
                    let index = Some(u64::from(tap.index()));
                    let link = oxiwg_l2::ethernet_link(&config.interface.addresses);
                    let dev = oxiwg_l2::EthernetDevice::new(tap, &link);
                    Ok(CreatedDevice {
                        device: Arc::new(dev) as Arc<dyn Device>,
                        index,
                        link: Some(link),
                    })
                }),
            ))),
        }
    }

    fn routes(&self) -> Box<dyn Routes> {
        Box::new(net::IpRoutes)
    }

    fn dns(&self) -> Box<dyn Dns> {
        Box::new(net::ResolvedDns::default())
    }

    fn firewall(&self) -> Box<dyn Firewall> {
        Box::new(firewall::NftFirewall::default())
    }

    fn interfaces(&self) -> Result<Vec<oxiwg_platform::NetInterface>> {
        oxiwg_platform::unix_interfaces()
    }

    fn route_table(&self) -> Result<Vec<oxiwg_platform::RouteEntry>> {
        net::route_table()
    }

    fn system_resolvers(&self) -> Result<Vec<oxiwg_platform::SystemResolver>> {
        net::system_resolvers()
    }

    fn ping(&self, target: std::net::IpAddr, timeout: std::time::Duration) -> Result<std::time::Duration> {
        oxiwg_platform::unix_ping(target, timeout)
    }

    fn path_probe(&self) -> Box<dyn oxiwg_platform::PathProbe> {
        Box::new(net::IcmpProbe)
    }

    fn diagnostic_commands(&self) -> &'static [&'static [&'static str]] {
        &[
            &["ip", "-d", "address"],
            &["ip", "-4", "route", "show", "table", "all"],
            &["ip", "-6", "route", "show", "table", "all"],
            &["ip", "rule"],
            &["ip", "neigh"],
            &["nft", "list", "table", "inet", "oxiwg"],
            &["resolvectl", "status"],
            &["cat", "/etc/resolv.conf"],
        ]
    }

    fn cleanup_stale(&self) -> Result<()> {
        firewall::remove_stale()?;
        // A kernel-engine interface outlives the process; deleting it also drops its routes
        // and its systemd-resolved DNS settings.
        if std::path::Path::new("/sys/class/net")
            .join(INTERFACE_NAME)
            .exists()
        {
            tracing::info!(interface = INTERFACE_NAME, "removing a leftover tunnel interface");
            cmd::run("ip", &["link", "delete", "dev", INTERFACE_NAME])?;
        }
        Ok(())
    }
}
