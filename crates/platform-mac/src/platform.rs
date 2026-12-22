//! [`OsPlatform`] for macOS.

use std::sync::Arc;

use oxiwg_engine::{CreatedDevice, UserspaceBackend};
use oxiwg_platform::{Device, Dns, Engine, Firewall, Platform, PlatformError, Result, Routes, TunnelBackend};

use crate::firewall::PfFirewall;
use crate::net;
use crate::utun::UtunDevice;

const DEFAULT_MTU: u16 = 1420;

#[derive(Debug, Default)]
pub struct OsPlatform;

impl Platform for OsPlatform {
    fn engines(&self) -> &'static [Engine] {
        &[Engine::Userspace]
    }

    fn backend(&self, engine: Engine) -> Result<Box<dyn TunnelBackend>> {
        match engine {
            Engine::Userspace => Ok(Box::new(UserspaceBackend::new(Box::new(|config| {
                let mtu = config.interface.mtu.unwrap_or(DEFAULT_MTU);
                let dev = UtunDevice::create(mtu)?;
                let index = Some(u64::from(dev.index()));
                Ok(CreatedDevice::l3(Arc::new(dev) as Arc<dyn Device>, index))
            })))),
            other => Err(PlatformError::EngineUnavailable(other)),
        }
    }

    fn routes(&self) -> Box<dyn Routes> {
        Box::new(net::RouteCmd)
    }

    fn dns(&self) -> Box<dyn Dns> {
        Box::new(net::NetworkSetupDns::default())
    }

    fn firewall(&self) -> Box<dyn Firewall> {
        Box::new(PfFirewall::default())
    }

    fn interfaces(&self) -> Result<Vec<oxiwg_platform::NetInterface>> {
        oxiwg_platform::unix_interfaces()
    }

    fn route_table(&self) -> Result<Vec<oxiwg_platform::RouteEntry>> {
        Ok(crate::netstat::parse(&crate::cmd::run("netstat", &["-rn"])?))
    }

    fn system_resolvers(&self) -> Result<Vec<oxiwg_platform::SystemResolver>> {
        Ok(crate::scutil::parse(&crate::cmd::run("scutil", &["--dns"])?))
    }

    fn ping(&self, target: std::net::IpAddr, timeout: std::time::Duration) -> Result<std::time::Duration> {
        oxiwg_platform::unix_ping(target, timeout)
    }

    fn path_probe(&self) -> Box<dyn oxiwg_platform::PathProbe> {
        Box::new(net::IcmpProbe)
    }

    fn diagnostic_commands(&self) -> &'static [&'static [&'static str]] {
        &[
            &["ifconfig", "-a"],
            &["netstat", "-rn"],
            &["arp", "-an"],
            &["ndp", "-an"],
            &["scutil", "--dns"],
            &["pfctl", "-s", "info"],
            &["pfctl", "-a", "com.apple/oxiwg", "-s", "rules"],
        ]
    }

    fn cleanup_stale(&self) -> Result<()> {
        crate::firewall::remove_stale();
        net::restore_stale_dns();
        Ok(())
    }
}
