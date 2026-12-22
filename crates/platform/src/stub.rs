//! Empty implementations that return `NotImplemented`. Used while each
//! operating system is being filled in.

use std::net::IpAddr;

use oxiwg_config::DnsSetting;

use crate::{Dns, Firewall, FirewallPolicy, PlatformError, Result, Route, Routes};

#[derive(Debug, Default)]
pub struct Unimplemented;

impl Routes for Unimplemented {
    fn set_addresses(&mut self, _: u64, _: &[ipnet::IpNet]) -> Result<()> {
        Err(PlatformError::NotImplemented("addresses"))
    }
    fn add(&mut self, _: &Route) -> Result<()> {
        Err(PlatformError::NotImplemented("routes"))
    }
    fn remove(&mut self, _: &Route) -> Result<()> {
        Err(PlatformError::NotImplemented("routes"))
    }
    fn physical_route_to(&self, _: IpAddr) -> Result<Route> {
        Err(PlatformError::NotImplemented("routes"))
    }
}

impl Dns for Unimplemented {
    fn apply(&mut self, _: u64, _: &DnsSetting) -> Result<()> {
        Err(PlatformError::NotImplemented("DNS"))
    }
    fn restore(&mut self) -> Result<()> {
        Ok(())
    }
}

impl Firewall for Unimplemented {
    fn enable(&mut self, _: &FirewallPolicy) -> Result<()> {
        Err(PlatformError::NotImplemented("kill switch"))
    }
    fn disable(&mut self) -> Result<()> {
        Ok(())
    }
    fn is_enabled(&self) -> bool {
        false
    }
}

impl crate::PathProbe for Unimplemented {
    fn link_mtu(&self, _: u64, _: bool) -> Option<u32> {
        None
    }
    fn echo(&self, _: IpAddr, _: u16, _: std::time::Duration) -> Result<std::time::Duration> {
        Err(PlatformError::NotImplemented("measuring the path MTU"))
    }
}
