//! Kill switch and DNS protection with WFP (Windows Filtering Platform).
//!
//! **Dynamic** WFP session: if the service dies, Windows removes all filters by itself and
//! the machine doesn't lose connectivity. Filters live in a dedicated sublayer and are
//! replaced in a transaction, with no window where there are no rules.
//!
//! Weights within the sublayer (highest wins):
//! - 15 permit loopback
//! - 14 permit DNS (port 53) to the tunnel's servers (with the kill switch, only through the
//!   tunnel), and over allowed adapters; and the WireGuard server, if it listens on that port
//! - 13 block all other DNS
//! - 12 permit the tunnel, allowed adapters, endpoints, local networks (allow LAN), DHCP and NDP
//! -  0 block everything (kill switch only)

use std::mem::zeroed;
use std::net::{IpAddr, SocketAddr};

use ipnet::IpNet;
use std::ptr::{null, null_mut};

use oxiwg_platform::{Firewall, FirewallPolicy, LOCAL_IPV6, PlatformError, Result};
use tracing::{info, warn};
use windows_sys::Win32::Foundation::{ERROR_ACCESS_DENIED, HANDLE};
use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::*;
use windows_sys::Win32::Networking::WinSock::{IPPROTO_ICMPV6, IPPROTO_TCP, IPPROTO_UDP};
use windows_sys::Win32::System::Rpc::RPC_C_AUTHN_WINNT;
use windows_sys::core::GUID;

/// OxiWG's own sublayer.
const SUBLAYER: GUID = GUID::from_u128(0x6f786977_672d_4677_7000_000000000001);

#[derive(Clone, Copy, Debug, PartialEq)]
enum Cond {
    Loopback,
    LocalInterface(u64),
    Protocol(i32),
    RemotePort(u16),
    LocalPort(u16),
    RemoteAddr(IpAddr),
    RemoteNet(IpNet),
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Family {
    V4,
    V6,
}

fn check(code: u32, what: &str) -> Result<()> {
    match code {
        0 => Ok(()),
        ERROR_ACCESS_DENIED => Err(PlatformError::PermissionDenied),
        c => Err(PlatformError::Other(format!("WFP, {what}: error 0x{c:08x}"))),
    }
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// A filter waiting to be added.
struct Rule {
    family: Family,
    inbound: bool,
    weight: u8,
    permit: bool,
    conds: Vec<Cond>,
}

impl Rule {
    fn layer(&self) -> GUID {
        match (self.family, self.inbound) {
            (Family::V4, false) => FWPM_LAYER_ALE_AUTH_CONNECT_V4,
            (Family::V6, false) => FWPM_LAYER_ALE_AUTH_CONNECT_V6,
            (Family::V4, true) => FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
            (Family::V6, true) => FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
        }
    }
}

/// Lets the encrypted traffic out to the WireGuard server.
fn endpoint_rule(ep: &SocketAddr, weight: u8) -> Rule {
    Rule {
        family: if ep.is_ipv4() { Family::V4 } else { Family::V6 },
        inbound: false,
        weight,
        permit: true,
        conds: vec![
            Cond::Protocol(IPPROTO_UDP),
            Cond::RemoteAddr(ep.ip()),
            Cond::RemotePort(ep.port()),
        ],
    }
}

/// Rules for the policy, independent of the API (so they can be reasoned about and tested).
fn rules(policy: &FirewallPolicy) -> Vec<Rule> {
    let mut out = Vec::new();
    let both = |out: &mut Vec<Rule>, inbound: bool, weight: u8, permit: bool, conds: Vec<Cond>| {
        for family in [Family::V4, Family::V6] {
            out.push(Rule {
                family,
                inbound,
                weight,
                permit,
                conds: conds.clone(),
            });
        }
    };
    let any_rules = !policy.is_noop();
    if any_rules {
        both(&mut out, false, 15, true, vec![Cond::Loopback]);
        both(&mut out, true, 15, true, vec![Cond::Loopback]);
    }
    if let Some(servers) = &policy.dns_servers {
        for ip in servers {
            let family = if ip.is_ipv4() { Family::V4 } else { Family::V6 };
            for proto in [IPPROTO_UDP, IPPROTO_TCP] {
                let mut conds = vec![Cond::Protocol(proto), Cond::RemotePort(53), Cond::RemoteAddr(*ip)];
                if policy.only_through_tunnel(*ip) {
                    conds.push(Cond::LocalInterface(policy.tunnel_interface));
                }
                out.push(Rule {
                    family,
                    inbound: false,
                    weight: 14,
                    permit: true,
                    conds,
                });
            }
        }
        for ep in policy.endpoints_on_dns_port() {
            out.push(endpoint_rule(ep, 14));
        }
        // Allowed adapters (e.g. another VPN client's) keep their own DNS.
        for &i in &policy.allowed_interfaces {
            for proto in [IPPROTO_UDP, IPPROTO_TCP] {
                both(
                    &mut out,
                    false,
                    14,
                    true,
                    vec![
                        Cond::LocalInterface(i),
                        Cond::Protocol(proto),
                        Cond::RemotePort(53),
                    ],
                );
            }
        }
        for proto in [IPPROTO_UDP, IPPROTO_TCP] {
            both(
                &mut out,
                false,
                13,
                false,
                vec![Cond::Protocol(proto), Cond::RemotePort(53)],
            );
        }
    }
    if policy.kill_switch {
        for &i in std::iter::once(&policy.tunnel_interface).chain(&policy.allowed_interfaces) {
            both(&mut out, false, 12, true, vec![Cond::LocalInterface(i)]);
            both(&mut out, true, 12, true, vec![Cond::LocalInterface(i)]);
        }
        for ep in &policy.allowed_endpoints {
            out.push(endpoint_rule(ep, 12));
        }
        // Allow LAN: the local network's ranges, both directions.
        for net in &policy.allowed_networks {
            let family = if net.addr().is_ipv4() {
                Family::V4
            } else {
                Family::V6
            };
            for inbound in [false, true] {
                out.push(Rule {
                    family,
                    inbound,
                    weight: 12,
                    permit: true,
                    conds: vec![Cond::RemoteNet(*net)],
                });
            }
        }
        // DHCP and DHCPv6.
        out.push(Rule {
            family: Family::V4,
            inbound: false,
            weight: 12,
            permit: true,
            conds: vec![
                Cond::Protocol(IPPROTO_UDP),
                Cond::LocalPort(68),
                Cond::RemotePort(67),
            ],
        });
        out.push(Rule {
            family: Family::V6,
            inbound: false,
            weight: 12,
            permit: true,
            conds: vec![
                Cond::Protocol(IPPROTO_UDP),
                Cond::LocalPort(546),
                Cond::RemotePort(547),
            ],
        });
        // NDP: on the ALE layers, the ICMP type goes in the local port field.
        for icmp_type in [133u16, 134, 135, 136, 137] {
            for inbound in [false, true] {
                out.push(Rule {
                    family: Family::V6,
                    inbound,
                    weight: 12,
                    permit: true,
                    conds: vec![Cond::Protocol(IPPROTO_ICMPV6), Cond::LocalPort(icmp_type)],
                });
            }
        }
        both(&mut out, false, 0, false, vec![]);
        both(&mut out, true, 0, false, vec![]);
    } else if policy.block_ipv6 {
        // Outbound only, like the tunnel's IPv4. A blocked connect fails at once, so programs
        // fall back to IPv4 without waiting.
        let mut v6 = |weight, permit, conds| {
            out.push(Rule {
                family: Family::V6,
                inbound: false,
                weight,
                permit,
                conds,
            });
        };
        for &i in std::iter::once(&policy.tunnel_interface).chain(&policy.allowed_interfaces) {
            v6(12, true, vec![Cond::LocalInterface(i)]);
        }
        for ep in policy.allowed_endpoints.iter().filter(|e| e.is_ipv6()) {
            v6(
                12,
                true,
                vec![
                    Cond::Protocol(IPPROTO_UDP),
                    Cond::RemoteAddr(ep.ip()),
                    Cond::RemotePort(ep.port()),
                ],
            );
        }
        for net in LOCAL_IPV6 {
            v6(
                12,
                true,
                vec![Cond::RemoteNet(net.parse().expect("valid constant"))],
            );
        }
        v6(0, false, vec![]);
    }
    out
}

/// Adds a filter. The data the conditions point to lives in this function.
fn add_filter(engine: HANDLE, rule: &Rule) -> Result<u64> {
    let mut u64s: Vec<Box<u64>> = Vec::new();
    let mut arrays: Vec<Box<FWP_BYTE_ARRAY16>> = Vec::new();
    let mut masks4: Vec<Box<FWP_V4_ADDR_AND_MASK>> = Vec::new();
    let mut masks6: Vec<Box<FWP_V6_ADDR_AND_MASK>> = Vec::new();
    let mut conds: Vec<FWPM_FILTER_CONDITION0> = Vec::new();
    for c in &rule.conds {
        // SAFETY: plain-data struct; the field selected by `type` is filled in.
        let mut fc: FWPM_FILTER_CONDITION0 = unsafe { zeroed() };
        fc.matchType = FWP_MATCH_EQUAL;
        match *c {
            Cond::Loopback => {
                fc.fieldKey = FWPM_CONDITION_FLAGS;
                fc.matchType = FWP_MATCH_FLAGS_ALL_SET;
                fc.conditionValue.r#type = FWP_UINT32;
                fc.conditionValue.Anonymous.uint32 = FWP_CONDITION_FLAG_IS_LOOPBACK;
            }
            Cond::LocalInterface(luid) => {
                u64s.push(Box::new(luid));
                fc.fieldKey = FWPM_CONDITION_IP_LOCAL_INTERFACE;
                fc.conditionValue.r#type = FWP_UINT64;
                fc.conditionValue.Anonymous.uint64 = &mut **u64s.last_mut().unwrap();
            }
            Cond::Protocol(p) => {
                fc.fieldKey = FWPM_CONDITION_IP_PROTOCOL;
                fc.conditionValue.r#type = FWP_UINT8;
                fc.conditionValue.Anonymous.uint8 = p as u8;
            }
            Cond::RemotePort(p) | Cond::LocalPort(p) => {
                fc.fieldKey = if matches!(c, Cond::RemotePort(_)) {
                    FWPM_CONDITION_IP_REMOTE_PORT
                } else {
                    FWPM_CONDITION_IP_LOCAL_PORT
                };
                fc.conditionValue.r#type = FWP_UINT16;
                fc.conditionValue.Anonymous.uint16 = p;
            }
            Cond::RemoteAddr(IpAddr::V4(v4)) => {
                fc.fieldKey = FWPM_CONDITION_IP_REMOTE_ADDRESS;
                fc.conditionValue.r#type = FWP_UINT32;
                fc.conditionValue.Anonymous.uint32 = u32::from(v4); // host byte order
            }
            Cond::RemoteNet(IpNet::V4(n)) => {
                masks4.push(Box::new(FWP_V4_ADDR_AND_MASK {
                    addr: u32::from(n.network()), // host byte order
                    mask: u32::from(n.netmask()),
                }));
                fc.fieldKey = FWPM_CONDITION_IP_REMOTE_ADDRESS;
                fc.conditionValue.r#type = FWP_V4_ADDR_MASK;
                fc.conditionValue.Anonymous.v4AddrMask = &mut **masks4.last_mut().unwrap();
            }
            Cond::RemoteNet(IpNet::V6(n)) => {
                masks6.push(Box::new(FWP_V6_ADDR_AND_MASK {
                    addr: n.network().octets(),
                    prefixLength: n.prefix_len(),
                }));
                fc.fieldKey = FWPM_CONDITION_IP_REMOTE_ADDRESS;
                fc.conditionValue.r#type = FWP_V6_ADDR_MASK;
                fc.conditionValue.Anonymous.v6AddrMask = &mut **masks6.last_mut().unwrap();
            }
            Cond::RemoteAddr(IpAddr::V6(v6)) => {
                arrays.push(Box::new(FWP_BYTE_ARRAY16 {
                    byteArray16: v6.octets(),
                }));
                fc.fieldKey = FWPM_CONDITION_IP_REMOTE_ADDRESS;
                fc.conditionValue.r#type = FWP_BYTE_ARRAY16_TYPE;
                fc.conditionValue.Anonymous.byteArray16 = &mut **arrays.last_mut().unwrap();
            }
        }
        conds.push(fc);
    }

    let mut name = wide("OxiWG");
    // SAFETY: plain-data struct; the pointers (name, conditions and their values)
    // point to local data that lives until after the call.
    unsafe {
        let mut f: FWPM_FILTER0 = zeroed();
        f.displayData.name = name.as_mut_ptr();
        f.layerKey = rule.layer();
        f.subLayerKey = SUBLAYER;
        f.weight.r#type = FWP_UINT8;
        f.weight.Anonymous.uint8 = rule.weight;
        f.numFilterConditions = conds.len() as u32;
        f.filterCondition = if conds.is_empty() {
            null_mut()
        } else {
            conds.as_mut_ptr()
        };
        f.action.r#type = if rule.permit {
            FWP_ACTION_PERMIT
        } else {
            FWP_ACTION_BLOCK
        };
        if !rule.permit {
            // So a filter in another, heavier sublayer can't override the block.
            f.flags = FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT;
        }
        let mut id = 0u64;
        check(FwpmFilterAdd0(engine, &f, null_mut(), &mut id), "FwpmFilterAdd0")?;
        Ok(id)
    }
}

/// Removes OxiWG's sublayer and its filters if they are still there. Our own sessions are
/// dynamic, so Windows normally drops them with the process; this covers anything that
/// outlived it anyway (another build, a session that wasn't dynamic), which would otherwise
/// keep blocking traffic and make the next `FwpmSubLayerAdd0` fail. Call only from the one
/// running service, before it installs rules.
pub(crate) fn remove_stale() -> Result<()> {
    // SAFETY: plain-data out-parameters; the engine is closed before returning.
    unsafe {
        let mut engine: HANDLE = null_mut();
        // A normal (not dynamic) session, so the deletes stick after we close it.
        check(
            FwpmEngineOpen0(null(), RPC_C_AUTHN_WINNT, null(), null(), &mut engine),
            "FwpmEngineOpen0",
        )?;
        let result = remove_stale_in(engine);
        FwpmEngineClose0(engine);
        result
    }
}

/// SAFETY: `engine` must be an open WFP engine handle.
unsafe fn remove_stale_in(engine: HANDLE) -> Result<()> {
    // SAFETY: calls on an open engine; every buffer WFP returns is freed with FwpmFreeMemory0.
    unsafe {
        let mut sub: *mut FWPM_SUBLAYER0 = null_mut();
        if FwpmSubLayerGetByKey0(engine, &SUBLAYER, &mut sub) != 0 {
            return Ok(()); // not there: the usual case
        }
        FwpmFreeMemory0((&raw mut sub).cast());

        // Filters can't be enumerated by sublayer, so go through all of them.
        let mut ids = Vec::new();
        let mut handle: HANDLE = null_mut();
        check(
            FwpmFilterCreateEnumHandle0(engine, null(), &mut handle),
            "FwpmFilterCreateEnumHandle0",
        )?;
        const PAGE: u32 = 256;
        let listed = loop {
            let mut entries: *mut *mut FWPM_FILTER0 = null_mut();
            let mut n = 0u32;
            if let Err(e) = check(
                FwpmFilterEnum0(engine, handle, PAGE, &mut entries, &mut n),
                "FwpmFilterEnum0",
            ) {
                break Err(e);
            }
            for i in 0..n as usize {
                let f = &**entries.add(i);
                if guid_eq(&f.subLayerKey, &SUBLAYER) {
                    ids.push(f.filterId);
                }
            }
            if !entries.is_null() {
                FwpmFreeMemory0((&raw mut entries).cast());
            }
            if n < PAGE {
                break Ok(());
            }
        };
        FwpmFilterDestroyEnumHandle0(engine, handle);
        listed?;

        info!(filters = ids.len(), "removing leftover WFP filters");
        check(FwpmTransactionBegin0(engine, 0), "FwpmTransactionBegin0")?;
        let deleted = ids
            .iter()
            .try_for_each(|&id| check(FwpmFilterDeleteById0(engine, id), "FwpmFilterDeleteById0"))
            .and_then(|()| {
                check(
                    FwpmSubLayerDeleteByKey0(engine, &SUBLAYER),
                    "FwpmSubLayerDeleteByKey0",
                )
            });
        match deleted {
            Ok(()) => check(FwpmTransactionCommit0(engine), "FwpmTransactionCommit0"),
            Err(e) => {
                FwpmTransactionAbort0(engine);
                Err(e)
            }
        }
    }
}

fn guid_eq(a: &GUID, b: &GUID) -> bool {
    (a.data1, a.data2, a.data3, a.data4) == (b.data1, b.data2, b.data3, b.data4)
}

#[derive(Default)]
pub struct WfpFirewall {
    engine: Option<HANDLE>,
    filters: Vec<u64>,
}

// SAFETY: the WFP engine HANDLE can be used from any thread.
unsafe impl Send for WfpFirewall {}

impl std::fmt::Debug for WfpFirewall {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WfpFirewall")
            .field("filters", &self.filters.len())
            .finish()
    }
}

impl WfpFirewall {
    fn open(&mut self) -> Result<HANDLE> {
        if let Some(h) = self.engine {
            return Ok(h);
        }
        let mut name = wide("OxiWG");
        // SAFETY: plain-data structs valid during the calls.
        unsafe {
            let mut session: FWPM_SESSION0 = zeroed();
            session.displayData.name = name.as_mut_ptr();
            session.flags = FWPM_SESSION_FLAG_DYNAMIC;
            let mut engine: HANDLE = null_mut();
            check(
                FwpmEngineOpen0(null(), RPC_C_AUTHN_WINNT, null(), &session, &mut engine),
                "FwpmEngineOpen0",
            )?;

            let mut sub: FWPM_SUBLAYER0 = zeroed();
            sub.subLayerKey = SUBLAYER;
            sub.displayData.name = name.as_mut_ptr();
            sub.weight = u16::MAX;
            if let Err(e) = check(FwpmSubLayerAdd0(engine, &sub, null_mut()), "FwpmSubLayerAdd0") {
                FwpmEngineClose0(engine);
                return Err(e);
            }
            self.engine = Some(engine);
            Ok(engine)
        }
    }

    /// Replaces the filters in one transaction.
    fn replace(&mut self, new_rules: &[Rule]) -> Result<()> {
        let engine = self.open()?;
        // SAFETY: calls on an open engine.
        unsafe {
            check(FwpmTransactionBegin0(engine, 0), "FwpmTransactionBegin0")?;
            for &id in &self.filters {
                let _ = FwpmFilterDeleteById0(engine, id);
            }
            let result = new_rules
                .iter()
                .map(|r| add_filter(engine, r))
                .collect::<Result<Vec<u64>>>();
            match result {
                Ok(ids) => {
                    check(FwpmTransactionCommit0(engine), "FwpmTransactionCommit0")?;
                    self.filters = ids;
                    Ok(())
                }
                Err(e) => {
                    FwpmTransactionAbort0(engine);
                    Err(e)
                }
            }
        }
    }
}

impl Firewall for WfpFirewall {
    fn enable(&mut self, policy: &FirewallPolicy) -> Result<()> {
        let r = rules(policy);
        self.replace(&r)?;
        info!(
            filters = r.len(),
            kill_switch = policy.kill_switch,
            dns = policy.dns_servers.is_some(),
            ipv6_blocked = policy.block_ipv6,
            "WFP filters applied"
        );
        Ok(())
    }

    fn disable(&mut self) -> Result<()> {
        if let Some(engine) = self.engine.take() {
            // Closing the dynamic session makes Windows delete the sublayer and all its filters.
            // SAFETY: handle opened by us.
            let code = unsafe { FwpmEngineClose0(engine) };
            if code != 0 {
                warn!(code, "FwpmEngineClose0 failed");
            }
            self.filters.clear();
        }
        Ok(())
    }

    fn is_enabled(&self) -> bool {
        self.engine.is_some()
    }
}

impl Drop for WfpFirewall {
    fn drop(&mut self) {
        let _ = self.disable();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dns_permits(policy: &FirewallPolicy) -> Vec<Rule> {
        let mut permits = rules(policy);
        permits.retain(|r| r.permit && r.conds.iter().any(|c| matches!(c, Cond::RemoteAddr(_))));
        permits.retain(|r| r.conds.contains(&Cond::RemotePort(53)));
        permits
    }

    #[test]
    fn a_wireguard_server_on_the_dns_port_is_reachable() {
        let on_dns_port = Cond::RemoteAddr("203.0.113.10".parse().unwrap());
        for kill_switch in [false, true] {
            let policy = FirewallPolicy {
                kill_switch,
                tunnel_interface: 9,
                allowed_endpoints: vec![
                    "203.0.113.10:53".parse().unwrap(),
                    "203.0.113.11:51820".parse().unwrap(),
                ],
                dns_servers: Some(vec!["10.0.0.1".parse().unwrap()]),
                ..Default::default()
            };
            let above_the_block: Vec<Rule> = rules(&policy)
                .into_iter()
                .filter(|r| r.weight > 13 && r.conds.contains(&on_dns_port))
                .collect();
            assert_eq!(above_the_block.len(), 1);
            assert!(above_the_block[0].conds.contains(&Cond::Protocol(IPPROTO_UDP)));
        }
    }

    #[test]
    fn with_the_kill_switch_dns_only_goes_through_the_tunnel() {
        let mut policy = FirewallPolicy {
            kill_switch: true,
            tunnel_interface: 9,
            dns_servers: Some(vec![
                "1.1.1.1".parse().unwrap(),
                "2606:4700::1111".parse().unwrap(),
            ]),
            ..Default::default()
        };
        let through = |r: &Rule| r.conds.contains(&Cond::LocalInterface(9));
        let permits = dns_permits(&policy);
        assert_eq!(permits.len(), 4);
        assert!(permits.iter().all(through));
        // Without it, a server outside the tunnel is still allowed.
        policy.kill_switch = false;
        assert!(!dns_permits(&policy).iter().any(through));
        // One of the local network, with "allow LAN".
        policy.kill_switch = true;
        policy.dns_servers = Some(vec!["192.168.1.1".parse().unwrap()]);
        policy.allowed_networks = vec!["192.168.0.0/16".parse().unwrap()];
        assert!(!dns_permits(&policy).iter().any(through));
    }
}
