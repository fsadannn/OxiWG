//! Addresses, routes and DNS with IP Helper (`iphlpapi.dll`).

use std::mem::zeroed;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::ptr::{null, null_mut};

use ipnet::IpNet;
use oxiwg_config::DnsSetting;
use oxiwg_platform::{Dns, PlatformError, Result, Route, Routes};
use tracing::debug;
use windows_sys::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_HOST_UNREACHABLE, ERROR_NETWORK_UNREACHABLE, ERROR_NOT_FOUND,
    ERROR_OBJECT_ALREADY_EXISTS, NO_ERROR, WIN32_ERROR,
};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    ConvertInterfaceLuidToGuid, CreateIpForwardEntry2, CreateUnicastIpAddressEntry, DNS_INTERFACE_SETTINGS,
    DNS_INTERFACE_SETTINGS_VERSION1, DNS_SETTING_IPV6, DNS_SETTING_NAMESERVER, DNS_SETTING_SEARCHLIST,
    DeleteIpForwardEntry2, DeleteUnicastIpAddressEntry, FreeMibTable, GetBestRoute2, GetIpInterfaceEntry,
    GetUnicastIpAddressTable, InitializeIpForwardEntry, InitializeIpInterfaceEntry,
    InitializeUnicastIpAddressEntry, MIB_IPFORWARD_ROW2, MIB_IPINTERFACE_ROW, MIB_UNICASTIPADDRESS_ROW,
    MIB_UNICASTIPADDRESS_TABLE, SetInterfaceDnsSettings, SetIpInterfaceEntry,
};
use windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH;
use windows_sys::Win32::Networking::WinSock::{
    ADDRESS_FAMILY, AF_INET, AF_INET6, AF_UNSPEC, IpDadStatePreferred, MIB_IPPROTO_NETMGMT, SOCKADDR_INET,
};
use windows_sys::core::GUID;

fn check(code: WIN32_ERROR, what: &str) -> Result<()> {
    match code {
        NO_ERROR => Ok(()),
        ERROR_ACCESS_DENIED => Err(PlatformError::PermissionDenied),
        ERROR_NETWORK_UNREACHABLE | ERROR_HOST_UNREACHABLE => Err(PlatformError::NoNetwork),
        c => Err(PlatformError::Other(format!(
            "{what}: Windows error {c} ({})",
            std::io::Error::from_raw_os_error(c as i32)
        ))),
    }
}

fn luid(value: u64) -> NET_LUID_LH {
    NET_LUID_LH { Value: value }
}

fn sockaddr(ip: IpAddr) -> SOCKADDR_INET {
    // SAFETY: SOCKADDR_INET is a plain-data union; all zeros is valid.
    let mut sa: SOCKADDR_INET = unsafe { zeroed() };
    match ip {
        IpAddr::V4(v4) => {
            sa.Ipv4.sin_family = AF_INET;
            sa.Ipv4.sin_addr.S_un.S_addr = u32::from_ne_bytes(v4.octets());
        }
        IpAddr::V6(v6) => {
            sa.Ipv6.sin6_family = AF_INET6;
            sa.Ipv6.sin6_addr.u.Byte = v6.octets();
        }
    }
    sa
}

fn from_sockaddr(sa: &SOCKADDR_INET) -> Option<IpAddr> {
    // SAFETY: si_family says which union variant is valid.
    unsafe {
        match sa.si_family {
            AF_INET => Some(IpAddr::V4(Ipv4Addr::from(
                sa.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes(),
            ))),
            AF_INET6 => Some(IpAddr::V6(Ipv6Addr::from(sa.Ipv6.sin6_addr.u.Byte))),
            _ => None,
        }
    }
}

fn unspecified_like(ip: IpAddr) -> IpAddr {
    if ip.is_ipv4() {
        Ipv4Addr::UNSPECIFIED.into()
    } else {
        Ipv6Addr::UNSPECIFIED.into()
    }
}

fn forward_row(route: &Route) -> MIB_IPFORWARD_ROW2 {
    // SAFETY: plain-data struct that InitializeIpForwardEntry fills with defaults.
    let mut row: MIB_IPFORWARD_ROW2 = unsafe { zeroed() };
    unsafe { InitializeIpForwardEntry(&mut row) };
    let dest = route.destination.network();
    row.InterfaceLuid = luid(route.interface_index);
    row.DestinationPrefix.Prefix = sockaddr(dest);
    row.DestinationPrefix.PrefixLength = route.destination.prefix_len();
    row.NextHop = sockaddr(route.gateway.unwrap_or_else(|| unspecified_like(dest)));
    row.Metric = route.metric.unwrap_or(0);
    row.Protocol = MIB_IPPROTO_NETMGMT;
    row
}

/// Metric 0 on the tunnel interface, so Windows prefers its routes and DNS.
fn set_interface_metric(interface: u64, fam: ADDRESS_FAMILY) -> Result<()> {
    // SAFETY: plain-data structs initialized by the API itself.
    unsafe {
        let mut row: MIB_IPINTERFACE_ROW = zeroed();
        InitializeIpInterfaceEntry(&mut row);
        row.Family = fam;
        row.InterfaceLuid = luid(interface);
        if GetIpInterfaceEntry(&mut row) != NO_ERROR {
            return Ok(()); // the family isn't active on the adapter (e.g. no IPv6)
        }
        row.UseAutomaticMetric = false;
        row.Metric = 0;
        if fam == AF_INET {
            row.SitePrefixLength = 0; // SetIpInterfaceEntry fails for IPv4 unless this is 0
        }
        check(SetIpInterfaceEntry(&mut row), "SetIpInterfaceEntry")
    }
}

/// Sets the IP MTU of an adapter for both families (the TAP adapter defaults to 1500, too big
/// for WireGuard). A family that isn't active on the adapter is skipped, and IPv6 never goes
/// below the 1280 it needs.
pub(crate) fn set_ip_mtu(interface: u64, mtu: u16) -> Result<()> {
    for fam in [AF_INET, AF_INET6] {
        // SAFETY: plain-data structs initialized by the API itself.
        unsafe {
            let mut row: MIB_IPINTERFACE_ROW = zeroed();
            InitializeIpInterfaceEntry(&mut row);
            row.Family = fam;
            row.InterfaceLuid = luid(interface);
            if GetIpInterfaceEntry(&mut row) != NO_ERROR {
                continue;
            }
            row.NlMtu = u32::from(if fam == AF_INET6 { mtu.max(1280) } else { mtu });
            if fam == AF_INET {
                row.SitePrefixLength = 0;
            }
            check(SetIpInterfaceEntry(&mut row), "SetIpInterfaceEntry (MTU)")?;
        }
    }
    Ok(())
}

/// Every network adapter, from `GetAdaptersAddresses`.
pub(crate) fn interfaces() -> Result<Vec<oxiwg_platform::NetInterface>> {
    use windows_sys::Win32::Foundation::ERROR_BUFFER_OVERFLOW;
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_DNS_SERVER, GAA_FLAG_SKIP_MULTICAST, GAA_FLAG_SKIP_UNICAST,
        GetAdaptersAddresses, IP_ADAPTER_ADDRESSES_LH,
    };

    fn wstr(p: *const u16) -> String {
        if p.is_null() {
            return String::new();
        }
        // SAFETY: NUL-terminated string owned by the adapter list, read before it is freed.
        unsafe {
            let len = (0..).take_while(|&i| *p.add(i) != 0).count();
            String::from_utf16_lossy(std::slice::from_raw_parts(p, len))
        }
    }

    let flags =
        GAA_FLAG_SKIP_UNICAST | GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER;
    let mut size: u32 = 16 * 1024;
    loop {
        // u64 elements keep the buffer aligned for IP_ADAPTER_ADDRESSES_LH.
        let mut buf = vec![0u64; (size as usize).div_ceil(8)];
        let first = buf.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
        // SAFETY: buffer of `size` bytes, filled by the API.
        let code = unsafe { GetAdaptersAddresses(u32::from(AF_UNSPEC), flags, null(), first, &mut size) };
        if code == ERROR_BUFFER_OVERFLOW {
            continue;
        }
        check(code, "GetAdaptersAddresses")?;
        let mut out = Vec::new();
        let mut p = first;
        while !p.is_null() {
            // SAFETY: entries of the linked list the API wrote into `buf`, alive in this loop.
            unsafe {
                out.push(oxiwg_platform::NetInterface {
                    index: (*p).Luid.Value,
                    name: wstr((*p).FriendlyName),
                    description: wstr((*p).Description),
                });
                p = (*p).Next;
            }
        }
        return Ok(out);
    }
}

/// DNS servers of every adapter that is up, as `GetAdaptersAddresses` reports them.
pub(crate) fn system_resolvers() -> Result<Vec<oxiwg_platform::SystemResolver>> {
    use windows_sys::Win32::Foundation::ERROR_BUFFER_OVERFLOW;
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_MULTICAST, GAA_FLAG_SKIP_UNICAST, GetAdaptersAddresses,
        IP_ADAPTER_ADDRESSES_LH,
    };
    use windows_sys::Win32::NetworkManagement::Ndis::IfOperStatusUp;
    use windows_sys::Win32::Networking::WinSock::{SOCKADDR, SOCKADDR_IN, SOCKADDR_IN6};

    fn wstr(p: *const u16) -> String {
        if p.is_null() {
            return String::new();
        }
        // SAFETY: NUL-terminated string owned by the adapter list, read before it is freed.
        unsafe {
            let len = (0..).take_while(|&i| *p.add(i) != 0).count();
            String::from_utf16_lossy(std::slice::from_raw_parts(p, len))
        }
    }

    /// SAFETY: `sa` points to a socket address of at least the size its family implies.
    unsafe fn ip(sa: *const SOCKADDR) -> Option<IpAddr> {
        if sa.is_null() {
            return None;
        }
        // SAFETY: the family field is first in every socket address; the cast matches it.
        unsafe {
            match (*sa).sa_family {
                AF_INET => {
                    let v4 = &*sa.cast::<SOCKADDR_IN>();
                    Some(IpAddr::V4(Ipv4Addr::from(u32::from_be(v4.sin_addr.S_un.S_addr))))
                }
                AF_INET6 => {
                    let v6 = &*sa.cast::<SOCKADDR_IN6>();
                    Some(IpAddr::V6(Ipv6Addr::from(v6.sin6_addr.u.Byte)))
                }
                _ => None,
            }
        }
    }

    let flags = GAA_FLAG_SKIP_UNICAST | GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST;
    let mut size: u32 = 16 * 1024;
    loop {
        // u64 elements keep the buffer aligned for IP_ADAPTER_ADDRESSES_LH.
        let mut buf = vec![0u64; (size as usize).div_ceil(8)];
        let first = buf.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
        // SAFETY: buffer of `size` bytes, filled by the API.
        let code = unsafe { GetAdaptersAddresses(u32::from(AF_UNSPEC), flags, null(), first, &mut size) };
        if code == ERROR_BUFFER_OVERFLOW {
            continue;
        }
        check(code, "GetAdaptersAddresses")?;
        let mut out: Vec<oxiwg_platform::SystemResolver> = Vec::new();
        let mut p = first;
        while !p.is_null() {
            // SAFETY: entries of the linked lists the API wrote into `buf`, alive in this loop.
            unsafe {
                if (*p).OperStatus == IfOperStatusUp {
                    let name = wstr((*p).FriendlyName);
                    let mut dns = (*p).FirstDnsServerAddress;
                    while !dns.is_null() {
                        // `fec0:0:0:ffff::1..3` are placeholders Windows lists on adapters
                        // without IPv6 DNS; nothing answers there.
                        let placeholder = |ip: &IpAddr| matches!(ip, IpAddr::V6(v6) if v6.segments()[..4] == [0xfec0, 0, 0, 0xffff]);
                        if let Some(address) = ip((*dns).Address.lpSockaddr).filter(|ip| !placeholder(ip)) {
                            let r = oxiwg_platform::SystemResolver {
                                address,
                                interface: Some(name.clone()),
                            };
                            if !out.contains(&r) {
                                out.push(r);
                            }
                        }
                        dns = (*dns).Next;
                    }
                }
                p = (*p).Next;
            }
        }
        return Ok(out);
    }
}

/// Deletes the unicast addresses `matches(LUID, address)` picks.
fn delete_addresses(matches: impl Fn(u64, IpAddr) -> bool) -> Result<()> {
    // SAFETY: the table is allocated by the API and freed with FreeMibTable.
    unsafe {
        let mut table: *mut MIB_UNICASTIPADDRESS_TABLE = null_mut();
        check(
            GetUnicastIpAddressTable(AF_UNSPEC, &mut table),
            "GetUnicastIpAddressTable",
        )?;
        let rows = std::slice::from_raw_parts((*table).Table.as_ptr(), (*table).NumEntries as usize);
        for row in rows {
            let Some(ip) = from_sockaddr(&row.Address) else {
                continue;
            };
            if matches(row.InterfaceLuid.Value, ip) {
                let _ = DeleteUnicastIpAddressEntry(row);
            }
        }
        FreeMibTable(table as _);
    }
    Ok(())
}

#[derive(Debug, Default)]
pub struct IpHelperRoutes;

impl Routes for IpHelperRoutes {
    fn set_addresses(&mut self, interface: u64, addresses: &[IpNet]) -> Result<()> {
        // Remove whatever an earlier session left on this interface, and these addresses
        // from TAP adapters: a TAP adapter outlives its tunnel, and if an address stayed on it
        // (a crash, an older version), Windows would not use the same address here: the
        // tunnel would connect but carry nothing.
        let taps = crate::tap_device::tap_luids();
        delete_addresses(|luid, ip| {
            luid == interface || (taps.contains(&luid) && addresses.iter().any(|n| n.addr() == ip))
        })?;
        for net in addresses {
            // SAFETY: row initialized by the API before filling it in.
            unsafe {
                let mut row: MIB_UNICASTIPADDRESS_ROW = zeroed();
                InitializeUnicastIpAddressEntry(&mut row);
                row.InterfaceLuid = luid(interface);
                row.Address = sockaddr(net.addr());
                row.OnLinkPrefixLength = net.prefix_len();
                row.DadState = IpDadStatePreferred;
                match CreateUnicastIpAddressEntry(&row) {
                    ERROR_OBJECT_ALREADY_EXISTS => {}
                    c => check(c, "CreateUnicastIpAddressEntry")?,
                }
            }
        }
        set_interface_metric(interface, AF_INET)?;
        set_interface_metric(interface, AF_INET6)
    }

    fn clear_addresses(&mut self, interface: u64) -> Result<()> {
        // Link-local addresses belong to the adapter, not to the tunnel.
        delete_addresses(|luid, ip| {
            let link_local = match ip {
                IpAddr::V4(v4) => v4.is_link_local(),
                IpAddr::V6(v6) => v6.is_unicast_link_local(),
            };
            luid == interface && !link_local
        })
    }

    fn add(&mut self, route: &Route) -> Result<()> {
        let row = forward_row(route);
        // SAFETY: row valid for the call.
        match unsafe { CreateIpForwardEntry2(&row) } {
            ERROR_OBJECT_ALREADY_EXISTS => {
                debug!(dest = %route.destination, "route already existed");
                Ok(())
            }
            c => check(c, "CreateIpForwardEntry2"),
        }
    }

    fn remove(&mut self, route: &Route) -> Result<()> {
        let row = forward_row(route);
        // SAFETY: row valid for the call.
        match unsafe { DeleteIpForwardEntry2(&row) } {
            ERROR_NOT_FOUND => Ok(()), // the adapter is gone or the route was already deleted
            c => check(c, "DeleteIpForwardEntry2"),
        }
    }

    fn physical_route_to(&self, dest: IpAddr) -> Result<Route> {
        let target = sockaddr(dest);
        // SAFETY: plain-data outputs filled by the API.
        unsafe {
            let mut best: MIB_IPFORWARD_ROW2 = zeroed();
            let mut src: SOCKADDR_INET = zeroed();
            check(
                GetBestRoute2(null(), 0, null(), &target, 0, &mut best, &mut src),
                "GetBestRoute2",
            )?;
            let gateway = from_sockaddr(&best.NextHop).filter(|ip| !ip.is_unspecified());
            Ok(Route {
                destination: dest.into(),
                gateway,
                interface_index: best.InterfaceLuid.Value,
                metric: None,
            })
        }
    }
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn interface_guid(interface: u64) -> Result<GUID> {
    // SAFETY: plain-data output.
    unsafe {
        let mut guid: GUID = zeroed();
        check(
            ConvertInterfaceLuidToGuid(&luid(interface), &mut guid),
            "ConvertInterfaceLuidToGuid",
        )?;
        Ok(guid)
    }
}

/// `SetInterfaceDnsSettings` (Windows 10 2004 or later). IPv4 and IPv6 go in separate calls.
fn set_dns(guid: GUID, servers: &str, search: &str, ipv6: bool) -> Result<()> {
    let mut servers = wide(servers);
    let mut search = wide(search);
    // SAFETY: plain-data struct; the pointers point to buffers alive during the call.
    unsafe {
        let mut s: DNS_INTERFACE_SETTINGS = zeroed();
        s.Version = DNS_INTERFACE_SETTINGS_VERSION1;
        s.Flags = u64::from(DNS_SETTING_NAMESERVER | DNS_SETTING_SEARCHLIST);
        if ipv6 {
            s.Flags |= u64::from(DNS_SETTING_IPV6);
        }
        s.NameServer = servers.as_mut_ptr();
        s.SearchList = search.as_mut_ptr();
        check(SetInterfaceDnsSettings(guid, &s), "SetInterfaceDnsSettings")
    }
}

#[derive(Default)]
pub struct InterfaceDns {
    applied_to: Option<GUID>,
}

impl std::fmt::Debug for InterfaceDns {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InterfaceDns")
            .field("applied", &self.applied_to.is_some())
            .finish()
    }
}

impl Dns for InterfaceDns {
    fn apply(&mut self, interface: u64, dns: &DnsSetting) -> Result<()> {
        let guid = interface_guid(interface)?;
        let join = |v4: bool| {
            dns.servers
                .iter()
                .filter(|ip| ip.is_ipv4() == v4)
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(",")
        };
        let search = dns.search_domains.join(",");
        set_dns(guid, &join(true), &search, false)?;
        set_dns(guid, &join(false), "", true)?;
        self.applied_to = Some(guid);
        Ok(())
    }

    fn restore(&mut self) -> Result<()> {
        if let Some(guid) = self.applied_to.take() {
            // If the adapter is gone, Windows has already forgotten its DNS.
            let _ = set_dns(guid, "", "", false);
            let _ = set_dns(guid, "", "", true);
        }
        Ok(())
    }
}

/// IPv4 and IPv6 routing table, with interface names.
pub(crate) fn route_table() -> Result<Vec<oxiwg_platform::RouteEntry>> {
    use windows_sys::Win32::NetworkManagement::IpHelper::{GetIpForwardTable2, MIB_IPFORWARD_TABLE2};
    let names: std::collections::HashMap<u64, String> =
        interfaces()?.into_iter().map(|i| (i.index, i.name)).collect();
    let mut out = Vec::new();
    // SAFETY: the table is allocated by the API, read within its NumEntries, and freed with
    // FreeMibTable.
    unsafe {
        let mut table: *mut MIB_IPFORWARD_TABLE2 = null_mut();
        check(GetIpForwardTable2(AF_UNSPEC, &mut table), "GetIpForwardTable2")?;
        let rows = std::slice::from_raw_parts((*table).Table.as_ptr(), (*table).NumEntries as usize);
        for r in rows {
            let Some(dest) = from_sockaddr(&r.DestinationPrefix.Prefix) else {
                continue;
            };
            let gateway = from_sockaddr(&r.NextHop).filter(|ip| !ip.is_unspecified());
            let luid = r.InterfaceLuid.Value;
            out.push(oxiwg_platform::RouteEntry {
                destination: format!("{dest}/{}", r.DestinationPrefix.PrefixLength),
                gateway: gateway.map(|g| g.to_string()),
                interface: names
                    .get(&luid)
                    .cloned()
                    .unwrap_or_else(|| format!("#{}", r.InterfaceIndex)),
                metric: Some(r.Metric),
                table: None,
            });
        }
        FreeMibTable(table as _);
    }
    Ok(out)
}

/// Opens (and closes) a TCP connection, sending the SYN only once. By default Windows sends it
/// again after about a second, which hides a lost packet, and also up to twice more after a
/// refusal, which makes a closed port look like loss.
pub(crate) fn tcp_connect(target: std::net::SocketAddr, timeout: std::time::Duration) -> std::io::Result<()> {
    use std::os::windows::io::AsRawSocket;
    use windows_sys::Win32::Networking::WinSock::{
        SIO_TCP_INITIAL_RTO, TCP_INITIAL_RTO_DEFAULT_RTT, TCP_INITIAL_RTO_NO_SYN_RETRANSMISSIONS,
        TCP_INITIAL_RTO_PARAMETERS, WSAIoctl,
    };

    let socket = socket2::Socket::new(
        socket2::Domain::for_address(target),
        socket2::Type::STREAM,
        Some(socket2::Protocol::TCP),
    )?;
    let once = TCP_INITIAL_RTO_PARAMETERS {
        Rtt: TCP_INITIAL_RTO_DEFAULT_RTT as u16,
        MaxSynRetransmissions: TCP_INITIAL_RTO_NO_SYN_RETRANSMISSIONS as u8,
    };
    let mut returned = 0u32;
    // SAFETY: valid socket; the input struct and the out-parameter outlive this synchronous
    // call. Failing only means the default retransmissions, so the result is ignored.
    unsafe {
        WSAIoctl(
            socket.as_raw_socket() as _,
            SIO_TCP_INITIAL_RTO,
            (&raw const once).cast(),
            size_of::<TCP_INITIAL_RTO_PARAMETERS>() as u32,
            null_mut(),
            0,
            &mut returned,
            null_mut(),
            None,
        )
    };
    socket.connect_timeout(&target.into(), timeout)
}

pub(crate) struct IcmpProbe;

impl oxiwg_platform::PathProbe for IcmpProbe {
    fn link_mtu(&self, interface: u64, v6: bool) -> Option<u32> {
        // SAFETY: plain-data struct initialized by the API itself.
        unsafe {
            let mut row: MIB_IPINTERFACE_ROW = zeroed();
            InitializeIpInterfaceEntry(&mut row);
            row.Family = if v6 { AF_INET6 } else { AF_INET };
            row.InterfaceLuid = luid(interface);
            (GetIpInterfaceEntry(&mut row) == NO_ERROR).then_some(row.NlMtu)
        }
    }

    fn echo(&self, target: IpAddr, size: u16, timeout: std::time::Duration) -> Result<std::time::Duration> {
        // The API can't forbid Windows to fragment IPv6, so every size would seem to fit.
        if target.is_ipv6() {
            return Err(PlatformError::NotImplemented("measuring the path MTU over IPv6"));
        }
        // IPv4 and ICMP headers.
        echo(target, Some(usize::from(size).saturating_sub(28)), timeout)
    }
}

pub(crate) fn ping(target: IpAddr, timeout: std::time::Duration) -> Result<std::time::Duration> {
    echo(target, None, timeout)
}

/// One ICMP echo with the IP Helper API (no raw sockets needed). `unfragmented`: carry that
/// many bytes and don't let anyone fragment the packet (IPv4 only).
fn echo(
    target: IpAddr,
    unfragmented: Option<usize>,
    timeout: std::time::Duration,
) -> Result<std::time::Duration> {
    use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        ICMP_ECHO_REPLY, ICMPV6_ECHO_REPLY_LH, IP_FLAG_DF, IP_OPTION_INFORMATION, Icmp6CreateFile,
        Icmp6SendEcho2, IcmpCloseHandle, IcmpCreateFile, IcmpSendEcho,
    };
    use windows_sys::Win32::Networking::WinSock::SOCKADDR_IN6;

    let mut payload = b"oxiwg-latency-probe-0123456789ab".to_vec();
    if let Some(len) = unfragmented {
        payload.resize(len, 0);
    }
    let options = IP_OPTION_INFORMATION {
        Ttl: 128,
        Tos: 0,
        Flags: IP_FLAG_DF as u8,
        OptionsSize: 0,
        OptionsData: null_mut(),
    };
    let ms = u32::try_from(timeout.as_millis()).unwrap_or(u32::MAX).max(1);
    // Room for the reply struct, the echoed data and an ICMP error message.
    // u64s keep it aligned for the struct.
    let mut reply = vec![0u64; (size_of::<ICMP_ECHO_REPLY>() + payload.len() + 64).div_ceil(8)];
    let reply_len = size_of_val(&reply[..]) as u32;
    let start = std::time::Instant::now();
    // SAFETY: handles are checked and closed; the buffers outlive the calls and their sizes
    // are passed; the reply is read only after the API reports one.
    let status = unsafe {
        match target {
            IpAddr::V4(a) => {
                let h = IcmpCreateFile();
                if h == INVALID_HANDLE_VALUE {
                    return Err(std::io::Error::last_os_error().into());
                }
                let n = IcmpSendEcho(
                    h,
                    u32::from_ne_bytes(a.octets()),
                    payload.as_ptr().cast(),
                    payload.len() as u16,
                    if unfragmented.is_some() { &options } else { null() },
                    reply.as_mut_ptr().cast(),
                    reply_len,
                    ms,
                );
                let err = std::io::Error::last_os_error();
                IcmpCloseHandle(h);
                if n == 0 {
                    return Err(icmp_error(target, err));
                }
                (*reply.as_ptr().cast::<ICMP_ECHO_REPLY>()).Status
            }
            IpAddr::V6(a) => {
                let h = Icmp6CreateFile();
                if h == INVALID_HANDLE_VALUE {
                    return Err(std::io::Error::last_os_error().into());
                }
                let src: SOCKADDR_IN6 = zeroed();
                let mut dst: SOCKADDR_IN6 = zeroed();
                dst.sin6_family = AF_INET6;
                dst.sin6_addr.u.Byte = a.octets();
                let n = Icmp6SendEcho2(
                    h,
                    null_mut(),
                    None,
                    null(),
                    &src,
                    &dst,
                    payload.as_ptr().cast(),
                    payload.len() as u16,
                    null(),
                    reply.as_mut_ptr().cast(),
                    reply_len,
                    ms,
                );
                let err = std::io::Error::last_os_error();
                IcmpCloseHandle(h);
                if n == 0 {
                    return Err(icmp_error(target, err));
                }
                (*reply.as_ptr().cast::<ICMPV6_ECHO_REPLY_LH>()).Status
            }
        }
    };
    match status {
        0 => Ok(start.elapsed()),
        s => Err(PlatformError::Other(format!("{target}: {}", icmp_status(s)))),
    }
}

/// An `IcmpSendEcho*` failure, with the IP status it set as last error when it has one.
fn icmp_error(target: IpAddr, err: std::io::Error) -> PlatformError {
    match err.raw_os_error() {
        Some(code @ 11000..=11050) => {
            PlatformError::Other(format!("no reply from {target}: {}", icmp_status(code as u32)))
        }
        _ => PlatformError::Other(format!("no reply from {target}: {err}")),
    }
}

/// Names for the `IP_STATUS` codes (ipexport.h) a ping can end with.
fn icmp_status(code: u32) -> String {
    let name = match code {
        11001 => "buffer too small",
        11002 => "destination net unreachable",
        11003 => "destination host unreachable",
        11004 => "destination protocol unreachable",
        11005 => "destination port unreachable",
        11006 => "no resources",
        11009 => "packet too big",
        11010 => "timed out",
        11013 => "TTL expired in transit",
        // What Windows reports when a local firewall (simplewall, for one) blocks ICMP.
        11050 => "general failure, ICMP probably blocked by a local firewall",
        _ => return format!("ICMP status {code}"),
    };
    format!("{name} (ICMP status {code})")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The latency of a computer or router that refuses the port. With Windows's defaults the
    /// refusal takes about two seconds to arrive, longer than the probes wait.
    #[test]
    fn a_refused_connection_is_reported_at_once() {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let target = l.local_addr().unwrap();
        let timeout = std::time::Duration::from_millis(900);
        tcp_connect(target, timeout).unwrap();
        drop(l);
        let start = std::time::Instant::now();
        let e = tcp_connect(target, timeout).unwrap_err();
        assert_eq!(e.kind(), std::io::ErrorKind::ConnectionRefused);
        assert!(start.elapsed().as_millis() < 400, "{:?}", start.elapsed());
    }
}
