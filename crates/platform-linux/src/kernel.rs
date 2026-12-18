//! Kernel engine: Linux's `wireguard` module (5.6+), configured over netlink.

use std::net::{IpAddr, SocketAddr, ToSocketAddrs};
use std::time::{Duration, UNIX_EPOCH};

use oxiwg_config::TunnelConfig;
use oxiwg_platform::{Engine, PeerStats, PlatformError, Result, TunnelBackend, TunnelStats};
use tracing::{info, warn};
use wireguard_uapi::set::{AllowedIp, Device, Peer, WgDeviceF};
use wireguard_uapi::{DeviceInterface, RouteSocket, WgSocket};

use crate::cmd::run;

const DEFAULT_MTU: u16 = 1420;

#[derive(Debug)]
pub struct KernelBackend {
    name: String,
    index: Option<u64>,
}

fn nl_err(what: &str, e: impl std::fmt::Display) -> PlatformError {
    let msg = e.to_string();
    if msg.contains("Operation not permitted") || msg.contains("EPERM") {
        return PlatformError::PermissionDenied;
    }
    if msg.contains("Operation not supported")
        || msg.contains("Unknown device type")
        || msg.contains("EOPNOTSUPP")
    {
        return PlatformError::MissingDriver("wireguard kernel module (Linux 5.6+)".into());
    }
    PlatformError::Other(format!("{what}: {msg}"))
}

fn resolve(host: &str, port: u16) -> Option<SocketAddr> {
    match (host, port).to_socket_addrs() {
        Ok(mut a) => a.next(),
        Err(e) => {
            warn!(%host, error = %e, "could not resolve the endpoint");
            None
        }
    }
}

impl KernelBackend {
    pub fn new(name: &str) -> Self {
        Self {
            name: name.to_owned(),
            index: None,
        }
    }

    fn apply(&self, config: &TunnelConfig) -> Result<()> {
        let i = &config.interface;
        // The AllowedIPs addresses and the endpoints must live while the message is built.
        let ips: Vec<Vec<IpAddr>> = config
            .peers
            .iter()
            .map(|p| p.allowed_ips.iter().map(|n| n.network()).collect())
            .collect();
        let endpoints: Vec<Option<SocketAddr>> = config
            .peers
            .iter()
            .map(|p| p.endpoint.as_ref().and_then(|e| resolve(&e.host, e.port)))
            .collect();
        let psks: Vec<Option<[u8; 32]>> = config
            .peers
            .iter()
            .map(|p| p.preshared_key.map(|k| k.0))
            .collect();

        let peers = config
            .peers
            .iter()
            .enumerate()
            .map(|(n, p)| {
                let allowed = p
                    .allowed_ips
                    .iter()
                    .zip(&ips[n])
                    .map(|(net, ip)| AllowedIp {
                        ipaddr: ip,
                        cidr_mask: Some(net.prefix_len()),
                    })
                    .collect();
                let mut peer = Peer::from_public_key(&p.public_key.0).allowed_ips(allowed);
                if let Some(psk) = &psks[n] {
                    peer = peer.preshared_key(psk);
                }
                if let Some(ep) = &endpoints[n] {
                    peer = peer.endpoint(ep);
                }
                if let Some(ka) = p.persistent_keepalive {
                    peer = peer.persistent_keepalive_interval(ka);
                }
                peer
            })
            .collect();

        let mut device = Device::from_ifname(self.name.as_str())
            .private_key(i.private_key.as_bytes())
            .flags(vec![WgDeviceF::ReplacePeers])
            .peers(peers);
        if let Some(port) = i.listen_port {
            device = device.listen_port(port);
        }
        let mut wg = WgSocket::connect().map_err(|e| nl_err("netlink", e))?;
        wg.set_device(device)
            .map_err(|e| nl_err("configure WireGuard", e))
    }
}

impl TunnelBackend for KernelBackend {
    fn engine(&self) -> Engine {
        Engine::Kernel
    }

    fn up(&mut self, config: &TunnelConfig) -> Result<()> {
        let mut route = RouteSocket::connect().map_err(|e| nl_err("netlink", e))?;
        // If an interface was left over from an earlier session, recreate it clean.
        if route
            .list_device_names()
            .map(|n| n.contains(&self.name))
            .unwrap_or(false)
        {
            let _ = route.del_device(&self.name);
        }
        route
            .add_device(&self.name)
            .map_err(|e| nl_err("create the interface", e))?;

        let result = (|| {
            self.apply(config)?;
            let mtu = config.interface.mtu.unwrap_or(DEFAULT_MTU).to_string();
            run("ip", &["link", "set", "dev", &self.name, "mtu", &mtu, "up"])?;
            crate::net::if_index(&self.name)
        })();
        match result {
            Ok(index) => {
                self.index = Some(index);
                info!(name = %self.name, index, "kernel WireGuard interface ready");
                Ok(())
            }
            Err(e) => {
                let _ = route.del_device(&self.name);
                Err(e)
            }
        }
    }

    fn down(&mut self) -> Result<()> {
        if self.index.take().is_some() {
            let mut route = RouteSocket::connect().map_err(|e| nl_err("netlink", e))?;
            route
                .del_device(&self.name)
                .map_err(|e| nl_err("delete the interface", e))?;
        }
        Ok(())
    }

    fn set_config(&mut self, config: &TunnelConfig) -> Result<()> {
        self.apply(config)
    }

    fn stats(&self) -> Result<TunnelStats> {
        if self.index.is_none() {
            return Ok(TunnelStats::default());
        }
        let mut wg = WgSocket::connect().map_err(|e| nl_err("netlink", e))?;
        let dev = wg
            .get_device(DeviceInterface::from_name(self.name.as_str()))
            .map_err(|e| nl_err("read WireGuard", e))?;
        let peers = dev
            .peers
            .iter()
            .map(|p| {
                let mut s = PeerStats::new(&oxiwg_config::Key(p.public_key));
                s.rx_bytes = p.rx_bytes;
                s.tx_bytes = p.tx_bytes;
                s.last_handshake =
                    (p.last_handshake_time != Duration::ZERO).then(|| UNIX_EPOCH + p.last_handshake_time);
                s
            })
            .collect();
        Ok(TunnelStats { peers })
    }

    fn interface_index(&self) -> Option<u64> {
        self.index
    }
}

impl Drop for KernelBackend {
    fn drop(&mut self) {
        let _ = self.down();
    }
}
