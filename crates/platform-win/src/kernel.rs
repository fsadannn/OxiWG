//! Kernel engine on Windows: WireGuardNT (`wireguard.dll`, embedded; see `dlls.rs`).

use std::net::{Ipv4Addr, SocketAddr, ToSocketAddrs};

use oxiwg_config::{Key, TunnelConfig};
use oxiwg_platform::{Engine, PeerStats, PlatformError, Result, TunnelBackend, TunnelStats};
use tracing::{info, warn};
use wireguard_nt::{Adapter, SetInterface, SetPeer};

/// Fixed GUID of the Kernel adapter (different from Wintun's).
const ADAPTER_GUID: u128 = 0x6f78_6977_672d_4f78_9757_4721_0000_0002;
const POOL: &str = "OxiWG";

pub struct KernelBackend {
    name: String,
    adapter: Option<Adapter>,
}

impl std::fmt::Debug for KernelBackend {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KernelBackend")
            .field("name", &self.name)
            .field("up", &self.adapter.is_some())
            .finish()
    }
}

fn err(what: &str, e: impl std::fmt::Display) -> PlatformError {
    PlatformError::Other(format!("WireGuardNT, {what}: {e}"))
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

fn interface(config: &TunnelConfig) -> SetInterface {
    let peers = config
        .peers
        .iter()
        .map(|p| SetPeer {
            public_key: Some(p.public_key.0),
            preshared_key: p.preshared_key.map(|k| k.0),
            keep_alive: p.persistent_keepalive,
            // WireGuardNT always requires an endpoint; 0.0.0.0:0 = unknown until the peer speaks.
            endpoint: p
                .endpoint
                .as_ref()
                .and_then(|e| resolve(&e.host, e.port))
                .unwrap_or_else(|| SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0))),
            allowed_ips: p.allowed_ips.clone(),
        })
        .collect();
    SetInterface {
        listen_port: config.interface.listen_port,
        public_key: None,
        private_key: Some(*config.interface.private_key.as_bytes()),
        peers,
    }
}

impl KernelBackend {
    pub fn new(name: &str) -> Self {
        Self {
            name: name.to_owned(),
            adapter: None,
        }
    }
}

impl TunnelBackend for KernelBackend {
    fn engine(&self) -> Engine {
        Engine::Kernel
    }

    fn up(&mut self, config: &TunnelConfig) -> Result<()> {
        let path = crate::dlls::wireguard()?;
        // SAFETY: full path to the official DLL, just verified by SHA-256.
        let wg = unsafe { wireguard_nt::load_from_path(&path) }
            .map_err(|e| PlatformError::MissingDriver(format!("wireguard.dll ({e})")))?;
        // Opening an adapter that doesn't exist makes wireguard.dll log an error ("Failed to
        // find matching adapter name"), which is just noise before the first connect: look
        // for it first. If the list can't be read, try opening anyway.
        let exists = crate::net::interfaces().map_or(true, |list| list.iter().any(|i| i.name == self.name));
        let adapter = match exists.then(|| Adapter::open(&wg, &self.name)) {
            Some(Ok(a)) => a,
            _ => Adapter::create(&wg, POOL, &self.name, Some(ADAPTER_GUID))
                .map_err(|e| err("create adapter", e))?,
        };
        adapter
            .set_config(&interface(config))
            .map_err(|e| err("configure", e))?;
        adapter.up().map_err(|e| err("bring up", e))?;
        // The driver starts at 1420 and doesn't know about the `.conf`'s MTU.
        if let Some(mtu) = config.interface.mtu
            && let Err(e) = crate::net::set_ip_mtu(adapter.get_luid(), mtu)
        {
            warn!(name = %self.name, mtu, error = %e, "could not set the MTU");
        }
        info!(name = %self.name, luid = adapter.get_luid(), mtu = config.interface.mtu, "WireGuardNT adapter ready");
        self.adapter = Some(adapter);
        Ok(())
    }

    fn down(&mut self) -> Result<()> {
        if let Some(a) = self.adapter.take() {
            a.down().map_err(|e| err("bring down", e))?;
            // Dropping `Adapter` closes it and Windows removes the adapter.
        }
        Ok(())
    }

    fn set_config(&mut self, config: &TunnelConfig) -> Result<()> {
        let a = self
            .adapter
            .as_ref()
            .ok_or_else(|| PlatformError::Other("the tunnel is not up".into()))?;
        a.set_config(&interface(config)).map_err(|e| err("configure", e))
    }

    fn stats(&self) -> Result<TunnelStats> {
        let Some(a) = &self.adapter else {
            return Ok(TunnelStats::default());
        };
        let peers = a
            .get_config()
            .peers
            .iter()
            .map(|p| {
                let mut s = PeerStats::new(&Key(p.public_key));
                s.rx_bytes = p.rx_bytes;
                s.tx_bytes = p.tx_bytes;
                s.last_handshake = p.last_handshake;
                s
            })
            .collect();
        Ok(TunnelStats { peers })
    }

    fn interface_index(&self) -> Option<u64> {
        self.adapter.as_ref().map(Adapter::get_luid)
    }
}
