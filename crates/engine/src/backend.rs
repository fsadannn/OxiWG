use std::sync::Arc;
use std::time::Duration;

use oxiwg_config::TunnelConfig;
use oxiwg_platform::{Device, Engine, EthernetLink, PlatformError, Result, TunnelBackend, TunnelStats};

use crate::{EngineOptions, UserspaceEngine};

/// A device made by a [`DeviceFactory`].
#[allow(missing_debug_implementations)]
pub struct CreatedDevice {
    pub device: Arc<dyn Device>,
    /// Interface index (LUID on Windows).
    pub index: Option<u64>,
    /// `Some` for an Ethernet (TAP) adapter.
    pub link: Option<EthernetLink>,
}

impl CreatedDevice {
    /// An IP (L3) device: Wintun, utun, TUN.
    pub fn l3(device: Arc<dyn Device>, index: Option<u64>) -> Self {
        CreatedDevice {
            device,
            index,
            link: None,
        }
    }
}

/// Creates the OS device (Wintun, utun, TUN, TAP…).
pub type DeviceFactory = Box<dyn FnMut(&TunnelConfig) -> Result<CreatedDevice> + Send>;

/// [`TunnelBackend`] for the Userspace and TAP engines: the Rust core over an IP device (for
/// TAP, an Ethernet adapter wrapped by `oxiwg-l2`).
pub struct UserspaceBackend {
    kind: Engine,
    factory: DeviceFactory,
    link: Option<EthernetLink>,
    engine: Option<UserspaceEngine>,
    device: Option<Arc<dyn Device>>,
    interface_index: Option<u64>,
    up_limit: Option<Duration>,
}

impl std::fmt::Debug for UserspaceBackend {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UserspaceBackend")
            .field("engine", &self.engine)
            .finish()
    }
}

impl UserspaceBackend {
    pub fn new(factory: DeviceFactory) -> Self {
        Self::with_engine(Engine::Userspace, factory)
    }

    /// `engine` is what [`TunnelBackend::engine`] reports: `Userspace` or `Tap`.
    pub fn with_engine(engine: Engine, factory: DeviceFactory) -> Self {
        Self {
            kind: engine,
            factory,
            link: None,
            engine: None,
            device: None,
            interface_index: None,
            up_limit: None,
        }
    }

    /// Overrides [`TunnelBackend::up_limit`], for a device that takes long to create.
    pub fn with_up_limit(mut self, limit: Duration) -> Self {
        self.up_limit = Some(limit);
        self
    }
}

impl TunnelBackend for UserspaceBackend {
    fn engine(&self) -> Engine {
        self.kind
    }

    fn up(&mut self, config: &TunnelConfig) -> Result<()> {
        if self.engine.is_some() {
            return Err(PlatformError::Other("the tunnel is already up".into()));
        }
        let created = (self.factory)(config)?;
        self.engine = Some(UserspaceEngine::start(
            config,
            created.device.clone(),
            EngineOptions::default(),
        )?);
        self.device = Some(created.device);
        self.interface_index = created.index;
        self.link = created.link;
        Ok(())
    }

    fn down(&mut self) -> Result<()> {
        if let Some(e) = self.engine.take() {
            e.stop();
        }
        self.device = None; // closes the adapter
        self.interface_index = None;
        self.link = None;
        Ok(())
    }

    fn set_config(&mut self, config: &TunnelConfig) -> Result<()> {
        // Restart the engine on the same device: handshakes redo themselves.
        let device = self
            .device
            .clone()
            .ok_or_else(|| PlatformError::Other("the tunnel is not up".into()))?;
        if let Some(e) = self.engine.take() {
            e.stop();
        }
        self.engine = Some(UserspaceEngine::start(config, device, EngineOptions::default())?);
        Ok(())
    }

    fn stats(&self) -> Result<TunnelStats> {
        Ok(self
            .engine
            .as_ref()
            .map(UserspaceEngine::stats)
            .unwrap_or_default())
    }

    fn interface_index(&self) -> Option<u64> {
        self.interface_index
    }

    fn ethernet_link(&self) -> Option<EthernetLink> {
        self.link.clone()
    }

    fn up_limit(&self) -> Duration {
        self.up_limit.unwrap_or(Duration::from_secs(60))
    }
}
