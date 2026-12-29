use std::time::{Instant, SystemTime};

use oxiwg_config::TunnelConfig;
use oxiwg_platform::{
    Dns, Engine, Firewall, FirewallPolicy, PeerStats, Platform, PlatformError, Result, Route, Routes,
    TunnelBackend, TunnelMtu, TunnelStats,
};
use tracing::{info, warn};

use crate::endpoints::{Endpoints, system_lookup};
use crate::guarded::Guarded;
use crate::mtu::MtuFinder;
use crate::{Health, HealthMonitor, HealthPolicy, NetPlan, plan};

/// Tunnel options (the ones from WireGuide's settings).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SessionOptions {
    /// Blocks all traffic outside the tunnel.
    pub kill_switch: bool,
    /// DNS may only go to the tunnel's servers. Always on in full tunnel.
    pub dns_protection: bool,
    /// Adapters the kill switch lets through (e.g. another VPN client's), by index/LUID.
    pub allowed_interfaces: Vec<u64>,
    /// Check the handshake and reconnect if the tunnel dies.
    pub reconnect: bool,
    /// Reach the local network (private ranges) outside the tunnel; see [`crate::lan`].
    pub allow_lan: bool,
}

/// What the DNS leak test needs to know about a tunnel that is up.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsView {
    pub interface_index: Option<u64>,
    /// The tunnel's own addresses; a query sent from one of them goes through the tunnel.
    pub addresses: Vec<std::net::IpAddr>,
    /// The `DNS =` servers.
    pub dns_servers: Vec<std::net::IpAddr>,
    /// The firewall lets DNS (port 53) reach only the tunnel's servers.
    pub dns_protected: bool,
    pub kill_switch: bool,
    pub allow_lan: bool,
    /// Adapters the kill switch lets through (and whose DNS keeps working).
    pub allowed_interfaces: Vec<u64>,
}

/// A tunnel that is up, with everything applied so it can be undone.
pub struct TunnelSession {
    name: String,
    config: TunnelConfig,
    /// The peers' addresses, kept for rebuilds that can't look them up.
    endpoints: Endpoints,
    /// The first peer endpoint the tunnel that is up uses.
    server: Option<std::net::IpAddr>,
    mtu_finder: MtuFinder,
    mtu: Option<TunnelMtu>,
    options: SessionOptions,
    backend: Guarded,
    routes: Box<dyn Routes>,
    dns: Box<dyn Dns>,
    firewall: Box<dyn Firewall>,
    applied_routes: Vec<Route>,
    dns_applied: bool,
    backend_up: bool,
    /// Interface whose addresses were set, to clear them on teardown.
    addresses_on: Option<u64>,
    health: HealthMonitor,
    /// Bytes counted by engines this session already tore down (reconnects, live settings
    /// changes), per peer key. A rebuilt engine counts from zero, so [`stats`](Self::stats)
    /// adds these to keep the session's totals.
    carried: Vec<PeerStats>,
}

impl std::fmt::Debug for TunnelSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TunnelSession")
            .field("name", &self.name)
            .field("engine", &self.backend.engine())
            .field("routes", &self.applied_routes.len())
            .field("firewall", &self.firewall.is_enabled())
            .finish()
    }
}

impl TunnelSession {
    pub fn up(
        platform: &dyn Platform,
        name: &str,
        config: &TunnelConfig,
        engine: Engine,
        options: &SessionOptions,
    ) -> Result<Self> {
        let mut session = TunnelSession {
            name: name.to_owned(),
            config: config.clone(),
            endpoints: Endpoints::default(),
            server: None,
            mtu_finder: MtuFinder::new(platform.path_probe()),
            mtu: None,
            options: options.clone(),
            backend: Guarded::new(platform.backend(engine)?),
            routes: platform.routes(),
            dns: platform.dns(),
            firewall: platform.firewall(),
            applied_routes: Vec::new(),
            dns_applied: false,
            backend_up: false,
            addresses_on: None,
            health: HealthMonitor::new(HealthPolicy::default(), SystemTime::now()),
            carried: Vec::new(),
        };
        // If anything fails from here on, `Drop` undoes what was applied (firewall included).
        session.bring_up(true)?;
        info!(%name, %engine, routes = session.applied_routes.len(), "tunnel up");
        Ok(session)
    }

    /// Engine, firewall, addresses, routes and DNS. The firewall goes before the routes
    /// so nothing leaks while configuring. `refresh`: look the endpoints' names up again.
    fn bring_up(&mut self, refresh: bool) -> Result<()> {
        let (mut config, endpoints) = self.endpoints.resolve(&self.config, refresh, system_lookup);
        self.server = endpoints.first().map(|e| e.ip());
        // Without a network there is no point in creating the adapter. When not even the
        // server's name resolves, any public address tells whether there is one.
        let has_endpoint = config.peers.iter().any(|p| p.endpoint.is_some());
        let probe = self
            .server
            .or_else(|| has_endpoint.then(|| std::net::Ipv4Addr::new(1, 1, 1, 1).into()));
        if let Some(Err(e @ PlatformError::NoNetwork)) = probe.map(|ip| self.routes.physical_route_to(ip)) {
            return Err(e);
        }
        // The physical route is queried before adding ours.
        let physical = |s: &Self, ip| s.routes.physical_route_to(ip);
        let routes = &self.routes;
        let mtu = self
            .mtu_finder
            .find(&config, refresh, |ip| routes.physical_route_to(ip));
        info!(name = %self.name, mtu = mtu.value, source = ?mtu.source, "tunnel MTU");
        config.interface.mtu = Some(mtu.value);
        self.mtu = Some(mtu);
        self.backend.up(&config)?;
        self.backend_up = true;
        let index = self
            .backend
            .interface_index()
            .ok_or_else(|| PlatformError::Other("the engine did not report the interface index".into()))?;
        let link = self.backend.ethernet_link();
        let mut plan: NetPlan = plan(&config, &endpoints, index, link.as_ref(), |ip| physical(self, ip))?;
        if self.options.allow_lan {
            plan.routes
                .extend(crate::lan::bypass_routes(&self.config, |ip| physical(self, ip)));
        }

        let policy = self.firewall_policy(index, &plan);
        if policy.is_noop() {
            if self.firewall.is_enabled() {
                self.firewall.disable()?;
            }
        } else {
            // Atomically replaces the previous rules.
            match self.firewall.enable(&policy) {
                // Automatic protection (DNS and IPv6, full tunnel) must not prevent connecting on a
                // system that has no firewall yet; if the user asked for it, it is an error.
                Err(PlatformError::NotImplemented(what))
                    if !self.options.kill_switch && !self.options.dns_protection =>
                {
                    warn!(name = %self.name, "{what} not available on this system; no DNS or IPv6 protection");
                }
                // Blocking IPv6 is all there was to do, and nobody asked for it (e.g. `nft` is
                // not installed): not a reason to refuse to connect.
                Err(e) if !policy.kill_switch && policy.dns_servers.is_none() => {
                    warn!(name = %self.name, error = %e, "IPv6 outside the tunnel is not blocked");
                }
                r => r?,
            }
        }

        self.addresses_on = Some(index);
        self.routes.set_addresses(index, &plan.addresses)?;
        for route in plan.pinned.iter().chain(&plan.routes) {
            self.routes.add(route)?;
            self.applied_routes.push(route.clone());
        }
        if !plan.dns.is_empty() {
            self.dns.apply(index, &plan.dns)?;
            self.dns_applied = true;
        }
        Ok(())
    }

    fn firewall_policy(&self, index: u64, plan: &NetPlan) -> FirewallPolicy {
        let protect_dns =
            (self.options.dns_protection || self.config.is_full_tunnel()) && !plan.dns.servers.is_empty();
        FirewallPolicy {
            kill_switch: self.options.kill_switch,
            tunnel_interface: index,
            allowed_interfaces: self.options.allowed_interfaces.clone(),
            allowed_endpoints: plan.endpoints.clone(),
            block_ipv6: self.config.leaves_ipv6_out(),
            dns_servers: protect_dns.then(|| plan.dns.servers.clone()),
            allowed_networks: if self.options.allow_lan {
                crate::lan::allowed_networks()
            } else {
                Vec::new()
            },
        }
    }

    /// The VPN server's public address, if known.
    pub fn server(&self) -> Option<std::net::IpAddr> {
        self.server
    }

    pub fn mtu(&self) -> Option<TunnelMtu> {
        self.mtu
    }

    /// Some peer has `PersistentKeepalive`, so a live tunnel always has a recent handshake,
    /// also when idle.
    pub fn has_keepalive(&self) -> bool {
        self.config.peers.iter().any(|p| p.persistent_keepalive.is_some())
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    /// The tunnel's addresses, DNS servers and protections, for the DNS leak test.
    pub fn dns_view(&self) -> DnsView {
        let dns_servers = self.config.interface.dns.servers.clone();
        DnsView {
            interface_index: self.backend.interface_index(),
            addresses: self.config.interface.addresses.iter().map(|a| a.addr()).collect(),
            dns_protected: self.firewall.is_enabled()
                && (self.options.dns_protection || self.config.is_full_tunnel())
                && !dns_servers.is_empty(),
            dns_servers,
            kill_switch: self.firewall.is_enabled() && self.options.kill_switch,
            allow_lan: self.options.allow_lan,
            allowed_interfaces: self.options.allowed_interfaces.clone(),
        }
    }

    pub fn engine(&self) -> Engine {
        self.backend.engine()
    }

    /// Traffic and handshakes since the session started, across reconnects.
    pub fn stats(&self) -> Result<TunnelStats> {
        let mut stats = self.backend.stats()?;
        add_carried(&mut stats, &self.carried);
        Ok(stats)
    }

    /// Keeps the byte counters of the engine that is about to be torn down.
    fn carry_counters(&mut self) {
        // An engine that is not up (a failed rebuild) has nothing new to count.
        if !self.backend_up {
            return;
        }
        match self.backend.stats() {
            Ok(stats) => {
                for p in stats.peers {
                    match self.carried.iter_mut().find(|c| c.public_key == p.public_key) {
                        Some(c) => {
                            c.rx_bytes += p.rx_bytes;
                            c.tx_bytes += p.tx_bytes;
                        }
                        None => self.carried.push(PeerStats {
                            last_handshake: None,
                            ..p
                        }),
                    }
                }
            }
            Err(e) => warn!(name = %self.name, error = %e, "could not read the counters before rebuilding"),
        }
    }

    /// Checks the handshake. If the tunnel is dead and reconnect is enabled, it
    /// reconnects. Call every ~30 s.
    pub fn check_health(&mut self) -> Result<Health> {
        let stats = self.backend.stats()?;
        let health = self.health.check(SystemTime::now(), Instant::now(), &stats);
        if let Health::Stale { age } = health
            && self.options.reconnect
        {
            warn!(name = %self.name, age_secs = age.as_secs(), "no handshake; reconnecting");
            self.reconnect()?;
        }
        Ok(health)
    }

    /// Signals that the machine just woke up.
    pub fn note_wake(&mut self) {
        self.health.note_wake(SystemTime::now());
    }

    /// Rebuilds engine, routes and DNS without removing the firewall, so the kill switch
    /// lets nothing out during the reconnect (endpoints stay allowed).
    pub fn reconnect(&mut self) -> Result<()> {
        self.rebuild(true)
    }

    fn rebuild(&mut self, refresh_endpoints: bool) -> Result<()> {
        self.carry_counters();
        self.teardown(false)?;
        self.bring_up(refresh_endpoints)?;
        self.health.reset(SystemTime::now());
        info!(name = %self.name, "tunnel reconnected");
        Ok(())
    }

    /// The engine never returned from a call: rebuilding needs [`replace_engine`](Self::replace_engine) first.
    pub fn engine_stuck(&self) -> bool {
        self.backend.is_stuck()
    }

    /// Gives the session a new engine in place of a stuck one; the next
    /// [`reconnect`](Self::reconnect) brings it up. The firewall stays as it is.
    pub fn replace_engine(&mut self, backend: Box<dyn TunnelBackend>) {
        self.backend = Guarded::new(backend);
    }

    /// Applies new options to the tunnel that is up. Only `reconnect` changed: nothing to
    /// rebuild. Anything else (kill switch, DNS protection, allowed adapters, LAN access):
    /// the tunnel is rebuilt like [`reconnect`](Self::reconnect), the firewall rules swapped
    /// atomically, so nothing leaks meanwhile. Returns whether it was rebuilt.
    pub fn update_options(&mut self, options: &SessionOptions) -> Result<bool> {
        let rebuild = SessionOptions {
            reconnect: options.reconnect,
            ..self.options.clone()
        } != *options;
        self.options = options.clone();
        if rebuild {
            // The server was fine a moment ago: no need to wait for DNS.
            self.rebuild(false)?;
        }
        Ok(rebuild)
    }

    /// Takes the tunnel down. Tries every step even if some fail and returns the first error.
    pub fn down(mut self) -> Result<()> {
        self.teardown(true)
    }

    fn teardown(&mut self, firewall: bool) -> Result<()> {
        let mut first_err = None;
        let mut note = |r: Result<()>, what: &str| {
            if let Err(e) = r {
                warn!(name = %self.name, error = %e, "failed to undo {what}");
                first_err.get_or_insert(e);
            }
        };
        if std::mem::take(&mut self.dns_applied) {
            note(self.dns.restore(), "DNS");
        }
        for route in std::mem::take(&mut self.applied_routes).iter().rev() {
            note(self.routes.remove(route), "a route");
        }
        if let Some(index) = self.addresses_on.take() {
            note(self.routes.clear_addresses(index), "the addresses");
        }
        if std::mem::take(&mut self.backend_up) {
            note(self.backend.down(), "the engine");
        }
        if firewall && self.firewall.is_enabled() {
            note(self.firewall.disable(), "the firewall");
        }
        first_err.map_or(Ok(()), Err)
    }
}

/// Adds the counters of torn-down engines to `stats`; a peer that is no longer reported
/// keeps its bytes as its own entry.
fn add_carried(stats: &mut TunnelStats, carried: &[PeerStats]) {
    for c in carried {
        match stats.peers.iter_mut().find(|p| p.public_key == c.public_key) {
            Some(p) => {
                p.rx_bytes += c.rx_bytes;
                p.tx_bytes += c.tx_bytes;
            }
            None => stats.peers.push(c.clone()),
        }
    }
}

impl Drop for TunnelSession {
    fn drop(&mut self) {
        let _ = self.teardown(true);
    }
}
