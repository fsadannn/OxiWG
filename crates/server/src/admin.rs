use std::fmt;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use ipnet::IpNet;
use oxiwg_config::{DnsSetting, Endpoint, InterfaceConfig, Key, PeerConfig, PrivateKey, TunnelConfig};
use zeroize::Zeroizing;

use crate::addresses;
use crate::document::{Document, Peer};
use crate::error::{Error, Result};
use crate::live::{Live, LivePeer, PeerSpec, Step, WgTools};
use crate::settings::Settings;
use crate::store::{self, Backup, Change, Store, utc_date};

const CONF_DIR: &str = "/etc/wireguard";
const STATE_DIR: &str = "/var/lib/oxiwg-server";
/// Shortest start of a public key that names a device.
const MIN_KEY_PREFIX: usize = 4;
const MAX_NAME: usize = 64;

/// Manages one interface of the server.
#[derive(Debug)]
pub struct Admin {
    interface: String,
    conf: PathBuf,
    state: PathBuf,
    /// `None` when only the file is changed.
    live: Option<Box<dyn Live>>,
}

/// A change that hasn't been made yet.
pub struct Plan {
    pub action: String,
    /// What to do on the running interface, if it is up.
    pub steps: Vec<Step>,
    /// The device's new configuration, when it needs one. It is not saved anywhere.
    pub client: Option<ClientConfig>,
    before: String,
    after: String,
    undo: bool,
}

/// Configuration for a device, with its private key.
pub struct ClientConfig {
    pub name: String,
    pub text: Zeroizing<String>,
}

/// Where a change was applied.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Applied {
    /// In the file and on the running interface.
    Live,
    /// In the file; the interface is down and will read it when it starts.
    InterfaceDown,
    /// In the file, which isn't the one of a running interface.
    FileOnly,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    /// In the file, and allowed to connect if the interface is up.
    Active,
    Paused,
    /// In the file but not on the running interface.
    NotRunning,
    /// On the running interface but not in the file (or paused there): gone after a restart.
    OnlyRunning,
}

#[derive(Debug, Clone)]
pub struct Device {
    pub name: Option<String>,
    pub public_key: Key,
    pub allowed_ips: Vec<IpNet>,
    /// `YYYY-MM-DD`, if this tool made the keys.
    pub keys_since: Option<String>,
    /// `None` for a peer that is only on the running interface.
    pub has_preshared_key: Option<bool>,
    pub status: Status,
    pub live: Option<LivePeer>,
}

#[derive(Debug, Clone)]
pub struct Overview {
    /// `None` when only the file is looked at.
    pub up: Option<bool>,
    pub addresses: Vec<IpNet>,
    pub listen_port: Option<u16>,
    pub saves_config: bool,
    pub devices: Vec<Device>,
}

impl fmt::Debug for Plan {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Plan")
            .field("action", &self.action)
            .field("steps", &self.steps)
            .finish_non_exhaustive()
    }
}

impl fmt::Debug for ClientConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClientConfig")
            .field("name", &self.name)
            .finish_non_exhaustive()
    }
}

impl Plan {
    /// Lines removed (`-`) and added (`+`) in the file, with the secrets hidden.
    pub fn diff(&self) -> Vec<String> {
        let (old, new): (Vec<&str>, Vec<&str>) =
            (self.before.lines().collect(), self.after.lines().collect());
        let head = old.iter().zip(&new).take_while(|(a, b)| a == b).count();
        let (old, new) = (&old[head..], &new[head..]);
        let tail = old
            .iter()
            .rev()
            .zip(new.iter().rev())
            .take_while(|(a, b)| a == b)
            .count();
        let mark = |lines: &[&str], sign: char| -> Vec<String> {
            lines[..lines.len() - tail]
                .iter()
                .map(|l| format!("{sign} {}", crate::redact(l)).trim_end().to_owned())
                .collect()
        };
        [mark(old, '-'), mark(new, '+')].concat()
    }
}

impl Admin {
    /// The interface of `/etc/wireguard/<interface>.conf`.
    pub fn system(interface: Option<&str>) -> Result<Self> {
        let interface = find_interface(Path::new(CONF_DIR), interface)?;
        let state = Path::new(STATE_DIR).join(&interface);
        Self::with(Path::new(CONF_DIR), &interface, state, Some(Box::new(WgTools)))
    }

    /// A copy of the `.conf` in another folder, to practice. Never touches a running interface.
    pub fn file_only(dir: &Path, interface: Option<&str>) -> Result<Self> {
        let interface = find_interface(dir, interface)?;
        let state = dir.join(".oxiwg-server").join(&interface);
        Self::with(dir, &interface, state, None)
    }

    /// For tests and other front ends.
    pub fn with(dir: &Path, interface: &str, state: PathBuf, live: Option<Box<dyn Live>>) -> Result<Self> {
        check_interface(interface)?;
        Ok(Self {
            interface: interface.to_owned(),
            conf: dir.join(format!("{interface}.conf")),
            state,
            live,
        })
    }

    pub fn interface(&self) -> &str {
        &self.interface
    }

    pub fn conf_path(&self) -> &Path {
        &self.conf
    }

    fn store(&self) -> Store {
        Store::new(self.state.clone())
    }

    fn live_peers(&self) -> Result<Option<Vec<LivePeer>>> {
        match &self.live {
            Some(live) => live.peers(&self.interface),
            None => Ok(None),
        }
    }

    pub fn settings(&self) -> Result<Settings> {
        self.store().settings()
    }

    pub fn save_settings(&self, settings: &Settings) -> Result<()> {
        self.store().save_settings(settings)
    }

    /// Every copy of the file, oldest first: the ones taken before each change, which
    /// [`Admin::plan_undo`] takes back one by one, and then the ones saved by name.
    pub fn backups(&self) -> Result<Vec<Backup>> {
        self.store().backups()
    }

    /// Saves a copy of the file as it is now. Copies with a name are kept until they are deleted.
    pub fn save_backup(&self, name: &str) -> Result<()> {
        let store = self.store();
        let _lock = store.lock()?;
        store.save_named(name, &store::read(&self.conf)?)
    }

    pub fn delete_backup(&self, name: &str) -> Result<()> {
        let store = self.store();
        let _lock = store.lock()?;
        store.delete_named(name)
    }

    /// Goes back to a copy: the number of an automatic one or the name of a saved one. It is one
    /// more change, so it can be undone too.
    pub fn plan_restore(&self, backup: &str) -> Result<Plan> {
        let before = store::read(&self.conf)?;
        let previous = self.store().read_backup(backup)?;
        if before == previous {
            return Err(Error::refused(format!(
                "the file is already the same as backup {backup}"
            )));
        }
        let (old, new) = (Document::parse(&before)?, Document::parse(&previous)?);
        Ok(self.plan(format!("restore {backup}"), before, &old, &new))
    }

    /// Where the file goes when a change is undone.
    pub fn undone_path(&self) -> PathBuf {
        self.store().undone()
    }

    pub fn overview(&self) -> Result<Overview> {
        let doc = Document::parse(&store::read(&self.conf)?)?;
        let live = self.live_peers()?;
        let up = self.live.as_ref().map(|_| live.is_some());
        let mut rest = live.clone().unwrap_or_default();
        let mut devices: Vec<Device> = doc
            .peers
            .iter()
            .map(|p| {
                let live_peer = rest
                    .iter()
                    .position(|l| l.public_key == p.public_key)
                    .map(|i| rest.remove(i));
                let status = match (p.paused, &live_peer) {
                    (true, Some(_)) => Status::OnlyRunning,
                    (true, None) => Status::Paused,
                    (false, None) if live.is_some() => Status::NotRunning,
                    (false, _) => Status::Active,
                };
                Device {
                    name: p.name.clone(),
                    public_key: p.public_key,
                    allowed_ips: p.allowed_ips.clone(),
                    keys_since: p.keys_since.clone(),
                    has_preshared_key: Some(p.preshared_key.is_some()),
                    status,
                    live: live_peer,
                }
            })
            .collect();
        devices.extend(rest.into_iter().map(|l| Device {
            name: None,
            public_key: l.public_key,
            allowed_ips: l.allowed_ips.clone(),
            keys_since: None,
            has_preshared_key: None,
            status: Status::OnlyRunning,
            live: Some(l),
        }));
        Ok(Overview {
            up,
            listen_port: doc.interface.listen_port,
            saves_config: doc.interface.saves_config(),
            addresses: doc.interface.addresses,
            devices,
        })
    }

    /// The file, ready to be changed.
    fn open(&self) -> Result<(String, Document)> {
        let text = store::read(&self.conf)?;
        let doc = Document::parse(&text)?;
        if doc.interface.saves_config() {
            return Err(Error::refused(format!(
                "{} has `SaveConfig = true`: wg-quick rewrites the file when the interface goes down and \
                 would drop the names and the paused devices. Turn it off first with \
                 `oxiwg-server setup --save-config off`",
                self.conf.display()
            )));
        }
        Ok((text, doc))
    }

    fn plan(&self, action: String, before: String, old: &Document, new: &Document) -> Plan {
        Plan {
            action,
            steps: steps(old, new),
            client: None,
            before,
            after: new.text(),
            undo: false,
        }
    }

    /// A new device. With no `ips`, takes the first free ones.
    pub fn plan_add(&self, name: &str, ips: &[IpAddr]) -> Result<Plan> {
        let (before, doc) = self.open()?;
        let name = check_name(&doc, name, None)?;
        let mut taken: Vec<IpNet> = doc.peers.iter().flat_map(|p| p.allowed_ips.clone()).collect();
        taken.extend(&doc.commented_ips);
        // Also what only the running interface knows: giving it to another device would take it
        // away from the one that has it.
        taken.extend(
            self.live_peers()?
                .into_iter()
                .flatten()
                .flat_map(|p| p.allowed_ips),
        );
        let server = &doc.interface.addresses;
        let ips = if ips.is_empty() {
            addresses::free(server, &taken)?
        } else {
            addresses::chosen(ips, server, &taken)?
        };
        let keys = NewKeys::generate()?;
        let new = doc.add_peer(&name, &keys.private.public_key(), &keys.preshared, &ips, &today())?;
        let client = self.client(&doc, &name, ips, &keys)?;
        Ok(Plan {
            client: Some(client),
            ..self.plan(format!("add {name}"), before, &doc, &new)
        })
    }

    pub fn plan_remove(&self, device: &str) -> Result<Plan> {
        let (before, doc) = self.open()?;
        let peer = find(&doc, device)?;
        let new = doc.remove_peer(peer)?;
        Ok(self.plan(format!("remove {}", label(peer)), before, &doc, &new))
    }

    /// Disconnects a device and keeps it in the file, as comments.
    pub fn plan_pause(&self, device: &str) -> Result<Plan> {
        let (before, doc) = self.open()?;
        let peer = find(&doc, device)?;
        if peer.paused {
            return Err(Error::refused(format!("{} is already paused", label(peer))));
        }
        let new = doc.pause_peer(peer)?;
        Ok(self.plan(format!("pause {}", label(peer)), before, &doc, &new))
    }

    pub fn plan_resume(&self, device: &str) -> Result<Plan> {
        let (before, doc) = self.open()?;
        let peer = find(&doc, device)?;
        if !peer.paused {
            return Err(Error::refused(format!("{} is not paused", label(peer))));
        }
        let new = doc.resume_peer(peer)?;
        Ok(self.plan(format!("resume {}", label(peer)), before, &doc, &new))
    }

    /// New keys for a device, with the same addresses. The old keys stop working at once.
    pub fn plan_rotate(&self, device: &str) -> Result<Plan> {
        let (before, doc) = self.open()?;
        let peer = find(&doc, device)?;
        let name = label(peer);
        let ips = addresses::own(&doc.interface.addresses, &peer.allowed_ips);
        if ips.is_empty() {
            return Err(Error::refused(format!(
                "{name} has no address of its own in AllowedIPs, so its configuration can't be written"
            )));
        }
        let keys = NewKeys::generate()?;
        let new = doc.rotate_peer(peer, &keys.private.public_key(), &keys.preshared, &today())?;
        let client = self.client(&doc, &name, ips, &keys)?;
        Ok(Plan {
            client: Some(client),
            ..self.plan(format!("rotate {name}"), before, &doc, &new)
        })
    }

    pub fn plan_rename(&self, device: &str, name: &str) -> Result<Plan> {
        let (before, doc) = self.open()?;
        let peer = find(&doc, device)?;
        let name = check_name(&doc, name, Some(peer))?;
        let new = doc.rename_peer(peer, &name)?;
        Ok(self.plan(format!("rename {} to {name}", label(peer)), before, &doc, &new))
    }

    /// Turns `SaveConfig` off, so that wg-quick stops rewriting the file. `None` if it is off.
    pub fn plan_stop_saving(&self) -> Result<Option<Plan>> {
        let before = store::read(&self.conf)?;
        let doc = Document::parse(&before)?;
        if !doc.interface.saves_config() {
            return Ok(None);
        }
        // Until now the running interface was the truth and the file its copy.
        let in_file = |l: &LivePeer| {
            doc.peers
                .iter()
                .any(|p| !p.paused && p.public_key == l.public_key)
        };
        let unsaved = self.live_peers()?.unwrap_or_default();
        let unsaved = unsaved.iter().filter(|l| !in_file(l)).count();
        if unsaved > 0 {
            return Err(Error::refused(format!(
                "{unsaved} running device(s) are not in the file yet and would be lost. Save them first \
                 with `wg-quick save {}`, and try again",
                self.interface
            )));
        }
        let new = doc.stop_saving()?;
        Ok(Some(self.plan("turn SaveConfig off".into(), before, &doc, &new)))
    }

    /// Takes the last change back. If the file was edited by hand since, that would be lost too,
    /// so it needs `force`.
    pub fn plan_undo(&self, force: bool) -> Result<Plan> {
        let before = store::read(&self.conf)?;
        let Some((change, previous)) = self.store().last()? else {
            return Err(Error::refused("there is nothing to undo"));
        };
        if !force && store::digest(&before) != change.result {
            return Err(Error::refused(format!(
                "{} was edited after the last change (`{}`), and undoing would lose that edit too. \
                 Use --force to do it anyway",
                self.conf.display(),
                change.action
            )));
        }
        let (old, new) = (Document::parse(&before)?, Document::parse(&previous)?);
        Ok(Plan {
            undo: true,
            ..self.plan(format!("undo {}", change.action), before, &old, &new)
        })
    }

    /// Makes the change: backup, file, running interface. If the interface refuses it,
    /// everything goes back to how it was.
    pub fn commit(&self, plan: &Plan) -> Result<Applied> {
        let store = self.store();
        let _lock = store.lock()?;
        if store::read(&self.conf)? != plan.before {
            return Err(Error::refused(format!(
                "{} changed in the meantime; nothing was done, try again",
                self.conf.display()
            )));
        }
        let up = self.live_peers()?.is_some();
        // Before touching anything, so there is always a way back.
        let change = Change {
            time: store::now(),
            action: plan.action.clone(),
            result: store::digest(&plan.after),
        };
        if plan.undo {
            store::write(&store.undone(), &plan.before)?;
        } else {
            store.push(&plan.before, &change)?;
        }
        let forget_change = || if plan.undo { Ok(()) } else { store.pop() };
        if let Err(e) = store::write(&self.conf, &plan.after) {
            forget_change()?;
            return Err(e);
        }
        if up && let Err(cause) = self.apply(plan) {
            store::write(&self.conf, &plan.before)?;
            forget_change()?;
            return Err(cause);
        }
        if plan.undo {
            store.pop()?;
        }
        Ok(match (&self.live, up) {
            (None, _) => Applied::FileOnly,
            (Some(_), false) => Applied::InterfaceDown,
            (Some(_), true) => Applied::Live,
        })
    }

    /// Applies the steps, or takes back the ones that worked.
    fn apply(&self, plan: &Plan) -> Result<()> {
        let live = self.live.as_ref().expect("only called with a running interface");
        let (old, new) = (Document::parse(&plan.before)?, Document::parse(&plan.after)?);
        let table = new.interface.table.as_deref();
        let run = |steps: &[Step]| {
            steps
                .iter()
                .try_for_each(|s| live.apply(&self.interface, table, s))
        };
        run(&plan.steps).map_err(|cause| match run(&steps(&new, &old)) {
            Ok(()) => Error::RolledBack(Box::new(cause)),
            Err(rollback) => Error::HalfApplied {
                cause: Box::new(cause),
                rollback: Box::new(rollback),
            },
        })
    }

    fn client(&self, doc: &Document, name: &str, ips: Vec<IpNet>, keys: &NewKeys) -> Result<ClientConfig> {
        let settings = self.settings()?;
        let Some(endpoint) = settings.endpoint else {
            return Err(Error::refused(
                "the devices need the server's public address. Set it once with \
                 `oxiwg-server setup --endpoint vpn.example.com`",
            ));
        };
        let port = endpoint.port.or(doc.interface.listen_port).ok_or_else(|| {
            Error::refused(
                "the server has no ListenPort; add it to its [Interface], or devices can't find it",
            )
        })?;
        let server_key = match (&doc.interface.private_key, &self.live) {
            (Some(key), _) => Some(key.public_key()),
            // Set by a PostUp, for example.
            (None, Some(live)) => live.public_key(&self.interface)?,
            (None, None) => None,
        };
        let config = TunnelConfig {
            interface: InterfaceConfig {
                private_key: keys.private.clone(),
                addresses: ips,
                dns: DnsSetting {
                    servers: settings.dns,
                    search_domains: Vec::new(),
                },
                listen_port: None,
                mtu: settings.mtu,
                extra: Vec::new(),
            },
            peers: vec![PeerConfig {
                public_key: server_key
                    .ok_or_else(|| Error::refused("the server's PrivateKey is not in the file"))?,
                preshared_key: Some(keys.preshared),
                allowed_ips: settings.allowed_ips,
                endpoint: Some(Endpoint {
                    host: endpoint.host,
                    port,
                }),
                persistent_keepalive: Some(settings.keepalive).filter(|&s| s > 0),
                extra: Vec::new(),
            }],
        };
        Ok(ClientConfig {
            name: name.to_owned(),
            text: Zeroizing::new(config.to_string()),
        })
    }
}

struct NewKeys {
    private: PrivateKey,
    preshared: Key,
}

impl NewKeys {
    fn generate() -> Result<Self> {
        let failed = |e: oxiwg_config::KeyError| Error::refused(e.to_string());
        Ok(Self {
            private: PrivateKey::generate().map_err(failed)?,
            preshared: Key::generate_preshared().map_err(failed)?,
        })
    }
}

fn today() -> String {
    utc_date(store::now())
}

/// What `wg` is told about a peer.
fn spec(peer: &Peer) -> PeerSpec {
    PeerSpec {
        public_key: peer.public_key,
        preshared_key: peer.preshared_key,
        allowed_ips: peer.allowed_ips.clone(),
        endpoint: peer.endpoint.clone(),
        keepalive: peer.keepalive.clone(),
    }
}

/// What to do on the running interface to go from one file to the other. Only peers that differ
/// between the two appear, whatever else the interface has.
fn steps(old: &Document, new: &Document) -> Vec<Step> {
    let active =
        |doc: &Document| -> Vec<PeerSpec> { doc.peers.iter().filter(|p| !p.paused).map(spec).collect() };
    let (old, new) = (active(old), active(new));
    let has_net = |specs: &[PeerSpec], net: &IpNet| specs.iter().any(|s| s.allowed_ips.contains(net));
    // `wg-quick` handles 0.0.0.0/0 with rules of its own when the interface starts.
    let nets = |s: &PeerSpec| {
        let nets = s.allowed_ips.clone().into_iter();
        nets.filter(|n| n.prefix_len() > 0).collect::<Vec<_>>()
    };
    let mut steps = Vec::new();
    // First what goes away, so that an address can move from one peer to another.
    for o in &old {
        if !new.iter().any(|n| n.public_key == o.public_key) {
            steps.push(Step::RemovePeer(o.public_key));
        }
    }
    for net in old.iter().flat_map(nets) {
        if !has_net(&new, &net) {
            steps.push(Step::RemoveRoute(net));
        }
    }
    for n in &new {
        let previous = old.iter().find(|o| o.public_key == n.public_key);
        if previous == Some(n) {
            continue;
        }
        let mut change = n.clone();
        if previous.is_some_and(|o| o.endpoint == n.endpoint) {
            // The peer may have moved; don't send it back to the address in the file.
            change.endpoint = None;
        }
        steps.push(Step::SetPeer(change));
    }
    for net in new.iter().flat_map(nets) {
        if !has_net(&old, &net) {
            steps.push(Step::AddRoute(net));
        }
    }
    steps
}

/// How a peer is called in messages.
fn label(peer: &Peer) -> String {
    peer.name
        .clone()
        .unwrap_or_else(|| peer.public_key.to_string()[..8].to_owned())
}

/// Finds a device by name, address or the start of its public key.
fn find<'a>(doc: &'a Document, device: &str) -> Result<&'a Peer> {
    let device = device.trim();
    let only = |found: Vec<&'a Peer>| match found[..] {
        [] => Ok(None),
        [peer] => Ok(Some(peer)),
        _ => Err(Error::Ambiguous(device.to_owned())),
    };
    let by = |test: &dyn Fn(&Peer) -> bool| only(doc.peers.iter().filter(|p| test(p)).collect());
    if let Some(p) = by(&|p| p.name.as_deref().is_some_and(|n| same_name(n, device)))? {
        return Ok(p);
    }
    if let Ok(ip) = device.parse::<IpAddr>()
        && let Some(p) = by(&|p| p.allowed_ips.contains(&IpNet::from(ip)))?
    {
        return Ok(p);
    }
    if device.len() >= MIN_KEY_PREFIX
        && let Some(p) = by(&|p| p.public_key.to_string().starts_with(device))?
    {
        return Ok(p);
    }
    Err(Error::NoSuchDevice(device.to_owned()))
}

fn same_name(a: &str, b: &str) -> bool {
    a.to_lowercase() == b.to_lowercase()
}

/// A name nobody else has and that fits in one comment.
fn check_name(doc: &Document, name: &str, renamed: Option<&Peer>) -> Result<String> {
    let name = name.trim();
    if name.is_empty() || name.chars().count() > MAX_NAME || name.chars().any(char::is_control) {
        return Err(Error::refused(format!(
            "a name needs 1 to {MAX_NAME} characters, in one line"
        )));
    }
    if name.parse::<IpAddr>().is_ok() || name.starts_with('-') {
        return Err(Error::refused(format!("`{name}` can't be a name")));
    }
    let taken = doc.peers.iter().any(|p| {
        renamed.is_none_or(|r| r.public_key != p.public_key)
            && p.name.as_deref().is_some_and(|n| same_name(n, name))
    });
    if taken {
        return Err(Error::refused(format!("there is already a device called {name}")));
    }
    Ok(name.to_owned())
}

/// Same rule as `wg-quick`. It also keeps the name from leaving the folder.
fn check_interface(name: &str) -> Result<()> {
    let valid = |c: char| c.is_ascii_alphanumeric() || "_=+.-".contains(c);
    if name.is_empty() || name.len() > 15 || !name.chars().all(valid) || name.starts_with(['.', '-']) {
        return Err(Error::refused(format!(
            "`{name}` is not an interface name, like wg0"
        )));
    }
    Ok(())
}

/// The interface asked for, or the only one there is.
fn find_interface(dir: &Path, asked: Option<&str>) -> Result<String> {
    if let Some(name) = asked {
        check_interface(name)?;
        return Ok(name.to_owned());
    }
    let entries = std::fs::read_dir(dir).map_err(Error::file(dir))?;
    let mut names: Vec<String> = entries
        .filter_map(|e| Some(e.ok()?.file_name().to_str()?.strip_suffix(".conf")?.to_owned()))
        .filter(|n| check_interface(n).is_ok())
        .collect();
    names.sort();
    match &names[..] {
        [] => Err(Error::refused(format!("there is no .conf in {}", dir.display()))),
        [name] => Ok(name.clone()),
        _ => Err(Error::refused(format!(
            "there are several interfaces ({}): choose one with -i",
            names.join(", ")
        ))),
    }
}

impl Device {
    pub fn last_seen(&self) -> Option<SystemTime> {
        self.live.as_ref()?.last_handshake
    }
}

#[cfg(test)]
#[path = "admin_tests.rs"]
mod tests;
