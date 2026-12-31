use std::fmt;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use ipnet::IpNet;
use oxiwg_config::{DnsSetting, Endpoint, InterfaceConfig, Key, PeerConfig, PrivateKey, TunnelConfig};
use zeroize::Zeroizing;

use crate::addresses;
use crate::document::{Document, Peer};
use crate::error::{Error, Result};
use crate::firewall;
use crate::history::History;
use crate::live::{Live, LivePeer, PeerSpec, Step, WgTools};
use crate::settings::{Isolation, Settings};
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
    /// It wasn't asked for: it was due.
    automatic: bool,
}

/// What a device has besides its keys and addresses. `None` leaves it as it is.
#[derive(Debug, Clone, Copy, Default)]
pub struct Details<'a> {
    pub name: Option<&'a str>,
    /// Whose it is; empty or `none` for nobody.
    pub person: Option<&'a str>,
    /// The last day it can connect, in UTC: `YYYY-MM-DD`, days from today like `30d`, or `never`.
    pub expires: Option<&'a str>,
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
    /// Whose it is.
    pub person: Option<String>,
    /// Last day it can connect, `YYYY-MM-DD` in UTC. Then it is paused.
    pub expires: Option<String>,
    pub expired: bool,
    pub public_key: Key,
    pub allowed_ips: Vec<IpNet>,
    /// `YYYY-MM-DD`, if this tool made the keys.
    pub keys_since: Option<String>,
    /// It has other keys, made this day, that take over as soon as it connects with them.
    pub new_keys: Option<String>,
    /// `None` for a peer that is only on the running interface.
    pub has_preshared_key: Option<bool>,
    pub status: Status,
    /// Last time it was seen, also before the interface started.
    pub seen: Option<SystemTime>,
    /// Days without connecting, if they are enough for a warning.
    pub unused: Option<u64>,
    /// Age of its keys in days, at least, if it is enough for a warning.
    pub old_keys: Option<u64>,
    pub live: Option<LivePeer>,
}

#[derive(Debug, Clone)]
pub struct Overview {
    /// `None` when only the file is looked at.
    pub up: Option<bool>,
    pub addresses: Vec<IpNet>,
    pub listen_port: Option<u16>,
    pub saves_config: bool,
    /// Some device has new keys to use or an expiry date, but nothing is running to act on it
    /// ([`Admin::plan_due`]).
    pub unattended: bool,
    pub isolate: Isolation,
    /// The devices should be isolated but the rules are not in place.
    pub isolation_missing: bool,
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
        let store = self.store();
        let _lock = store.lock()?;
        let changed = store.settings()?.isolate != settings.isolate;
        if let Some(live) = self.live.as_ref().filter(|_| changed) {
            // First the rules: saying that the devices are isolated when they can't be is worse.
            let doc = Document::parse(&store::read(&self.conf)?)?;
            let rules = self.rules(&doc, settings.isolate).map(|(text, _)| text);
            live.set_rules(&self.interface, rules.as_deref())?;
        }
        store.save_settings(settings)?;
        if let Some(live) = self
            .live
            .as_ref()
            .filter(|_| changed && settings.isolate != Isolation::Off)
        {
            // Even if it is running: it may be an older version, which knows nothing about this.
            let _ = live.watch(&self.interface, true);
        }
        Ok(())
    }

    fn rules(&self, doc: &Document, isolate: Isolation) -> Option<(String, String)> {
        let owned: Vec<firewall::Owned<'_>> = devices(doc)
            .map(|p| (p.person.as_deref(), p.allowed_ips.as_slice()))
            .collect();
        firewall::rules(&self.interface, isolate, &owned)
    }

    /// Puts the isolation rules back if something removed them or the devices changed.
    pub fn keep_isolated(&self) -> Result<()> {
        let doc = Document::parse(&store::read(&self.conf)?)?;
        if let (Some(live), Some((text, mark))) = (&self.live, self.rules(&doc, self.settings()?.isolate))
            && !live.has_rules(&self.interface, &mark)
        {
            live.set_rules(&self.interface, Some(&text))?;
        }
        Ok(())
    }

    /// Whether something has to be running for this server.
    fn has_work(&self, doc: &Document) -> Result<bool> {
        let store = self.store();
        Ok(store.settings()?.isolate != Isolation::Off || has_something_due(doc, &store.held()?))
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
        let history = self.look(&doc, live.as_deref());
        let settings = self.settings()?;
        let now = store::now();
        let warn = |days: u64, from: u16| Some(days).filter(|d| from > 0 && *d >= u64::from(from));
        let mut rest = live.clone().unwrap_or_default();
        rest.retain(|l| {
            !doc.peers
                .iter()
                .any(|p| p.public_key == l.public_key && is_new_keys(&doc, p))
        });
        let mut devices: Vec<Device> = devices(&doc)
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
                let key = p.public_key.to_string();
                let active = status == Status::Active;
                let key_days = p.keys_since.as_deref().and_then(store::date_secs);
                let key_days = match key_days {
                    Some(made) => now.saturating_sub(made) / 86_400,
                    None => history.known_days(&key, now),
                };
                Device {
                    name: p.name.clone(),
                    person: p.person.clone(),
                    expires: p.expires.clone(),
                    expired: expired(p),
                    public_key: p.public_key,
                    allowed_ips: p.allowed_ips.clone(),
                    keys_since: p.keys_since.clone(),
                    new_keys: new_keys(&doc, p).map(|n| n.keys_since.clone().unwrap_or_default()),
                    has_preshared_key: Some(p.preshared_key.is_some()),
                    status,
                    seen: history.seen(&key),
                    unused: warn(history.unused_days(&key, now), settings.warn_unused).filter(|_| active),
                    old_keys: warn(key_days, settings.warn_keys).filter(|_| active),
                    live: live_peer,
                }
            })
            .collect();
        devices.extend(rest.into_iter().map(|l| Device {
            name: None,
            person: None,
            expires: None,
            expired: false,
            public_key: l.public_key,
            allowed_ips: l.allowed_ips.clone(),
            keys_since: None,
            new_keys: None,
            has_preshared_key: None,
            status: Status::OnlyRunning,
            seen: l.last_handshake,
            unused: None,
            old_keys: None,
            live: Some(l),
        }));
        Ok(Overview {
            up,
            listen_port: doc.interface.listen_port,
            saves_config: doc.interface.saves_config(),
            unattended: match &self.live {
                Some(live) => self.has_work(&doc)? && !live.is_watching(&self.interface),
                None => false,
            },
            isolate: settings.isolate,
            isolation_missing: match (&self.live, self.rules(&doc, settings.isolate)) {
                (Some(live), Some((_, mark))) => !live.has_rules(&self.interface, &mark),
                _ => false,
            },
            addresses: doc.interface.addresses,
            devices,
        })
    }

    /// Writes down which devices have been seen, before the interface stops and forgets it.
    pub fn remember(&self) -> Result<()> {
        let doc = Document::parse(&store::read(&self.conf)?)?;
        self.look(&doc, self.live_peers()?.as_deref());
        Ok(())
    }

    fn look(&self, doc: &Document, live: Option<&[LivePeer]>) -> History {
        let store = self.store();
        let mut history = store.history();
        if let (Some(live), Some(peers)) = (&self.live, live) {
            let keys = devices(doc).map(|p| (p.public_key.to_string(), p.paused));
            let run = live.run(&self.interface);
            if history.look(store::now(), &run, peers, &keys.collect::<Vec<_>>()) {
                // Not a reason to fail: it is only for warnings.
                let _ = store.save_history(&history);
            }
        }
        history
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
            automatic: false,
        }
    }

    /// A new device. With no `ips`, takes the first free ones. `details` are the rest of what it has.
    pub fn plan_add(&self, name: &str, ips: &[IpAddr], details: Details<'_>) -> Result<Plan> {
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
        let public_key = keys.private.public_key();
        let new = doc.add_peer(&name, &public_key, &keys.preshared, &ips, &today())?;
        let details = Details {
            name: None,
            ..details
        };
        let (new, _) = edit(new, &public_key, details)?;
        let client = self.client(&doc, &name, ips, &keys)?;
        Ok(Plan {
            client: Some(client),
            ..self.plan(format!("add {name}"), before, &doc, &new)
        })
    }

    pub fn plan_remove(&self, device: &str) -> Result<Plan> {
        let (before, doc) = self.open()?;
        let peer = find(&doc, device)?;
        let new = remove(&doc, &peer.public_key)?;
        Ok(self.plan(format!("remove {}", label(peer)), before, &doc, &new))
    }

    /// Disconnects a device and keeps it in the file, as comments.
    pub fn plan_pause(&self, device: &str) -> Result<Plan> {
        let (before, doc) = self.open()?;
        let peer = find(&doc, device)?;
        if peer.paused {
            return Err(Error::refused(format!("{} is already paused", label(peer))));
        }
        let new = pause(&doc, &peer.public_key)?;
        Ok(self.plan(format!("pause {}", label(peer)), before, &doc, &new))
    }

    pub fn plan_resume(&self, device: &str) -> Result<Plan> {
        let (before, doc) = self.open()?;
        let peer = find(&doc, device)?;
        if !peer.paused {
            return Err(Error::refused(format!("{} is not paused", label(peer))));
        }
        if expired(peer) {
            return Err(Error::refused(format!(
                "{} expired on {}: give it another date first, or none",
                label(peer),
                peer.expires.as_deref().unwrap_or_default()
            )));
        }
        let new = resume(&doc, &peer.public_key)?;
        Ok(self.plan(format!("resume {}", label(peer)), before, &doc, &new))
    }

    /// [`Admin::plan_remove`] for all the devices of a person.
    pub fn plan_remove_person(&self, person: &str) -> Result<Plan> {
        self.plan_person(person, "remove", remove, |_| true)
    }

    /// [`Admin::plan_pause`] for all the devices of a person.
    pub fn plan_pause_person(&self, person: &str) -> Result<Plan> {
        self.plan_person(person, "pause", pause, |p| !p.paused)
    }

    /// [`Admin::plan_resume`] for all the devices of a person that haven't expired.
    pub fn plan_resume_person(&self, person: &str) -> Result<Plan> {
        self.plan_person(person, "resume", resume, |p| p.paused && !expired(p))
    }

    fn plan_person(
        &self,
        person: &str,
        verb: &str,
        change: fn(&Document, &Key) -> Result<Document>,
        applies: fn(&Peer) -> bool,
    ) -> Result<Plan> {
        let (before, doc) = self.open()?;
        let of_person = |p: &&Peer| p.person.as_deref().is_some_and(|n| same_name(n, person.trim()));
        let theirs: Vec<&Peer> = devices(&doc).filter(of_person).collect();
        let Some(first) = theirs.first() else {
            return Err(Error::refused(format!("no device belongs to {}", person.trim())));
        };
        let person = first.person.clone().unwrap_or_default();
        let chosen: Vec<&&Peer> = theirs.iter().filter(|p| applies(p)).collect();
        if chosen.is_empty() {
            return Err(Error::refused(format!("{person} has no device to {verb}")));
        }
        let mut new = Document::parse(&before)?;
        for peer in &chosen {
            new = change(&new, &peer.public_key)?;
        }
        let names: Vec<String> = chosen.iter().map(|p| label(p)).collect();
        let action = format!("{verb} the devices of {person} ({})", names.join(", "));
        Ok(self.plan(action, before, &doc, &new))
    }

    /// New keys for a device, with the same addresses. The old keys stop working at once.
    pub fn plan_rotate(&self, device: &str) -> Result<Plan> {
        self.rotate(device, false)
    }

    /// Like [`Admin::plan_rotate`], but the old keys keep working until the device connects with
    /// the new ones ([`Admin::plan_due`]).
    pub fn plan_rotate_keeping_old(&self, device: &str) -> Result<Plan> {
        self.rotate(device, true)
    }

    fn rotate(&self, device: &str, keep_old: bool) -> Result<Plan> {
        let (before, doc) = self.open()?;
        let peer = find(&doc, device)?;
        let name = label(peer);
        if keep_old && peer.paused {
            return Err(Error::refused(format!(
                "{name} is paused, so there is no connection to keep: rotate it without keeping the old keys"
            )));
        }
        let ips = addresses::own(&doc.interface.addresses, &peer.allowed_ips);
        if ips.is_empty() {
            return Err(Error::refused(format!(
                "{name} has no address of its own in AllowedIPs, so its configuration can't be written"
            )));
        }
        let keys = NewKeys::generate()?;
        let (public_key, preshared) = (keys.private.public_key(), &keys.preshared);
        // Keys from an earlier rotation that were never used.
        let new = without_new_keys(&doc, peer)?;
        let (new, action) = {
            let peer = by_key(&new, &peer.public_key)?;
            if keep_old {
                let new = new.add_new_keys(peer, &public_key, preshared, &today())?;
                (new, format!("rotate {name}, keeping the old keys for now"))
            } else {
                let new = new.rotate_peer(peer, &public_key, preshared, &today())?;
                (new, format!("rotate {name}"))
            }
        };
        let client = self.client(&doc, &name, ips, &keys)?;
        Ok(Plan {
            client: Some(client),
            ..self.plan(action, before, &doc, &new)
        })
    }

    /// Discards new keys that the device hasn't used yet; it stays with the ones it has.
    pub fn plan_cancel_rotation(&self, device: &str) -> Result<Plan> {
        let (before, doc) = self.open()?;
        let peer = find(&doc, device)?;
        if new_keys(&doc, peer).is_none() {
            return Err(Error::refused(format!(
                "{} has no new keys waiting to be used",
                label(peer)
            )));
        }
        let new = without_new_keys(&doc, peer)?;
        Ok(self.plan(
            format!("discard the new keys of {}", label(peer)),
            before,
            &doc,
            &new,
        ))
    }

    /// What has to happen by now without anybody asking for it. `None` if there is nothing.
    ///
    /// - The devices that have connected with their new keys move to them, with the addresses they
    ///   had, and lose the old ones.
    /// - The devices whose last day has passed are paused.
    pub fn plan_due(&self) -> Result<Option<Plan>> {
        let (before, doc) = self.open()?;
        let held = self.store().held()?;
        let mut new = Document::parse(&before)?;
        let mut actions = Vec::new();

        let live = if doc.peers.iter().any(|p| waits_to_connect(&doc, p, &held)) {
            self.live_peers()?.unwrap_or_default()
        } else {
            Vec::new()
        };
        // Nobody used these keys before, so any handshake is the device connecting with them.
        let connected = |p: &Peer| {
            let handshake = |l: &LivePeer| l.public_key == p.public_key && l.last_handshake.is_some();
            waits_to_connect(&doc, p, &held) && live.iter().any(handshake)
        };
        for peer in devices(&doc) {
            let Some(next) = new_keys(&doc, peer).filter(|n| connected(n)) else {
                continue;
            };
            let preshared = next.preshared_key.ok_or_else(|| {
                Error::refused(format!("the new keys of {} have no PresharedKey", label(peer)))
            })?;
            let since = next.keys_since.clone().unwrap_or_else(today);
            new = without_new_keys(&new, peer)?;
            let old = by_key(&new, &peer.public_key)?;
            new = new.rotate_peer(old, &next.public_key, &preshared, &since)?;
            actions.push(format!("switch {} to its new keys", label(peer)));
        }

        let late: Vec<(Key, String)> = devices(&new)
            .filter(|p| expires_later(p, &held) && expired(p))
            .map(|p| (p.public_key, label(p)))
            .collect();
        for (key, name) in late {
            new = pause(&new, &key)?;
            actions.push(format!("pause {name}, which expired"));
        }

        if actions.is_empty() {
            return Ok(None);
        }
        Ok(Some(Plan {
            automatic: true,
            ..self.plan(actions.join("; "), before, &doc, &new)
        }))
    }

    /// Whether nothing is left that could become due or has to be kept. If so, what waits for it is turned off.
    pub fn nothing_due(&self) -> Result<bool> {
        let store = self.store();
        let nothing = || -> Result<bool> {
            let doc = Document::parse(&store::read(&self.conf)?)?;
            Ok(!self.has_work(&doc)?)
        };
        if !nothing()? {
            return Ok(false);
        }
        // Again with the lock, so that it isn't turned off just when a change turns it on.
        let _lock = store.lock()?;
        if !nothing()? {
            return Ok(false);
        }
        match &self.live {
            Some(live) if live.is_watching(&self.interface) => live.watch(&self.interface, false)?,
            _ => {}
        }
        Ok(true)
    }

    pub fn plan_rename(&self, device: &str, name: &str) -> Result<Plan> {
        self.plan_edit(
            device,
            Details {
                name: Some(name),
                ..Details::default()
            },
        )
    }

    pub fn plan_edit(&self, device: &str, details: Details<'_>) -> Result<Plan> {
        let (before, doc) = self.open()?;
        let peer = find(&doc, device)?;
        let (new, done) = edit(Document::parse(&before)?, &peer.public_key, details)?;
        if done.is_empty() {
            return Err(Error::refused("there is nothing to change"));
        }
        Ok(self.plan(
            format!("{}: {}", label(peer), done.join(", ")),
            before,
            &doc,
            &new,
        ))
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
            return Err(Error::EditedSince {
                path: self.conf.clone(),
                action: change.action,
            });
        }
        let (old, new) = (Document::parse(&before)?, Document::parse(&previous)?);
        Ok(Plan {
            undo: true,
            automatic: change.automatic,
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
        // The interface forgets when it saw a device that is paused or gets other keys.
        let _ = self.remember();
        // Before touching anything, so there is always a way back.
        let change = Change {
            time: store::now(),
            action: plan.action.clone(),
            result: store::digest(&plan.after),
            automatic: plan.automatic,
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
        // If it fails, the rules that were there keep new devices out, `Overview` tells and
        // `watch` tries again.
        let _ = self.keep_isolated();
        self.watch(plan)?;
        Ok(match (&self.live, up) {
            (None, _) => Applied::FileOnly,
            (Some(_), false) => Applied::InterfaceDown,
            (Some(_), true) => Applied::Live,
        })
    }

    /// If the change left something that will become due, starts what waits for it. If it can't,
    /// [`Overview::unattended`] tells.
    fn watch(&self, plan: &Plan) -> Result<()> {
        let store = self.store();
        let doc = Document::parse(&plan.after)?;
        if plan.undo && plan.automatic {
            // Otherwise it would happen again at once.
            let mut held = store.held()?;
            let names = doc.peers.iter().filter_map(|p| {
                if is_new_keys(&doc, p) {
                    // Only the ones that this change had put to use.
                    let before = Document::parse(&plan.before).ok()?;
                    let used = by_key(&before, &p.public_key).is_ok_and(|p| !is_new_keys(&before, p));
                    used.then(|| hold_keys(p))
                } else {
                    (!p.paused && expired(p)).then(|| hold_expiry(p))
                }
            });
            held.extend(names);
            // Forget the ones of devices that are gone.
            held.retain(|h| {
                doc.peers
                    .iter()
                    .any(|p| *h == hold_keys(p) || *h == hold_expiry(p))
            });
            store.hold(&held)?;
        }
        if let Some(live) = &self.live
            && self.has_work(&doc)?
            && !live.is_watching(&self.interface)
        {
            let _ = live.watch(&self.interface, true);
        }
        Ok(())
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

/// Whether this peer is only the next keys of another one.
fn is_new_keys(doc: &Document, peer: &Peer) -> bool {
    peer.new_keys_for
        .is_some_and(|k| k != peer.public_key && doc.peers.iter().any(|p| p.public_key == k))
}

/// The peers that are a device each.
fn devices(doc: &Document) -> impl Iterator<Item = &Peer> {
    doc.peers.iter().filter(|p| !is_new_keys(doc, p))
}

/// The keys that `peer` will have once it connects with them.
fn new_keys<'a>(doc: &'a Document, peer: &Peer) -> Option<&'a Peer> {
    doc.peers
        .iter()
        .find(|p| p.new_keys_for == Some(peer.public_key) && is_new_keys(doc, p))
}

fn hold_keys(peer: &Peer) -> String {
    format!("keys {}", peer.public_key)
}

fn hold_expiry(peer: &Peer) -> String {
    format!(
        "expires {} {}",
        peer.expires.as_deref().unwrap_or_default(),
        peer.public_key
    )
}

/// Whether these are new keys that take over when the device connects with them.
fn waits_to_connect(doc: &Document, peer: &Peer, held: &[String]) -> bool {
    is_new_keys(doc, peer) && !peer.paused && !held.contains(&hold_keys(peer))
}

/// Whether this device is paused when its last day passes.
fn expires_later(peer: &Peer, held: &[String]) -> bool {
    peer.expires.is_some() && !peer.paused && !held.contains(&hold_expiry(peer))
}

fn has_something_due(doc: &Document, held: &[String]) -> bool {
    doc.peers
        .iter()
        .any(|p| waits_to_connect(doc, p, held) || expires_later(p, held))
}

fn expired(peer: &Peer) -> bool {
    // Dates written like this sort as text.
    peer.expires.as_deref().is_some_and(|date| *date < *today())
}

fn remove(doc: &Document, key: &Key) -> Result<Document> {
    let new = without_new_keys(doc, by_key(doc, key)?)?;
    new.remove_peer(by_key(&new, key)?)
}

fn pause(doc: &Document, key: &Key) -> Result<Document> {
    let peer = by_key(doc, key)?;
    let new = doc.pause_peer(peer)?;
    match new_keys(&new, peer) {
        Some(next) if !next.paused => new.pause_peer(next),
        _ => Ok(new),
    }
}

fn resume(doc: &Document, key: &Key) -> Result<Document> {
    let peer = by_key(doc, key)?;
    let new = doc.resume_peer(peer)?;
    match new_keys(&new, peer) {
        Some(next) if next.paused => new.resume_peer(next),
        _ => Ok(new),
    }
}

/// The file with the details changed, and what was done.
fn edit(mut doc: Document, key: &Key, details: Details<'_>) -> Result<(Document, Vec<String>)> {
    let mut done = Vec::new();
    if let Some(name) = details.name {
        let peer = by_key(&doc, key)?;
        let name = check_name(&doc, name, Some(peer))?;
        // The same name counts if until now it was a guess from the comments.
        let renamed = doc.rename_peer(peer, &name)?;
        if renamed.text() != doc.text() {
            doc = renamed;
            done.push(format!("rename to {name}"));
        }
    }
    if let Some(person) = details.person {
        let peer = by_key(&doc, key)?;
        let person = check_person(&doc, person)?;
        if peer.person != person {
            doc = doc.set_person(peer, person.as_deref())?;
            done.push(match person {
                Some(person) => format!("belongs to {person}"),
                None => "belongs to nobody".into(),
            });
        }
    }
    if let Some(date) = details.expires {
        let peer = by_key(&doc, key)?;
        let date = check_date(date)?;
        // One that already passed can stay, but not be set.
        if peer.expires != date {
            if let Some(date) = date.as_deref().filter(|d| **d < *today()) {
                return Err(Error::refused(format!(
                    "{date} has already passed: pause the device instead"
                )));
            }
            doc = doc.set_expires(peer, date.as_deref())?;
            done.push(match date {
                Some(date) => format!("expires after {date}"),
                None => "doesn't expire".into(),
            });
        }
    }
    Ok((doc, done))
}

/// The person as it is already written in other devices, or `None` for nobody.
fn check_person(doc: &Document, person: &str) -> Result<Option<String>> {
    let person = person.trim();
    if person.is_empty() || person.eq_ignore_ascii_case("none") {
        return Ok(None);
    }
    if person.chars().count() > MAX_NAME || person.chars().any(char::is_control) {
        return Err(Error::refused(format!(
            "a person needs 1 to {MAX_NAME} characters, in one line"
        )));
    }
    let mut people = doc.peers.iter().filter_map(|p| p.person.as_deref());
    let known = people.find(|p| same_name(p, person));
    Ok(Some(known.unwrap_or(person).to_owned()))
}

fn check_date(text: &str) -> Result<Option<String>> {
    let text = text.trim();
    if text.is_empty() || text.eq_ignore_ascii_case("never") {
        return Ok(None);
    }
    let days = text.strip_suffix('d').and_then(|n| n.parse::<u32>().ok());
    if let Some(days) = days.filter(|d| (1..=36_500).contains(d)) {
        return Ok(Some(utc_date(store::now() + u64::from(days) * 86_400)));
    }
    if store::date_secs(text).is_none() {
        return Err(Error::refused(format!(
            "`{text}` is not a date like 2027-01-31, a number of days like 30d, or never"
        )));
    }
    Ok(Some(text.to_owned()))
}

/// The file without the keys that `peer` hasn't used yet.
fn without_new_keys(doc: &Document, peer: &Peer) -> Result<Document> {
    let mut new = doc.edited(|_| {})?;
    while let Some(next) = new_keys(&new, peer) {
        new = new.remove_peer(next)?;
    }
    Ok(new)
}

fn by_key<'a>(doc: &'a Document, key: &Key) -> Result<&'a Peer> {
    let found = doc.peers.iter().find(|p| p.public_key == *key);
    found.ok_or_else(|| Error::NoSuchDevice(key.to_string()))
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
    let by = |test: &dyn Fn(&Peer) -> bool| only(devices(doc).filter(|p| test(p)).collect());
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
    pub fn is_connected(&self, now: SystemTime) -> bool {
        // WireGuard renews the session every two minutes while there is traffic.
        const CONNECTED: Duration = Duration::from_secs(180);
        let last = self.live.as_ref().and_then(|l| l.last_handshake);
        last.is_some_and(|t| now.duration_since(t).unwrap_or_default() < CONNECTED)
    }
}

#[cfg(test)]
#[path = "admin_tests.rs"]
mod tests;
