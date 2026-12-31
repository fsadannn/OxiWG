use std::cell::{Cell, RefCell};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::rc::Rc;
use std::sync::atomic::{AtomicU32, Ordering};

use super::*;

const SERVER_KEY: &str = "yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=";
const ANA: &str = "HIgo9xNzJMWLKASShiTqIybxZ0U3wGLiUeJ1PKf8ykw=";
const BETO: &str = "xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=";

/// An interface in memory.
#[derive(Debug, Default)]
struct Fake {
    peers: RefCell<Option<Vec<LivePeer>>>,
    steps: RefCell<Vec<Step>>,
    /// Number of steps that work before one fails, once.
    fail_after: RefCell<Option<usize>>,
    watching: Cell<bool>,
    rules: RefCell<Option<String>>,
    no_firewall: Cell<bool>,
}

impl Live for Rc<Fake> {
    fn peers(&self, _: &str) -> Result<Option<Vec<LivePeer>>> {
        Ok(self.peers.borrow().clone())
    }

    fn public_key(&self, _: &str) -> Result<Option<Key>> {
        Ok(Some(Key([5; 32])))
    }

    fn run(&self, _: &str) -> String {
        "first".into()
    }

    fn apply(&self, _: &str, _: Option<&str>, step: &Step) -> Result<()> {
        let mut left = self.fail_after.borrow_mut();
        match &mut *left {
            Some(0) => {
                *left = None;
                return Err(Error::refused("no"));
            }
            Some(n) => *n -= 1,
            None => {}
        }
        let mut peers = self.peers.borrow_mut();
        let peers = peers.as_mut().unwrap();
        match step {
            Step::RemovePeer(k) => peers.retain(|p| p.public_key != *k),
            Step::SetPeer(s) => {
                // Like WireGuard: an address goes to the last one that asks for it, and a peer
                // that was there stays connected.
                for p in peers.iter_mut() {
                    p.allowed_ips.retain(|n| !s.allowed_ips.contains(n));
                }
                match peers.iter_mut().find(|p| p.public_key == s.public_key) {
                    Some(p) => p.allowed_ips = s.allowed_ips.clone(),
                    None => peers.push(live(s.public_key, &s.allowed_ips)),
                }
            }
            _ => {}
        }
        self.steps.borrow_mut().push(step.clone());
        Ok(())
    }

    fn is_watching(&self, _: &str) -> bool {
        self.watching.get()
    }

    fn has_rules(&self, _: &str, mark: &str) -> bool {
        self.rules.borrow().as_ref().is_some_and(|r| r.contains(mark))
    }

    fn set_rules(&self, _: &str, rules: Option<&str>) -> Result<()> {
        if self.no_firewall.get() {
            return Err(Error::refused("`nft` is not installed"));
        }
        *self.rules.borrow_mut() = rules.map(str::to_owned);
        Ok(())
    }

    fn watch(&self, _: &str, on: bool) -> Result<()> {
        self.watching.set(on);
        Ok(())
    }
}

fn live(key: Key, ips: &[IpNet]) -> LivePeer {
    LivePeer {
        public_key: key,
        allowed_ips: ips.to_vec(),
        endpoint: None,
        last_handshake: None,
        received: 0,
        sent: 0,
    }
}

struct Server {
    dir: PathBuf,
    fake: Rc<Fake>,
    admin: Admin,
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

impl Server {
    fn new() -> Self {
        Self::with(&format!(
            "[Interface]\nAddress = 10.8.0.1/24\nListenPort = 51820\nPrivateKey = {SERVER_KEY}\n\
             PostUp = iptables -A FORWARD -i %i -j ACCEPT # nat\n\n\
             # Ana\n[Peer]\nPublicKey = {ANA}\nAllowedIPs = 10.8.0.2/32\n\n\
             # Beto\n[Peer]\nPublicKey = {BETO}\nAllowedIPs = 10.8.0.3/32, 192.168.7.0/24\nEndpoint = 203.0.113.7:4000\n"
        ))
    }

    fn with(text: &str) -> Self {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("oxiwg-server-{}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("wg0.conf"), text).unwrap();
        fs::set_permissions(dir.join("wg0.conf"), fs::Permissions::from_mode(0o640)).unwrap();
        let fake = Rc::new(Fake::default());
        let peers = Document::parse(text).unwrap().peers;
        let peers = peers.iter().map(|p| live(p.public_key, &p.allowed_ips)).collect();
        *fake.peers.borrow_mut() = Some(peers);
        let admin = Admin::with(&dir, "wg0", dir.join("state"), Some(Box::new(fake.clone()))).unwrap();
        let endpoint = Some("vpn.example.com".parse().unwrap());
        admin
            .save_settings(&Settings {
                endpoint,
                ..Settings::default()
            })
            .unwrap();
        Self { dir, fake, admin }
    }

    fn text(&self) -> String {
        fs::read_to_string(self.dir.join("wg0.conf")).unwrap()
    }

    fn live_keys(&self) -> Vec<Key> {
        let mut keys: Vec<Key> = self
            .fake
            .peers
            .borrow()
            .iter()
            .flatten()
            .map(|p| p.public_key)
            .collect();
        keys.sort_by_key(|k| k.0);
        keys
    }
}

fn key(s: &str) -> Key {
    s.parse().unwrap()
}

#[test]
fn adds_a_device_that_can_connect() {
    let s = Server::new();
    let plan = s.admin.plan_add("celu", &[], Details::default()).unwrap();
    assert_eq!(s.admin.commit(&plan).unwrap(), Applied::Live);

    let client = plan.client.unwrap();
    let conf: TunnelConfig = client.text.parse().unwrap();
    assert_eq!(conf.interface.addresses, ["10.8.0.4/32".parse().unwrap()]);
    assert_eq!(
        conf.peers[0].public_key,
        SERVER_KEY.parse::<PrivateKey>().unwrap().public_key()
    );
    assert_eq!(
        conf.peers[0].endpoint.as_ref().unwrap().to_string(),
        "vpn.example.com:51820"
    );

    let server: TunnelConfig = s.text().parse().unwrap();
    let peer = server.peers.last().unwrap();
    assert_eq!(peer.public_key, conf.interface.private_key.public_key());
    assert_eq!(peer.preshared_key, conf.peers[0].preshared_key);
    assert!(s.live_keys().contains(&peer.public_key));

    // The device's private key is nowhere on the server.
    let secret = conf.interface.private_key.to_base64();
    for file in walk(&s.dir) {
        assert!(!fs::read_to_string(&file).unwrap().contains(&secret), "{file:?}");
    }
    // Only the new device was touched.
    assert_eq!(s.fake.steps.borrow().len(), 2);
}

fn walk(dir: &Path) -> Vec<PathBuf> {
    let entries = fs::read_dir(dir).unwrap().map(|e| e.unwrap().path());
    entries
        .flat_map(|p| if p.is_dir() { walk(&p) } else { vec![p] })
        .collect()
}

#[test]
fn does_not_take_addresses_only_the_interface_knows() {
    let s = Server::new();
    let ip: IpNet = "10.8.0.4/32".parse().unwrap();
    s.fake
        .peers
        .borrow_mut()
        .as_mut()
        .unwrap()
        .push(live(Key([3; 32]), &[ip]));
    let plan = s.admin.plan_add("celu", &[], Details::default()).unwrap();
    assert!(plan.client.as_ref().unwrap().text.contains("10.8.0.5/32"));
    s.admin.commit(&plan).unwrap();
    // And the device added by hand with `wg set` is still there.
    assert!(s.live_keys().contains(&Key([3; 32])));
    let overview = s.admin.overview().unwrap();
    assert_eq!(overview.devices.last().unwrap().status, Status::OnlyRunning);
}

#[test]
fn every_change_can_be_undone() {
    let s = Server::new();
    let (text, keys) = (s.text(), s.live_keys());
    let plans: [&dyn Fn() -> Result<Plan>; 5] = [
        &|| s.admin.plan_pause("beto"),
        &|| s.admin.plan_rotate("10.8.0.2"),
        &|| s.admin.plan_remove("HIg"),
        &|| s.admin.plan_rename("Ana", "ana-celu"),
        &|| {
            s.admin
                .plan_add("x", &["10.8.0.77".parse().unwrap()], Details::default())
        },
    ];
    assert!(plans[2]().is_err(), "too short for a key");
    for i in [0, 1, 3, 4] {
        s.admin.commit(&plans[i]().unwrap()).unwrap();
    }
    s.admin.commit(&s.admin.plan_remove("ana-celu").unwrap()).unwrap();
    assert_eq!(s.admin.backups().unwrap().len(), 5);
    for _ in 0..5 {
        s.admin.commit(&s.admin.plan_undo(false).unwrap()).unwrap();
    }
    assert_eq!(s.text(), text);
    assert_eq!(s.live_keys(), keys);
    assert!(s.admin.plan_undo(false).is_err());
    let mode = fs::metadata(s.dir.join("wg0.conf")).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o640);
}

#[test]
fn undo_respects_edits_made_by_hand() {
    let s = Server::new();
    s.admin.commit(&s.admin.plan_pause("ana").unwrap()).unwrap();
    let edited = s.text() + "# note\n";
    fs::write(s.dir.join("wg0.conf"), &edited).unwrap();
    assert!(s.admin.plan_undo(false).is_err());
    s.admin.commit(&s.admin.plan_undo(true).unwrap()).unwrap();
    assert_eq!(fs::read_to_string(s.admin.undone_path()).unwrap(), edited);
}

#[test]
fn a_failure_puts_everything_back() {
    let s = Server::new();
    let (text, keys) = (s.text(), s.live_keys());
    for steps in 0..2 {
        *s.fake.fail_after.borrow_mut() = Some(steps);
        let plan = s.admin.plan_rotate("Ana").unwrap();
        assert!(matches!(s.admin.commit(&plan), Err(Error::RolledBack(_))));
        assert_eq!(s.text(), text);
        assert_eq!(s.live_keys(), keys);
        assert!(s.admin.backups().unwrap().is_empty());
    }
}

#[test]
fn does_not_overwrite_a_newer_file() {
    let s = Server::new();
    let plan = s.admin.plan_pause("ana").unwrap();
    let edited = s.text() + "# note\n";
    fs::write(s.dir.join("wg0.conf"), &edited).unwrap();
    assert!(s.admin.commit(&plan).is_err());
    assert_eq!(s.text(), edited);
}

#[test]
fn pausing_frees_the_routes_but_not_the_address() {
    let s = Server::new();
    let plan = s.admin.plan_pause("Beto").unwrap();
    let nets: [IpNet; 2] = ["10.8.0.3/32".parse().unwrap(), "192.168.7.0/24".parse().unwrap()];
    assert_eq!(
        plan.steps,
        [
            Step::RemovePeer(key(BETO)),
            Step::RemoveRoute(nets[0]),
            Step::RemoveRoute(nets[1])
        ]
    );
    s.admin.commit(&plan).unwrap();
    assert_eq!(s.admin.overview().unwrap().devices[1].status, Status::Paused);
    let add = s.admin.plan_add("x", &[], Details::default()).unwrap();
    assert!(add.client.unwrap().text.contains("10.8.0.4/32"));
    let plan = s.admin.plan_resume("beto").unwrap();
    assert!(matches!(&plan.steps[0], Step::SetPeer(p) if p.endpoint.is_some()));
}

#[test]
fn works_with_the_interface_down() {
    let s = Server::new();
    *s.fake.peers.borrow_mut() = None;
    let plan = s.admin.plan_pause("ana").unwrap();
    assert_eq!(s.admin.commit(&plan).unwrap(), Applied::InterfaceDown);
    assert!(s.fake.steps.borrow().is_empty());
    assert_eq!(s.admin.overview().unwrap().up, Some(false));
}

#[test]
fn save_config_has_to_go_first() {
    let s = Server::with(&format!(
        "[Interface]\nAddress = 10.8.0.1/24\nSaveConfig = true\nPrivateKey = {SERVER_KEY}\n\
         [Peer]\nPublicKey = {ANA}\nAllowedIPs = 10.8.0.2/32\n"
    ));
    assert!(
        s.admin
            .plan_pause("10.8.0.2")
            .unwrap_err()
            .to_string()
            .contains("SaveConfig")
    );
    s.fake
        .peers
        .borrow_mut()
        .as_mut()
        .unwrap()
        .push(live(key(BETO), &[]));
    assert!(
        s.admin
            .plan_stop_saving()
            .unwrap_err()
            .to_string()
            .contains("wg-quick save")
    );
    s.fake.peers.borrow_mut().as_mut().unwrap().pop();
    let plan = s.admin.plan_stop_saving().unwrap().unwrap();
    assert!(plan.steps.is_empty());
    s.admin.commit(&plan).unwrap();
    assert!(s.admin.plan_stop_saving().unwrap().is_none());
    s.admin.plan_pause("10.8.0.2").unwrap();
}

#[test]
fn checks_names() {
    let s = Server::new();
    for bad in ["", " ", "ANA", "a\nPublicKey = x", "10.8.0.9", "--conf"] {
        assert!(s.admin.plan_add(bad, &[], Details::default()).is_err(), "{bad:?}");
    }
    assert!(s.admin.plan_rename("ana", "Ana").is_ok());
    assert!(matches!(
        s.admin.plan_remove("nobody"),
        Err(Error::NoSuchDevice(_))
    ));
}

#[test]
fn needs_the_public_address_once() {
    let s = Server::new();
    s.admin.save_settings(&Settings::default()).unwrap();
    assert!(
        s.admin
            .plan_add("celu", &[], Details::default())
            .unwrap_err()
            .to_string()
            .contains("--endpoint")
    );
}

#[test]
fn shows_changes_without_secrets() {
    let s = Server::new();
    let plan = s.admin.plan_rotate("ana").unwrap();
    let diff = plan.diff().join("\n");
    assert!(diff.contains(&format!("- PublicKey = {ANA}")) && diff.contains("+ PresharedKey = (hidden)"));
    assert!(!diff.contains("Beto"));
    let conf: TunnelConfig = plan.client.as_ref().unwrap().text.parse().unwrap();
    assert!(!format!("{plan:?}").contains(&conf.interface.private_key.to_base64()));
}

#[test]
fn finds_the_only_interface() {
    let s = Server::new();
    assert_eq!(find_interface(&s.dir, None).unwrap(), "wg0");
    fs::write(s.dir.join("wg1.conf"), "").unwrap();
    assert!(
        find_interface(&s.dir, None)
            .unwrap_err()
            .to_string()
            .contains("wg0, wg1")
    );
    assert!(find_interface(&s.dir, Some("../x")).is_err());
}

#[test]
fn keeps_several_backups_and_goes_back_to_any() {
    let s = Server::new();
    let (first, keys) = (s.text(), s.live_keys());
    s.admin.save_backup("before-trip").unwrap();
    for name in ["a", "b", "c"] {
        s.admin
            .commit(&s.admin.plan_add(name, &[], Details::default()).unwrap())
            .unwrap();
    }
    let ids: Vec<String> = s.admin.backups().unwrap().into_iter().map(|b| b.id).collect();
    assert_eq!(ids, ["1", "2", "3", "before-trip"]);
    let last = s.text();

    // To the one in the middle, with only `a` added.
    s.admin.commit(&s.admin.plan_restore("2").unwrap()).unwrap();
    assert_eq!(s.live_keys().len(), keys.len() + 1);
    // To the named one, and that is one more change that can be undone.
    s.admin
        .commit(&s.admin.plan_restore("before-trip").unwrap())
        .unwrap();
    assert_eq!((s.text(), s.live_keys()), (first, keys));
    assert!(s.admin.plan_restore("before-trip").is_err());
    for _ in 0..2 {
        s.admin.commit(&s.admin.plan_undo(false).unwrap()).unwrap();
    }
    assert_eq!(s.text(), last);

    assert!(s.admin.save_backup("before-trip").is_err());
    for bad in ["", "../x", "12", ".x", "-x", "a b"] {
        assert!(s.admin.save_backup(bad).is_err(), "{bad:?}");
        assert!(s.admin.delete_backup(bad).is_err(), "{bad:?}");
    }
    assert!(s.admin.plan_restore("99").is_err());
    s.admin.delete_backup("before-trip").unwrap();
    assert!(s.admin.plan_restore("before-trip").is_err());
}

#[test]
fn old_automatic_backups_go_away_but_named_ones_stay() {
    let s = Server::new();
    s.admin.save_backup("mine").unwrap();
    for i in 0..55 {
        let plan = if i % 2 == 0 {
            s.admin.plan_pause("ana")
        } else {
            s.admin.plan_resume("ana")
        };
        s.admin.commit(&plan.unwrap()).unwrap();
    }
    let backups = s.admin.backups().unwrap();
    assert_eq!(backups.len(), 51);
    assert_eq!((backups[0].id.as_str(), backups[50].id.as_str()), ("6", "mine"));
}

impl Server {
    fn make(&self, plan: Result<Plan>) -> Plan {
        let plan = plan.unwrap();
        self.admin.commit(&plan).unwrap();
        plan
    }

    /// The peer with this key connects.
    fn connect(&self, key: Key) {
        let mut peers = self.fake.peers.borrow_mut();
        let peer = peers.iter_mut().flatten().find(|p| p.public_key == key);
        peer.unwrap().last_handshake = Some(SystemTime::now());
    }

    fn ips(&self, key: Key) -> Option<Vec<IpNet>> {
        let peers = self.fake.peers.borrow();
        let mut peers = peers.iter().flatten();
        peers.find(|p| p.public_key == key).map(|p| p.allowed_ips.clone())
    }
}

/// Public key of a configuration for a device.
fn key_in(plan: &Plan) -> Key {
    let client: TunnelConfig = plan.client.as_ref().unwrap().text.parse().unwrap();
    client.interface.private_key.public_key()
}

#[test]
fn old_keys_work_until_the_device_connects_with_the_new_ones() {
    let s = Server::new();
    let before = s.text();
    // Beto has a network behind, which moves along.
    let ips = s.ips(key(BETO)).unwrap();
    let plan = s.make(s.admin.plan_rotate_keeping_old("beto"));
    let new = key_in(&plan);
    assert!(plan.client.unwrap().text.contains("Address = 10.8.0.3/32"));
    assert_eq!(s.ips(key(BETO)).unwrap(), ips);
    assert_eq!(s.ips(new).unwrap(), []);
    assert!(s.fake.watching.get());

    // Still one device, found by its name, its address and its key.
    let overview = s.admin.overview().unwrap();
    assert_eq!(overview.devices.len(), 2);
    assert!(overview.devices[1].new_keys.is_some() && overview.devices[0].new_keys.is_none());
    assert!(!overview.unattended);
    assert!(s.admin.plan_pause(&new.to_string()).is_err());

    // The old keys connecting is no reason to drop them.
    s.connect(key(BETO));
    s.connect(key(ANA));
    assert!(s.admin.plan_due().unwrap().is_none());
    assert!(!s.admin.nothing_due().unwrap());

    s.connect(new);
    let plan = s.admin.plan_due().map(Option::unwrap);
    s.make(plan);
    assert_eq!(s.ips(new).unwrap(), ips);
    assert_eq!(s.ips(key(BETO)), None);
    assert!(s.admin.nothing_due().unwrap() && !s.fake.watching.get());
    assert!(s.admin.plan_due().unwrap().is_none());
    let doc = Document::parse(&s.text()).unwrap();
    assert_eq!(doc.peers.len(), 2);
    assert_eq!(doc.peers[1].name.as_deref(), Some("Beto"));
    assert!(doc.peers[1].preshared_key.is_some() && doc.peers[1].keys_since.is_some());
    assert_eq!(doc.peers[1].endpoint.as_deref(), Some("203.0.113.7:4000"));

    // Back to the old keys: they stay, although the new ones had connected.
    s.make(s.admin.plan_undo(false));
    assert_eq!(s.ips(key(BETO)).unwrap(), ips);
    assert_eq!(s.ips(new).unwrap(), []);
    assert!(!s.fake.watching.get() && !s.admin.overview().unwrap().unattended);
    assert!(s.admin.plan_due().unwrap().is_none() && s.admin.nothing_due().unwrap());
    s.make(s.admin.plan_undo(false));
    assert_eq!(s.text(), before);
}

#[test]
fn new_keys_follow_their_device() {
    let s = Server::new();
    let before = s.text();
    let first = key_in(&s.make(s.admin.plan_rotate_keeping_old("Ana")));
    s.make(s.admin.plan_pause("Ana"));
    assert_eq!((s.ips(key(ANA)), s.ips(first)), (None, None));
    assert_eq!(s.admin.overview().unwrap().devices[0].status, Status::Paused);
    s.make(s.admin.plan_resume("Ana"));
    assert!(s.ips(first).is_some());

    // They got lost: others take their place.
    let second = key_in(&s.make(s.admin.plan_rotate_keeping_old("Ana")));
    assert_eq!(s.ips(first), None);
    assert!(s.ips(second).is_some() && s.ips(key(ANA)).is_some());

    s.make(s.admin.plan_cancel_rotation("Ana"));
    assert_eq!(s.text(), before);
    assert!(s.admin.nothing_due().unwrap());
    assert!(s.admin.plan_cancel_rotation("Ana").is_err());

    // Without keeping the old ones, only the newest work.
    s.make(s.admin.plan_rotate_keeping_old("Ana"));
    let last = key_in(&s.make(s.admin.plan_rotate("Ana")));
    assert_eq!(s.live_keys().len(), 2);
    assert!(s.ips(last).is_some());

    s.make(s.admin.plan_rotate_keeping_old("Ana"));
    s.make(s.admin.plan_remove("Ana"));
    assert_eq!(s.live_keys(), [key(BETO)]);
    assert_eq!(Document::parse(&s.text()).unwrap().peers.len(), 1);

    s.make(s.admin.plan_pause("Beto"));
    assert!(s.admin.plan_rotate_keeping_old("Beto").is_err());
}

/// As if the day of the device had passed.
fn let_expire(s: &Server, date: &str) {
    let text = s.text().replace(date, "2026-01-31");
    fs::write(s.dir.join("wg0.conf"), text).unwrap();
}

fn details<'a>(person: &'a str, expires: &'a str) -> Details<'a> {
    Details {
        name: None,
        person: Some(person),
        expires: Some(expires),
    }
}

#[test]
fn a_device_is_paused_when_it_expires() {
    let s = Server::new();
    let before = s.text();
    s.make(s.admin.plan_edit("Ana", details("", "2999-12-31")));
    let ana = |s: &Server| s.admin.overview().unwrap().devices[0].clone();
    assert_eq!(
        (ana(&s).expires.as_deref(), ana(&s).expired),
        (Some("2999-12-31"), false)
    );
    assert!(s.fake.watching.get() && !s.admin.nothing_due().unwrap());
    assert!(s.admin.plan_due().unwrap().is_none());

    let_expire(&s, "2999-12-31");
    let plan = s.make(s.admin.plan_due().map(Option::unwrap));
    assert_eq!(plan.action, "pause Ana, which expired");
    assert_eq!((ana(&s).status, ana(&s).expired), (Status::Paused, true));
    assert_eq!(s.ips(key(ANA)), None);
    assert!(s.admin.nothing_due().unwrap() && !s.fake.watching.get());
    assert!(s.admin.plan_resume("Ana").is_err());

    // Whoever brings it back wants it to stay.
    s.make(s.admin.plan_undo(false));
    assert_eq!(ana(&s).status, Status::Active);
    assert!(s.admin.plan_due().unwrap().is_none() && !s.fake.watching.get());

    // Until it gets another date.
    s.make(s.admin.plan_edit("Ana", details("", "30d")));
    assert!(s.fake.watching.get() && !ana(&s).expired);
    s.make(s.admin.plan_edit("Ana", details("", "never")));
    assert_eq!(s.text(), before);

    for bad in ["2027-02-30", "soon", "0d", "-1d", "2026-01-31"] {
        assert!(s.admin.plan_edit("Ana", details("", bad)).is_err(), "{bad}");
    }
    assert!(s.admin.plan_edit("Ana", Details::default()).is_err());
    // Not a date: better to say so than to never expire.
    fs::write(
        s.dir.join("wg0.conf"),
        before.replace("[Peer]\n", "[Peer]\n# Expires = 31/1/2027\n"),
    )
    .unwrap();
    assert!(s.admin.overview().is_err());
}

#[test]
fn devices_of_a_person_go_together() {
    let s = Server::new();
    let plan = s.make(s.admin.plan_add("caro tv", &[], details("Caro", "2999-12-31")));
    let tv = key_in(&plan);
    // Written as it was the first time.
    s.make(s.admin.plan_edit("Beto", details("caro", "never")));
    let overview = s.admin.overview().unwrap();
    let people: Vec<_> = overview.devices.iter().map(|d| d.person.as_deref()).collect();
    assert_eq!(people, [None, Some("Caro"), Some("Caro")]);
    assert_eq!(overview.devices[2].name.as_deref(), Some("caro tv"));

    let new = key_in(&s.make(s.admin.plan_rotate_keeping_old("caro tv")));
    s.make(s.admin.plan_pause("Beto"));
    let plan = s.make(s.admin.plan_pause_person("CARO"));
    assert_eq!(plan.action, "pause the devices of Caro (caro tv)");
    assert_eq!(s.live_keys(), [key(ANA)]);
    assert!(s.admin.plan_pause_person("Caro").is_err());

    // The one that expired stays out.
    let_expire(&s, "2999-12-31");
    s.make(s.admin.plan_resume_person("Caro"));
    assert!(s.ips(key(BETO)).is_some() && s.ips(tv).is_none());

    s.make(s.admin.plan_remove_person("Caro"));
    assert_eq!(s.live_keys(), [key(ANA)]);
    assert!(!s.text().contains(&new.to_string()) && !s.text().contains("Caro"));
    assert!(s.admin.plan_remove_person("Caro").is_err());
}

#[test]
fn warns_about_unused_devices_and_old_keys() {
    let s = Server::new();
    let ana = || s.admin.overview().unwrap().devices[0].clone();
    s.connect(key(ANA));
    let seen = ana().seen.unwrap();
    assert!(ana().is_connected(SystemTime::now()));
    // Paused, the interface forgets it. This tool doesn't.
    s.make(s.admin.plan_pause("Ana"));
    s.make(s.admin.plan_resume("Ana"));
    let near = |a: SystemTime| a.duration_since(seen).unwrap_or_default() < Duration::from_secs(5);
    assert!(near(ana().seen.unwrap()) && !ana().is_connected(SystemTime::now()));
    assert_eq!((ana().unused, ana().old_keys), (None, None));

    // As if it had been a while.
    let path = s.dir.join("state/history.json");
    let text = fs::read_to_string(&path).unwrap();
    let mut history: serde_json::Value = serde_json::from_str(&text).unwrap();
    for field in ["known", "allowed", "seen"] {
        history["devices"][ANA][field] = (store::now() - 70 * 86_400).into();
    }
    history["since"] = 0.into();
    fs::write(&path, history.to_string()).unwrap();
    assert_eq!((ana().unused, ana().old_keys), (Some(70), None));
    let mut settings = s.admin.settings().unwrap();
    settings.set("warn-unused", "off").unwrap();
    settings.set("warn-keys", "30").unwrap();
    s.admin.save_settings(&settings).unwrap();
    assert_eq!((ana().unused, ana().old_keys), (None, Some(70)));
    s.make(s.admin.plan_rotate("Ana"));
    assert_eq!(ana().old_keys, None);

    // It is only for warnings: broken, it starts over.
    fs::write(&path, "{").unwrap();
    assert_eq!(ana().unused, None);
}

#[test]
fn isolation_follows_the_devices() {
    let s = Server::new();
    let set = |value: &str| {
        let mut settings = s.admin.settings().unwrap();
        settings.set("isolate", value).unwrap();
        s.admin.save_settings(&settings)
    };
    let rules = || s.fake.rules.borrow().clone();
    s.make(s.admin.plan_edit("Ana", details("Ana", "never")));
    assert_eq!(rules(), None, "off unless asked for");

    // Without a firewall, it isn't on either.
    s.fake.no_firewall.set(true);
    assert!(set("people").is_err());
    assert_eq!(s.admin.settings().unwrap().isolate, Isolation::Off);
    s.fake.no_firewall.set(false);

    set("people").unwrap();
    assert!(rules().unwrap().contains("ip saddr { 10.8.0.2/32 }"));
    assert!(s.fake.watching.get() && !s.admin.nothing_due().unwrap());
    s.make(s.admin.plan_add("ana tv", &[], details("ana", "never")));
    assert!(rules().unwrap().contains("ip saddr { 10.8.0.2/32, 10.8.0.4/32 }"));
    assert!(!s.admin.overview().unwrap().isolation_missing);

    // Someone empties the firewall.
    *s.fake.rules.borrow_mut() = None;
    assert!(s.admin.overview().unwrap().isolation_missing);
    s.admin.keep_isolated().unwrap();
    assert!(!s.admin.overview().unwrap().isolation_missing);

    set("devices").unwrap();
    assert!(!rules().unwrap().contains("saddr"));
    set("off").unwrap();
    assert_eq!(rules(), None);
    assert!(s.admin.nothing_due().unwrap() && !s.fake.watching.get());
}
