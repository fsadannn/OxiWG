//! Manages the devices (peers) of a WireGuard server that runs with `wg-quick`.
//!
//! The server's `.conf` stays the only source of truth: this crate edits it in place, touching
//! only the lines of the device being changed, and applies the same change to the running
//! interface with `wg set`, so the other devices don't notice. Without this crate, `wg-quick`
//! keeps working with the same file.
//!
//! [`Admin`] is the entry point. Every change is first a [`Plan`], which can be shown, and then
//! [`Admin::commit`] saves a backup, writes the file and applies it.
//!
//! Only compiled on Linux; elsewhere the crate is empty.
#![cfg(target_os = "linux")]

mod addresses;
mod admin;
mod document;
mod error;
mod firewall;
mod history;
mod live;
mod settings;
mod store;
mod watcher;

pub use admin::{Admin, Applied, ClientConfig, Details, Device, Overview, Plan, Status};
pub use document::redact;
pub use error::{Error, Result};
pub use live::{Live, LivePeer, PeerSpec, Step, WgTools};
pub use settings::{EndpointHost, Isolation, Settings};
pub use store::{Backup, utc_date, utc_time};

/// For `fuzz/`, which can't see the private modules.
#[cfg(fuzzing)]
#[doc(hidden)]
pub mod fuzzing {
    use oxiwg_config::Key;

    use crate::document::{Document, Peer};

    /// What `wg` gets from a device, whatever is written around it.
    fn devices<'a>(
        doc: &'a Document,
        but: Option<&Key>,
    ) -> Vec<(bool, Key, Option<Key>, &'a [ipnet::IpNet])> {
        let others = doc.peers.iter().filter(|p| Some(&p.public_key) != but);
        let what = |p: &'a Peer| (p.paused, p.public_key, p.preshared_key, &p.allowed_ips[..]);
        others.map(what).collect()
    }

    fn same_interface(a: &Document, b: &Document) -> bool {
        a.interface.addresses == b.interface.addresses
            && a.interface.listen_port == b.interface.listen_port
            && a.interface.private_key == b.interface.private_key
            && a.interface.saves_config() == b.interface.saves_config()
    }

    /// Changes every device of `text` in every way, and checks that the others stay as they were.
    pub fn edit(text: &str) {
        let Ok(doc) = Document::parse(text) else {
            return;
        };
        assert_eq!(doc.text(), text);
        let (new, psk) = (Key([0x5a; 32]), Key([0xa5; 32]));
        if doc.peers.iter().any(|p| p.public_key == new) {
            return;
        }
        let added = doc
            .add_peer(
                "fuzz",
                &new,
                &psk,
                &["10.8.0.77/32".parse().unwrap()],
                "2027-01-31",
            )
            .unwrap();
        assert!(same_interface(&doc, &added));
        assert_eq!(devices(&doc, None), devices(&added, Some(&new)));
        assert_eq!(added.peers.last().unwrap().name.as_deref(), Some("fuzz"));

        for (i, peer) in doc.peers.iter().enumerate() {
            let key = &peer.public_key;
            let others = |changed: &Document, but: &Key| {
                assert!(same_interface(&doc, changed), "{}", changed.text());
                assert_eq!(
                    devices(&doc, Some(key)),
                    devices(changed, Some(but)),
                    "{}",
                    changed.text()
                );
            };
            let removed = doc.remove_peer(peer).unwrap();
            others(&removed, key);
            assert!(removed.peers.iter().all(|p| p.public_key != *key));

            if peer.paused {
                // Refused if a line had the mark twice.
                let Ok(resumed) = doc.resume_peer(peer) else {
                    assert!(text.contains("#paused# #paused#"));
                    continue;
                };
                others(&resumed, key);
                assert!(!resumed.peers[i].paused);
            } else {
                let paused = doc.pause_peer(peer).unwrap();
                others(&paused, key);
                assert!(paused.peers[i].paused);
                let resumed = paused.resume_peer(&paused.peers[i]).unwrap();
                assert_eq!(devices(&doc, None), devices(&resumed, None));
                // A mark that isn't of a paused device is just text, and may stay with one more.
                assert!(resumed.text() == text || text.contains("#paused#"));
            }

            let renamed = doc.rename_peer(peer, "a # b = c").unwrap();
            others(&renamed, key);
            assert_eq!(renamed.peers[i].name.as_deref(), Some("a # b = c"));
            let owned = doc.set_person(peer, Some("Ana")).unwrap();
            others(&owned, key);
            assert_eq!(owned.peers[i].person.as_deref(), Some("Ana"));
            let expires = doc.set_expires(peer, Some("2027-01-31")).unwrap();
            others(&expires, key);
            assert_eq!(expires.peers[i].expires.as_deref(), Some("2027-01-31"));

            let rotated = doc.rotate_peer(peer, &new, &psk, "2027-01-31").unwrap();
            others(&rotated, &new);
            let r = &rotated.peers[i];
            assert_eq!((r.public_key, r.preshared_key), (new, Some(psk)));
            assert_eq!((r.paused, &r.allowed_ips), (peer.paused, &peer.allowed_ips));
        }
    }
}
