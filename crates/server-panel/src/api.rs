//! What the page asks for. Every change answers with the new state.

use std::net::IpAddr;
use std::time::SystemTime;

use oxiwg_server::{Admin, Applied, Details, Device, Error, Plan, Settings, Status};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::http::Response;
use crate::qr;

/// Fields each action needs; the others stay empty.
#[derive(Deserialize, Default)]
#[serde(default)]
struct Input {
    /// Public key of the device.
    device: String,
    name: String,
    person: Option<String>,
    expires: Option<String>,
    ip: String,
    backup: String,
    force: bool,
    keep_old: bool,
    settings: Vec<(String, String)>,
}

pub fn respond(admin: &Admin, ssh: Option<IpAddr>, method: &str, action: &str, body: &[u8]) -> Response {
    let result = match (method, action) {
        ("GET", "state") => Ok(None),
        ("POST", _) => match serde_json::from_slice::<Input>(body) {
            Ok(input) => change(admin, action, &input),
            Err(_) => return Response::error(400, "the request is not valid"),
        },
        _ => Err(None),
    };
    match result.and_then(|done| Ok((done, state(admin, ssh)?))) {
        Ok((done, state)) => Response::json(200, &json!({ "state": state, "done": done })),
        Err(None) => Response::error(404, "there is nothing here"),
        Err(Some(e)) => {
            let status = if matches!(e, Error::EditedSince { .. }) {
                409
            } else {
                400
            };
            Response::error(status, &e.to_string())
        }
    }
}

/// `Err(None)` for an action that doesn't exist.
fn change(admin: &Admin, action: &str, input: &Input) -> Result<Option<Value>, Option<Error>> {
    let person = input.person.as_deref().unwrap_or_default();
    let plan = match action {
        "add" => {
            let ips = input.ip.split(',').map(str::trim).filter(|s| !s.is_empty());
            let ips: Result<Vec<IpAddr>, _> = ips.map(str::parse).collect();
            let ips = ips.map_err(|_| Error::Refused(format!("`{}` is not an address", input.ip)))?;
            let details = Details {
                name: None,
                person: input.person.as_deref(),
                expires: input.expires.as_deref(),
            };
            admin.plan_add(&input.name, &ips, details)?
        }
        "rotate" if input.keep_old => admin.plan_rotate_keeping_old(&input.device)?,
        "cancel-rotation" => admin.plan_cancel_rotation(&input.device)?,
        "rotate" => admin.plan_rotate(&input.device)?,
        "pause" => admin.plan_pause(&input.device)?,
        "resume" => admin.plan_resume(&input.device)?,
        "remove" => admin.plan_remove(&input.device)?,
        "edit" => {
            let details = Details {
                name: Some(input.name.as_str()).filter(|n| !n.is_empty()),
                person: input.person.as_deref(),
                expires: input.expires.as_deref(),
            };
            admin.plan_edit(&input.device, details)?
        }
        "pause-person" => admin.plan_pause_person(person)?,
        "resume-person" => admin.plan_resume_person(person)?,
        "remove-person" => admin.plan_remove_person(person)?,
        "undo" => admin.plan_undo(input.force)?,
        "restore" => admin.plan_restore(&input.backup)?,
        "stop-saving" => match admin.plan_stop_saving()? {
            Some(plan) => plan,
            None => return Ok(None),
        },
        "backup" => {
            admin.save_backup(&input.backup)?;
            return Ok(None);
        }
        "delete-backup" => {
            admin.delete_backup(&input.backup)?;
            return Ok(None);
        }
        "settings" => {
            let mut settings = admin.settings()?;
            for (name, value) in &input.settings {
                settings.set(name, value).map_err(Error::Refused)?;
            }
            admin.save_settings(&settings)?;
            return Ok(None);
        }
        _ => return Err(None),
    };
    Ok(Some(commit(admin, &plan)?))
}

fn commit(admin: &Admin, plan: &Plan) -> Result<Value, Error> {
    let applied = admin.commit(plan)?;
    let note = match applied {
        Applied::Live => None,
        Applied::InterfaceDown => Some("The interface is down: it will take effect when it starts."),
        Applied::FileOnly => Some("Only the file was changed."),
    };
    let client = plan.client.as_ref().map(|c| {
        json!({
            "name": c.name,
            "conf": c.text.as_str(),
            "qr": qr::svg(&c.text),
        })
    });
    Ok(json!({ "action": plan.action, "note": note, "client": client }))
}

fn state(admin: &Admin, ssh: Option<IpAddr>) -> Result<Value, Error> {
    let overview = admin.overview()?;
    let now = SystemTime::now();
    let devices: Vec<Value> = overview.devices.iter().map(|d| device(d, ssh, now)).collect();
    let backups: Vec<Value> = admin
        .backups()?
        .iter()
        .map(|b| json!({ "id": b.id, "time": b.time, "before": b.before }))
        .collect();
    Ok(json!({
        "interface": admin.interface(),
        "up": overview.up,
        "addresses": overview.addresses,
        "port": overview.listen_port,
        "unattended": overview.unattended,
        "isolationMissing": overview.isolation_missing,
        "savesConfig": overview.saves_config,
        "devices": devices,
        "backups": backups,
        "settings": settings(&admin.settings()?),
        "undone": admin.undone_path(),
    }))
}

fn device(d: &Device, ssh: Option<IpAddr>, now: SystemTime) -> Value {
    let seen = d.seen.map(|t| now.duration_since(t).unwrap_or_default());
    let live = d.live.as_ref();
    let has = |ip: &IpAddr| d.allowed_ips.iter().any(|n| n.prefix_len() > 0 && n.contains(ip));
    json!({
        "key": d.public_key.to_string(),
        "name": d.name,
        "person": d.person,
        "expires": d.expires,
        "expired": d.expired,
        "ips": d.allowed_ips.iter().map(|n| if n.prefix_len() == n.max_prefix_len() {
            n.addr().to_string()
        } else {
            n.to_string()
        }).collect::<Vec<_>>(),
        "status": match d.status {
            Status::Active => "active",
            Status::Paused => "paused",
            Status::NotRunning => "not-running",
            Status::OnlyRunning => "only-running",
        },
        "connected": d.is_connected(now),
        "seen": seen.map(|s| s.as_secs()),
        "endpoint": live.and_then(|l| l.endpoint.clone()),
        // As the device sees it.
        "down": live.map_or(0, |l| l.sent),
        "up": live.map_or(0, |l| l.received),
        "keysSince": d.keys_since,
        "unused": d.unused,
        "oldKeys": d.old_keys,
        "newKeys": d.new_keys,
        "presharedKey": d.has_preshared_key,
        "thisSession": ssh.as_ref().is_some_and(has),
    })
}

/// As text, the way [`Settings::set`] reads them.
fn settings(s: &Settings) -> Value {
    let list = |items: Vec<String>| items.join(", ");
    let days = |n: u16| if n == 0 { "off".to_owned() } else { n.to_string() };
    json!({
        "endpoint": s.endpoint.as_ref().map(ToString::to_string),
        "dns": if s.dns.is_empty() {
            "none".to_owned()
        } else {
            list(s.dns.iter().map(ToString::to_string).collect())
        },
        "allowed-ips": list(s.allowed_ips.iter().map(ToString::to_string).collect()),
        "mtu": s.mtu.map_or("auto".to_owned(), |m| m.to_string()),
        "isolate": s.isolate.to_string(),
        "warn-unused": days(s.warn_unused),
        "warn-keys": days(s.warn_keys),
        "keepalive": if s.keepalive == 0 { "off".to_owned() } else { s.keepalive.to_string() },
    })
}
