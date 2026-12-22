//! Desktop notifications: the active tunnel lost its server, is back, or something failed.
//! Only while the window isn't in front (it shows the same), and never for what the user just
//! did. Windows shows them from OxiWG's own tray icon, Linux through the desktop's
//! notification service and macOS through `osascript`.

use oxiwg_ipc::{TunnelState, TunnelStatus};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Notification {
    pub title: String,
    pub body: String,
    pub warning: bool,
}

/// A connected tunnel whose server stopped answering, as the service says it: reconnecting,
/// or an error when automatic reconnect is off.
fn in_trouble(t: &TunnelStatus) -> bool {
    match t.state {
        TunnelState::Reconnecting => true,
        TunnelState::Connected => t.error.is_some(),
        TunnelState::Connecting | TunnelState::Disconnected => false,
    }
}

/// What to say about the change from one status to the next.
pub fn changes(old: &[TunnelStatus], new: &[TunnelStatus]) -> Option<Notification> {
    let active = |t: &TunnelStatus| t.state != TunnelState::Disconnected;
    new.iter().filter(|t| active(t)).find_map(|now| {
        // One that wasn't up yet is the user's doing.
        let before = old.iter().find(|t| t.name == now.name && active(t))?;
        match (in_trouble(before), in_trouble(now)) {
            (false, true) => Some(Notification {
                title: format!("{} lost its connection", now.name),
                body: format!(
                    "{} {}",
                    if now.settings.reconnect {
                        "The server is not answering. Reconnecting…"
                    } else {
                        "The server is not answering, and automatic reconnect is off."
                    },
                    if now.settings.kill_switch {
                        "The kill switch keeps traffic from leaving outside the tunnel."
                    } else {
                        "What goes through the tunnel won't work meanwhile."
                    }
                ),
                warning: true,
            }),
            (true, false) => Some(Notification {
                title: format!("{} is connected again", now.name),
                body: "The server is answering.".into(),
                warning: false,
            }),
            _ => None,
        }
    })
}

/// The service went away with a tunnel up.
pub fn service_gone(tunnels: &[TunnelStatus]) -> Option<Notification> {
    let t = tunnels.iter().find(|t| t.state != TunnelState::Disconnected)?;
    Some(Notification {
        title: format!("{} is down", t.name),
        body: "OxiWG's service stopped, and the tunnel with it.".into(),
        warning: true,
    })
}

/// Something the user asked for from the tray menu failed.
pub fn failed(error: &str) -> Notification {
    Notification {
        title: "OxiWG".into(),
        body: error.to_owned(),
        warning: true,
    }
}

/// Shows it through the desktop, from a thread: a slow desktop never blocks the app.
#[cfg(target_os = "linux")]
pub fn show(n: Notification) {
    use std::collections::HashMap;
    use zbus::zvariant::Value;

    std::thread::spawn(move || {
        let urgency = if n.warning { 2u8 } else { 1 };
        let hints: HashMap<&str, Value<'_>> =
            HashMap::from([("urgency", urgency.into()), ("transient", (!n.warning).into())]);
        let result = zbus::blocking::Connection::session().and_then(|c| {
            c.call_method(
                Some("org.freedesktop.Notifications"),
                "/org/freedesktop/Notifications",
                Some("org.freedesktop.Notifications"),
                "Notify",
                &(
                    "OxiWG",
                    0u32,
                    if n.warning {
                        "dialog-warning"
                    } else {
                        "network-vpn"
                    },
                    n.title.as_str(),
                    // The body may be markup.
                    n.body.replace('&', "&amp;").replace('<', "&lt;"),
                    &[] as &[&str],
                    hints,
                    -1i32,
                ),
            )
        });
        if let Err(e) = result {
            eprintln!("oxiwg-tray: could not show a notification: {e}");
        }
    });
}

#[cfg(target_os = "macos")]
pub fn show(n: Notification) {
    std::thread::spawn(move || {
        // The texts go as arguments, never as part of the script.
        let result = std::process::Command::new("osascript")
            .args([
                "-e",
                "on run argv",
                "-e",
                "display notification (item 2 of argv) with title (item 1 of argv)",
                "-e",
                "end run",
                &n.title,
                &n.body,
            ])
            .output();
        if let Err(e) = result {
            eprintln!("oxiwg-tray: osascript: {e}");
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use oxiwg_ipc::TunnelSettings;

    fn tunnel(state: TunnelState) -> TunnelStatus {
        TunnelStatus {
            name: "home".into(),
            settings: TunnelSettings::default(),
            state,
            stats: None,
            error: None,
            summary: None,
            connected_since: None,
            latency: None,
            path: Vec::new(),
            mtu: None,
        }
    }

    #[test]
    fn tells_what_the_user_did_not_do() {
        use TunnelState::{Connected, Disconnected, Reconnecting};
        let change = |a, b| changes(&[tunnel(a)], &[tunnel(b)]);
        let lost = change(Connected, Reconnecting).unwrap();
        assert!(lost.warning && lost.title.contains("home lost"));
        assert!(!change(Reconnecting, Connected).unwrap().warning);
        for (a, b) in [
            (Disconnected, Connected),
            (Connected, Disconnected),
            (Reconnecting, Disconnected),
            (Reconnecting, Reconnecting),
            (Connected, Connected),
        ] {
            assert_eq!(change(a, b), None, "{a:?} -> {b:?}");
        }
        // First status after starting.
        assert_eq!(changes(&[], &[tunnel(Reconnecting)]), None);
    }

    #[test]
    fn an_error_while_connected_is_a_lost_server() {
        let ok = tunnel(TunnelState::Connected);
        let mut silent = ok.clone();
        silent.error = Some("the server is not answering".into());
        silent.settings.reconnect = false;
        silent.settings.kill_switch = true;
        let n = changes(std::slice::from_ref(&ok), std::slice::from_ref(&silent)).unwrap();
        assert!(n.body.contains("reconnect is off") && n.body.contains("kill switch"));
        assert!(changes(&[silent], &[ok]).unwrap().title.contains("again"));
    }

    #[test]
    fn the_service_stopping_matters_only_with_a_tunnel_up() {
        assert!(service_gone(&[tunnel(TunnelState::Connected)]).is_some());
        assert_eq!(service_gone(&[tunnel(TunnelState::Disconnected)]), None);
    }
}
