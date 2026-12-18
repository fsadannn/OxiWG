//! The tray icon and its menu. Windows and macOS use `tray-icon` (`Shell_NotifyIconW`,
//! `NSStatusItem`); Linux uses `ksni` (StatusNotifierItem over D-Bus, no GTK).
//!
//! Menu choices come back to the app as [`MenuAction`]s through [`crate::post`].

#[cfg(target_os = "linux")]
mod linux;
#[cfg(any(windows, target_os = "macos"))]
mod native;

#[cfg(target_os = "linux")]
pub use linux::Tray;
#[cfg(any(windows, target_os = "macos"))]
pub use native::Tray;

use crate::icon::Look;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MenuAction {
    Open,
    Connect(String),
    Disconnect,
    /// Starts the on-demand helper (asks for administrator rights).
    StartService,
    Quit,
}

impl MenuAction {
    /// Menu item ids are strings; `connect:<name>` carries the tunnel.
    pub fn id(&self) -> String {
        match self {
            MenuAction::Open => "open".into(),
            MenuAction::Connect(n) => format!("connect:{n}"),
            MenuAction::Disconnect => "disconnect".into(),
            MenuAction::StartService => "start-service".into(),
            MenuAction::Quit => "quit".into(),
        }
    }

    pub fn from_id(id: &str) -> Option<Self> {
        Some(match id {
            "open" => MenuAction::Open,
            "disconnect" => MenuAction::Disconnect,
            "start-service" => MenuAction::StartService,
            "quit" => MenuAction::Quit,
            _ => MenuAction::Connect(id.strip_prefix("connect:")?.to_owned()),
        })
    }
}

/// Everything the tray shows, derived from the service status.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrayView {
    pub look: Look,
    /// First menu line and tooltip, e.g. "Connected: home".
    pub summary: String,
    /// Tunnel names and whether each one is the active tunnel.
    pub tunnels: Vec<(String, bool)>,
    pub service_up: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn menu_ids_round_trip() {
        for a in [
            MenuAction::Open,
            MenuAction::Connect("home.v2".into()),
            MenuAction::Disconnect,
            MenuAction::StartService,
            MenuAction::Quit,
        ] {
            assert_eq!(MenuAction::from_id(&a.id()), Some(a));
        }
        assert_eq!(MenuAction::from_id("other"), None);
    }
}
