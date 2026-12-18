//! Linux: StatusNotifierItem over D-Bus with `ksni`, so no GTK is needed. It runs on its own
//! thread; [`Tray::update`] replaces what it shows.

use ksni::blocking::{Handle, TrayMethods};
use ksni::menu::{CheckmarkItem, StandardItem};
use ksni::{Icon, MenuItem};

use super::{MenuAction, TrayView};
use crate::icon::{self, Look};
use crate::{Message, post};

struct Sni {
    view: TrayView,
}

fn action(a: MenuAction) -> Box<dyn Fn(&mut Sni) + Send + Sync> {
    Box::new(move |_| post(Message::Menu(a.clone())))
}

impl ksni::Tray for Sni {
    fn id(&self) -> String {
        "oxiwg".into()
    }

    fn title(&self) -> String {
        format!("OxiWG — {}", self.view.summary)
    }

    fn icon_pixmap(&self) -> Vec<Icon> {
        // Every size: the tray host picks the one that fits its panel.
        icon::TRAY_SIZES
            .iter()
            .map(|&s| {
                let (px, size) = icon::tray_rgba(self.view.look, s);
                Icon {
                    width: size as i32,
                    height: size as i32,
                    data: icon::argb(px),
                }
            })
            .collect()
    }

    fn tool_tip(&self) -> ksni::ToolTip {
        ksni::ToolTip {
            title: "OxiWG".into(),
            description: self.view.summary.clone(),
            ..Default::default()
        }
    }

    /// A left click opens the window.
    fn activate(&mut self, _x: i32, _y: i32) {
        post(Message::Menu(MenuAction::Open));
    }

    fn menu(&self) -> Vec<MenuItem<Self>> {
        let v = &self.view;
        let mut items: Vec<MenuItem<Self>> = vec![
            StandardItem {
                label: v.summary.clone(),
                enabled: false,
                ..Default::default()
            }
            .into(),
            MenuItem::Separator,
        ];
        if !v.service_up {
            items.push(
                StandardItem {
                    label: "Start service…".into(),
                    activate: action(MenuAction::StartService),
                    ..Default::default()
                }
                .into(),
            );
        }
        for (name, active) in &v.tunnels {
            items.push(
                CheckmarkItem {
                    label: name.clone(),
                    enabled: v.service_up,
                    checked: *active,
                    activate: action(MenuAction::Connect(name.clone())),
                    ..Default::default()
                }
                .into(),
            );
        }
        items.extend([
            StandardItem {
                label: "Disconnect".into(),
                enabled: v.tunnels.iter().any(|(_, a)| *a),
                activate: action(MenuAction::Disconnect),
                ..Default::default()
            }
            .into(),
            MenuItem::Separator,
            StandardItem {
                label: "Open OxiWG…".into(),
                activate: action(MenuAction::Open),
                ..Default::default()
            }
            .into(),
            StandardItem {
                label: "Quit".into(),
                activate: action(MenuAction::Quit),
                ..Default::default()
            }
            .into(),
        ]);
        items
    }
}

pub struct Tray {
    handle: Handle<Sni>,
}

impl Tray {
    pub fn new() -> Result<Self, String> {
        let sni = Sni {
            view: TrayView {
                look: Look::Idle,
                summary: "Starting…".into(),
                tunnels: Vec::new(),
                service_up: false,
            },
        };
        let handle = sni
            .spawn()
            .map_err(|e| format!("no StatusNotifierItem host (tray) available: {e}"))?;
        Ok(Tray { handle })
    }

    pub fn update(&mut self, view: &TrayView) -> Result<(), String> {
        self.handle.update(|s| {
            if s.view != *view {
                s.view = view.clone();
            }
        });
        Ok(())
    }
}
