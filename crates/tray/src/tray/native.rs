//! Windows and macOS: `tray-icon` + `muda`. Must be created and updated on the main thread,
//! after the event loop started; iced's `update` runs there.

use tray_icon::menu::{CheckMenuItem, Menu, MenuEvent, MenuItem, PredefinedMenuItem};
use tray_icon::{Icon, MouseButton, MouseButtonState, TrayIcon, TrayIconBuilder, TrayIconEvent};

use super::{MenuAction, TrayView};
use crate::icon::{self, Look};
use crate::{Message, post};

pub struct Tray {
    icon: TrayIcon,
    shown: Option<TrayView>,
}

/// Tray icon size in pixels for this screen.
#[cfg(windows)]
#[allow(unsafe_code)]
fn tray_px() -> u32 {
    use windows_sys::Win32::UI::WindowsAndMessaging::{GetSystemMetrics, SM_CXSMICON};
    // SAFETY: plain call. 16 at 100 % scaling, 20 at 125 %, 24 at 150 %…
    let px = unsafe { GetSystemMetrics(SM_CXSMICON) };
    u32::try_from(px).unwrap_or(16)
}

/// The menu bar is 22 pt high; 44 px covers Retina screens.
#[cfg(target_os = "macos")]
fn tray_px() -> u32 {
    44
}

fn image(look: Look) -> Result<Icon, String> {
    let (px, size) = icon::tray_rgba(look, tray_px());
    Icon::from_rgba(px.to_vec(), size, size).map_err(|e| e.to_string())
}

fn menu(view: &TrayView) -> Result<Menu, String> {
    let e = |e: tray_icon::menu::Error| e.to_string();
    let menu = Menu::new();
    menu.append(&MenuItem::new(&view.summary, false, None))
        .map_err(e)?;
    menu.append(&PredefinedMenuItem::separator()).map_err(e)?;
    if !view.service_up {
        menu.append(&MenuItem::with_id(
            MenuAction::StartService.id(),
            "Start service…",
            true,
            None,
        ))
        .map_err(e)?;
    }
    for (name, active) in &view.tunnels {
        let id = MenuAction::Connect(name.clone()).id();
        menu.append(&CheckMenuItem::with_id(id, name, view.service_up, *active, None))
            .map_err(e)?;
    }
    let any_active = view.tunnels.iter().any(|(_, a)| *a);
    menu.append(&MenuItem::with_id(
        MenuAction::Disconnect.id(),
        "Disconnect",
        any_active,
        None,
    ))
    .map_err(e)?;
    menu.append(&PredefinedMenuItem::separator()).map_err(e)?;
    menu.append(&MenuItem::with_id(
        MenuAction::Open.id(),
        "Open OxiWG…",
        true,
        None,
    ))
    .map_err(e)?;
    menu.append(&MenuItem::with_id(MenuAction::Quit.id(), "Quit", true, None))
        .map_err(e)?;
    Ok(menu)
}

/// Copies `text` into a fixed, NUL-terminated buffer, cut on a character boundary.
#[cfg(windows)]
fn fill(buf: &mut [u16], text: &str) {
    let mut n = 0;
    for c in text.chars() {
        if n + c.len_utf16() >= buf.len() {
            break;
        }
        n += c.encode_utf16(&mut buf[n..]).len();
    }
    buf[n] = 0;
}

#[cfg(windows)]
impl Tray {
    /// Shows a notification from the tray icon; Windows 10 and later draw it like any other.
    #[allow(unsafe_code)]
    pub fn notify(&self, n: &crate::notify::Notification) {
        use windows_sys::Win32::UI::Shell::{
            NIF_INFO, NIIF_INFO, NIIF_RESPECT_QUIET_TIME, NIIF_WARNING, NIM_MODIFY, NOTIFYICONDATAW,
            Shell_NotifyIconW,
        };
        // SAFETY: plain-data struct, valid when zeroed.
        let mut data: NOTIFYICONDATAW = unsafe { std::mem::zeroed() };
        data.cbSize = size_of::<NOTIFYICONDATAW>() as u32;
        data.hWnd = self.icon.window_handle();
        data.uFlags = NIF_INFO;
        data.dwInfoFlags = NIIF_RESPECT_QUIET_TIME | if n.warning { NIIF_WARNING } else { NIIF_INFO };
        fill(&mut data.szInfoTitle, &n.title);
        fill(&mut data.szInfo, &n.body);
        // `tray-icon` numbers its icons from 1 but doesn't say which one this is. The window
        // belongs to this icon alone, so a wrong number just fails.
        let shown = (1..=8).any(|id| {
            data.uID = id;
            // SAFETY: a complete struct and the live window of our own icon.
            unsafe { Shell_NotifyIconW(NIM_MODIFY, &data) != 0 }
        });
        if !shown {
            eprintln!("oxiwg-tray: could not show a notification");
        }
    }
}

impl Tray {
    pub fn new() -> Result<Self, String> {
        MenuEvent::set_event_handler(Some(std::sync::Arc::new(|e: MenuEvent| {
            if let Some(a) = MenuAction::from_id(&e.id.0) {
                post(Message::Menu(a));
            }
        })));
        // A left click opens the window; the menu stays on the right click.
        TrayIconEvent::set_event_handler(Some(|e: TrayIconEvent| {
            if let TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            } = e
            {
                post(Message::Menu(MenuAction::Open));
            }
        }));
        let icon = TrayIconBuilder::new()
            .with_icon(image(Look::Idle)?)
            .with_tooltip("OxiWG")
            .with_menu_on_left_click(false)
            .build()
            .map_err(|e| e.to_string())?;
        Ok(Tray { icon, shown: None })
    }

    pub fn update(&mut self, view: &TrayView) -> Result<(), String> {
        if self.shown.as_ref() == Some(view) {
            return Ok(());
        }
        if self.shown.as_ref().map(|s| s.look) != Some(view.look) {
            self.icon
                .set_icon(Some(image(view.look)?))
                .map_err(|e| e.to_string())?;
        }
        self.icon
            .set_tooltip(Some(format!("OxiWG — {}", view.summary)))
            .map_err(|e| e.to_string())?;
        self.icon.set_menu(Some(Box::new(menu(view)?)));
        self.shown = Some(view.clone());
        Ok(())
    }
}
