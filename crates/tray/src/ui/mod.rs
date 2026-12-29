//! The OxiWG window: a sidebar (Tunnels, Logs, Settings), the tunnel list with search, and a
//! detail pane with an animated status card, live statistics, a speed graph and the tunnel's
//! options.

pub mod dnsleak;
pub mod editor;
mod glow;
pub mod graph;
mod history;
mod icons;
mod routes;
pub mod theme;
#[cfg(feature = "usage-log")]
pub mod usage;

use std::fmt;
use std::time::{Duration, SystemTime};

use iced::widget::{
    Space, button, canvas, column, container, pick_list, row, scrollable, shader, stack, text, text_input,
    toggler,
};
use iced::{Alignment, Color, Element, Fill, Padding, window};
use oxiwg_ipc::{Hop, HopResult, LossOrigin, ServiceMode, TunnelSettings, TunnelState, TunnelStatus};
use oxiwg_platform::{Engine, NetInterface};

use crate::{App, Message};
use icons::{Icon, icon};
use theme::{AMBER, BOLD, COPPER, COPPER_LIGHT, DIM, GREEN, MEDIUM, MONO, MUTED, RED, SEMIBOLD, TEXT};

/// Sidebar pages.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Page {
    #[default]
    Tunnels,
    History,
    Routes,
    DnsLeak,
    Logs,
    Settings,
}

pub const SIDEBAR_WIDTH: f32 = 220.0;
pub const LIST_WIDTH: f32 = 290.0;

/// Engine choice for the pick list: `None` is "Auto".
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct EngineChoice(Option<Engine>);

impl fmt::Display for EngineChoice {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0 {
            Some(Engine::Tap) => f.write_str("TAP (for VPN clients inside)"),
            Some(e) => write!(f, "{e}"),
            None => f.write_str("Auto"),
        }
    }
}

/// An adapter in the "let through" pick list.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Adapter(NetInterface);

impl fmt::Display for Adapter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0.name)?;
        if self.0.is_vpn_client() {
            f.write_str(" (VPN client)")?;
        }
        Ok(())
    }
}

// ---- Small helpers ----

pub(crate) fn bytes(n: u64) -> String {
    let n = n as f64;
    if n >= 1e9 {
        format!("{:.2} GB", n / 1e9)
    } else if n >= 1e6 {
        format!("{:.1} MB", n / 1e6)
    } else if n >= 1e3 {
        format!("{:.1} KB", n / 1e3)
    } else {
        format!("{n:.0} B")
    }
}

pub(crate) fn duration(d: Duration) -> String {
    let s = d.as_secs();
    match s {
        s if s < 60 => format!("{s}s"),
        s if s < 3600 => format!("{}m {}s", s / 60, s % 60),
        s => format!("{}h {}m", s / 3600, s / 60 % 60),
    }
}

fn ago(t: SystemTime) -> String {
    match SystemTime::now().duration_since(t) {
        Ok(d) => format!("{} ago", duration(d)),
        Err(_) => "just now".into(),
    }
}

/// Colour and label for a tunnel's state.
fn state_look(t: &TunnelStatus) -> (Color, &'static str) {
    match t.state {
        TunnelState::Connected => (GREEN, "Connected"),
        TunnelState::Connecting => (AMBER, "Connecting…"),
        TunnelState::Reconnecting => (AMBER, "Reconnecting…"),
        TunnelState::Disconnected if t.error.is_some() => (RED, "Failed"),
        TunnelState::Disconnected => (DIM, "Disconnected"),
    }
}

fn dns_label(t: &TunnelStatus) -> String {
    match t.summary.as_ref().map(|s| &s.dns) {
        Some(d) if !d.is_empty() => format!("DNS: {}", d.join(", ")),
        Some(_) => "DNS: system".into(),
        None => "DNS: —".into(),
    }
}

fn endpoint(t: &TunnelStatus) -> String {
    t.summary
        .as_ref()
        .and_then(|s| s.endpoint.clone())
        .unwrap_or_else(|| "no endpoint".into())
}

pub(crate) fn section_label<'a>(label: &'a str) -> Element<'a, Message> {
    text(label).size(11).font(SEMIBOLD).color(DIM).into()
}

fn status_dot<'a>(c: Color, size: f32, glow: f32) -> Element<'a, Message> {
    container(Space::new())
        .width(size)
        .height(size)
        .style(theme::dot(c, glow))
        .into()
}

fn icon_badge<'a>(i: Icon, accent: Color, size: f32) -> Element<'a, Message> {
    container(icon(i, size * 0.55, accent))
        .width(size)
        .height(size)
        .center(size)
        .style(theme::badge(accent, size * 0.3))
        .into()
}

/// Pulsing factor for things that are "in progress"; steady while nothing animates.
fn pulse(app: &App) -> f32 {
    if app.animating() {
        0.55 + 0.45 * (app.anim_time * 3.2).sin()
    } else {
        0.8
    }
}

/// How lively the status card's background is in a state: 0 idle … 1 connected.
fn state_energy(state: TunnelState) -> f32 {
    match state {
        TunnelState::Connected => 1.0,
        TunnelState::Connecting | TunnelState::Reconnecting => 0.7,
        TunnelState::Disconnected => 0.15,
    }
}

/// The card's energy now: the state's level, eased in during a transition.
pub fn card_energy(app: &App, state: TunnelState) -> f32 {
    let target = state_energy(state);
    match app.transition {
        Some(tr) => {
            let p = tr.progress(app.frame_now);
            tr.from + (target - tr.from) * p
        }
        None => target,
    }
}

/// The tunnel shown in the detail pane: the one picked in the list, else the active one, else
/// the first.
pub fn selected(app: &App) -> Option<&TunnelStatus> {
    app.selected
        .as_ref()
        .and_then(|n| app.tunnels.iter().find(|t| &t.name == n))
        .or_else(|| app.tunnels.iter().find(|t| t.state != TunnelState::Disconnected))
        .or_else(|| app.tunnels.first())
}

// ---- Window ----

pub fn view(app: &App, _id: window::Id) -> Element<'_, Message> {
    let main: Element<'_, Message> = match app.page {
        Page::Tunnels => row![
            tunnel_list(app),
            container(Space::new())
                .width(1)
                .height(Fill)
                .style(theme::divider),
            match &app.editor {
                Some(ed) => editor::view(ed),
                None => detail(app),
            },
        ]
        .into(),
        Page::History => history::view(app),
        Page::Routes => routes::view(app),
        Page::DnsLeak => dnsleak::view(app),
        Page::Logs => logs(app),
        Page::Settings => settings(app),
    };
    row![
        sidebar(app),
        container(Space::new())
            .width(1)
            .height(Fill)
            .style(theme::divider),
        main,
    ]
    .height(Fill)
    .into()
}

fn nav_item<'a>(
    i: Icon,
    label: &'a str,
    badge: Option<usize>,
    page: Page,
    app: &App,
) -> Element<'a, Message> {
    let selected = app.page == page;
    let color = if selected { COPPER_LIGHT } else { MUTED };
    let mut r = row![
        icon_badge(i, if selected { COPPER } else { MUTED }, 30.0),
        text(label)
            .size(14)
            .font(if selected { SEMIBOLD } else { MEDIUM })
            .color(color),
        Space::new().width(Fill),
    ]
    .spacing(12)
    .align_y(Alignment::Center);
    if let Some(n) = badge.filter(|n| *n > 0) {
        r = r.push(
            container(text(n.to_string()).size(11).font(BOLD))
                .padding([1, 7])
                .style(theme::count_badge),
        );
    }
    button(r)
        .width(Fill)
        .padding([8, 10])
        .style(theme::nav(selected))
        .on_press(Message::Navigate(page))
        .into()
}

fn sidebar(app: &App) -> Element<'_, Message> {
    let connected = app
        .tunnels
        .iter()
        .filter(|t| t.state != TunnelState::Disconnected)
        .count();
    let brand = row![
        icons::logo(42.0),
        column![
            text("OxiWG").size(19).font(BOLD).color(TEXT),
            text("WIREGUARD CLIENT").size(10).font(SEMIBOLD).color(DIM),
        ]
        .spacing(1),
    ]
    .spacing(12)
    .align_y(Alignment::Center);

    let (dot_color, service_text) = match (&app.service_error, app.mode) {
        (Some(_), _) => (RED, "Service stopped"),
        (None, Some(ServiceMode::Service)) => (GREEN, "System service"),
        (None, Some(ServiceMode::Helper)) => (GREEN, "Service running"),
        (None, None) => (AMBER, "Connecting…"),
    };
    let mut service = column![
        row![
            status_dot(dot_color, 8.0, 1.0),
            text(service_text).size(12).font(MEDIUM).color(MUTED)
        ]
        .spacing(8)
        .align_y(Alignment::Center)
    ]
    .spacing(8);
    if app.service_error.is_some() {
        service = service.push(
            button(text("Start service").size(12).font(SEMIBOLD))
                .width(Fill)
                .padding([6, 10])
                .style(theme::connect)
                .on_press_maybe(app.busy.is_none().then_some(Message::StartService)),
        );
    }

    container(
        column![
            container(brand).padding(Padding::new(6.0).top(14.0).bottom(22.0)),
            nav_item(Icon::ShieldCheck, "Tunnels", Some(connected), Page::Tunnels, app),
            nav_item(Icon::Clock, "History", None, Page::History, app),
            container(section_label("TOOLS")).padding(Padding::new(10.0).top(14.0).bottom(2.0)),
            nav_item(Icon::Route, "Network routes", None, Page::Routes, app),
            nav_item(Icon::Radar, "DNS leak test", None, Page::DnsLeak, app),
            nav_item(Icon::Logs, "Logs", None, Page::Logs, app),
            Space::new().height(Fill),
            container(service).padding(12).width(Fill).style(theme::card),
            nav_item(Icon::Settings, "Settings", None, Page::Settings, app),
        ]
        .spacing(6),
    )
    .width(SIDEBAR_WIDTH)
    .height(Fill)
    .padding(12)
    .style(theme::sidebar)
    .into()
}

fn tunnel_item<'a>(app: &'a App, t: &'a TunnelStatus, is_selected: bool) -> Element<'a, Message> {
    let (c, _) = state_look(t);
    let glow = match t.state {
        TunnelState::Connected => 1.0,
        TunnelState::Connecting | TunnelState::Reconnecting => pulse(app),
        TunnelState::Disconnected => 0.0,
    };
    button(
        row![
            container(status_dot(c, 9.0, glow)).padding(Padding::ZERO.top(5.0)),
            column![
                text(&t.name).size(14).font(SEMIBOLD).color(TEXT),
                text(endpoint(t)).size(11).font(MONO).color(MUTED),
                text(dns_label(t)).size(11).color(DIM),
            ]
            .spacing(3),
        ]
        .spacing(10),
    )
    .width(Fill)
    .padding(12)
    .style(theme::tunnel_item(is_selected))
    .on_press(Message::Select(t.name.clone()))
    .into()
}

fn tunnel_list(app: &App) -> Element<'_, Message> {
    let current = selected(app).map(|t| t.name.as_str());
    let filter = app.search.trim().to_lowercase();
    let mut list = column![].spacing(6);
    let mut shown = 0;
    for t in &app.tunnels {
        let hay = format!("{} {}", t.name, endpoint(t)).to_lowercase();
        if filter.is_empty() || hay.contains(&filter) {
            list = list.push(tunnel_item(app, t, current == Some(t.name.as_str())));
            shown += 1;
        }
    }
    if shown == 0 && !app.tunnels.is_empty() {
        list = list.push(text("No tunnel matches.").size(12).color(DIM));
    }

    let search = container(
        row![
            icon(Icon::Search, 15.0, DIM),
            text_input("Search…", &app.search)
                .on_input(Message::Search)
                .size(13)
                .padding(0)
                .style(|t, s| text_input::Style {
                    background: Color::TRANSPARENT.into(),
                    border: iced::Border::default(),
                    ..theme::search(t, s)
                }),
        ]
        .spacing(8)
        .align_y(Alignment::Center),
    )
    .padding([9, 12])
    .style(theme::field);

    container(
        column![
            row![
                section_label("TUNNELS"),
                Space::new().width(Fill),
                container(
                    text(app.tunnels.len().to_string())
                        .size(11)
                        .font(SEMIBOLD)
                        .color(MUTED)
                )
                .padding([1, 7])
                .style(theme::chip(MUTED)),
            ]
            .align_y(Alignment::Center),
            search,
            scrollable(list).height(Fill).style(theme::scroll),
            button(
                container(
                    row![
                        icon(Icon::Plus, 17.0, Color::WHITE),
                        text("New tunnel").size(14).font(SEMIBOLD)
                    ]
                    .spacing(8)
                    .align_y(Alignment::Center)
                )
                .center_x(Fill)
            )
            .width(Fill)
            .padding([11, 0])
            .style(theme::connect)
            .on_press_maybe(app.service_error.is_none().then_some(Message::NewTunnel)),
            button(
                container(
                    row![
                        icon(Icon::Import, 17.0, TEXT),
                        text("Import .conf").size(14).font(MEDIUM)
                    ]
                    .spacing(8)
                    .align_y(Alignment::Center)
                )
                .center_x(Fill)
            )
            .width(Fill)
            .padding([10, 0])
            .style(theme::ghost)
            .on_press(Message::PickFile),
            container(text("or drop a .conf file on this window").size(11).color(DIM)).center_x(Fill),
        ]
        .spacing(12),
    )
    .width(LIST_WIDTH)
    .height(Fill)
    .padding(Padding::new(16.0).top(22.0))
    .style(theme::list_pane)
    .into()
}

/// Service down, busy, last error: shown above the page content.
pub(crate) fn banners(app: &App) -> Option<Element<'_, Message>> {
    let mut col = column![].spacing(10);
    let mut any = false;
    if let Some(e) = &app.service_error {
        any = true;
        col = col.push(
            container(
                row![
                    icon(Icon::Alert, 18.0, AMBER),
                    column![
                        text("The OxiWG service is not running").size(14).font(SEMIBOLD),
                        text(e.as_str()).size(11).color(MUTED),
                    ]
                    .spacing(2)
                    .width(Fill),
                    button(text("Start service").size(13).font(SEMIBOLD))
                        .padding([7, 14])
                        .style(theme::connect)
                        .on_press_maybe(app.busy.is_none().then_some(Message::StartService)),
                ]
                .spacing(12)
                .align_y(Alignment::Center),
            )
            .padding(14)
            .style(theme::banner(AMBER)),
        );
    }
    if let Some(b) = app.busy {
        any = true;
        col = col.push(
            container(
                row![status_dot(AMBER, 8.0, pulse(app)), text(b).size(13).font(MEDIUM)]
                    .spacing(10)
                    .align_y(Alignment::Center),
            )
            .padding(12)
            .style(theme::banner(AMBER)),
        );
    }
    if let Some(c) = app.crashes.first() {
        any = true;
        let more = match app.crashes.len() {
            1 => String::new(),
            n => format!(" ({} more)", n - 1),
        };
        col = col.push(
            container(
                row![
                    icon(Icon::Alert, 18.0, RED),
                    column![
                        text(format!("OxiWG closed unexpectedly{more}"))
                            .size(14)
                            .font(SEMIBOLD),
                        text(format!("{} · {} · {}", c.program, ago(c.time), c.message))
                            .size(11)
                            .color(MUTED),
                        text("A crash report was saved on this computer; nothing was sent anywhere.")
                            .size(11)
                            .color(DIM),
                    ]
                    .spacing(2)
                    .width(Fill),
                    button(text("Open report").size(13).font(SEMIBOLD))
                        .padding([7, 14])
                        .style(theme::ghost)
                        .on_press(Message::OpenPath(c.path.clone().into())),
                    button(icon(Icon::Close, 14.0, MUTED))
                        .padding(6)
                        .style(theme::icon_button)
                        .on_press(Message::DismissCrashes),
                ]
                .spacing(12)
                .align_y(Alignment::Center),
            )
            .padding(14)
            .style(theme::banner(RED)),
        );
    }
    if let Some(e) = &app.error {
        any = true;
        col = col.push(
            container(
                row![
                    icon(Icon::Alert, 18.0, RED),
                    text(e).size(13).width(Fill),
                    button(icon(Icon::Close, 14.0, MUTED))
                        .padding(6)
                        .style(theme::icon_button)
                        .on_press(Message::DismissError),
                ]
                .spacing(12)
                .align_y(Alignment::Center),
            )
            .padding(12)
            .style(theme::banner(RED)),
        );
    }
    any.then(|| col.into())
}

fn empty_state(app: &App) -> Element<'_, Message> {
    // Not "No tunnels yet": the service just hasn't answered.
    if !app.loaded && app.service_error.is_none() {
        return column![
            icons::logo(110.0),
            text("Waiting for the service…").size(24).font(BOLD),
            text("Your tunnels will show up as soon as it answers.")
                .size(14)
                .color(MUTED),
        ]
        .spacing(14)
        .align_x(Alignment::Center)
        .into();
    }
    let mut col = column![
        icons::logo(110.0),
        text("No tunnels yet").size(24).font(BOLD),
        text("Import a WireGuard .conf file, or drop one on this window.")
            .size(14)
            .color(MUTED),
    ]
    .spacing(14)
    .align_x(Alignment::Center);
    if app.service_error.is_none() {
        col = col.push(
            button(
                row![
                    icon(Icon::Import, 18.0, Color::WHITE),
                    text("Import tunnel").size(15).font(SEMIBOLD)
                ]
                .spacing(8)
                .align_y(Alignment::Center),
            )
            .padding([12, 26])
            .style(theme::connect)
            .on_press(Message::PickFile),
        );
    }
    container(col).center(Fill).into()
}

fn detail(app: &App) -> Element<'_, Message> {
    let mut col = column![].spacing(18).padding(Padding::new(28.0).top(26.0));
    if let Some(b) = banners(app) {
        col = col.push(b);
    }
    let Some(t) = selected(app) else {
        return container(col.push(empty_state(app)))
            .width(Fill)
            .height(Fill)
            .style(theme::detail_pane)
            .into();
    };

    col = col
        .push(hero(app, t))
        .push(action(t))
        .push(stats(app, t))
        .push(path_card(t))
        .push(meta(t))
        .push(addresses(app, t))
        .push(speed(app, t))
        .push(options(app, t))
        .push(danger(t));

    container(scrollable(col).height(Fill).style(theme::scroll))
        .width(Fill)
        .height(Fill)
        .style(theme::detail_pane)
        .into()
}

fn animations_hint(app: &App) -> String {
    use crate::motion::Animations;
    let base = match app.animations {
        Animations::Full => "The status card's background moves all the time while the window has the focus.",
        Animations::Reduced => {
            "The status card moves for a moment when a tunnel connects or disconnects, then stays \
             still. Uses almost no CPU or GPU at rest."
        }
        Animations::None => "Nothing moves; the status card is a plain gradient.",
    };
    if app.system_reduces_motion && app.animations != Animations::None {
        format!("{base} Your system asks apps to reduce motion, so nothing moves.")
    } else {
        base.to_owned()
    }
}

fn hero<'a>(app: &'a App, t: &'a TunnelStatus) -> Element<'a, Message> {
    let (accent, label) = state_look(t);
    let accent = if accent == DIM { COPPER } else { accent };
    let energy = card_energy(app, t.state);
    let dot_glow = match t.state {
        TunnelState::Connected => 0.6 + 0.4 * pulse(app),
        TunnelState::Connecting | TunnelState::Reconnecting => pulse(app),
        TunnelState::Disconnected => 0.0,
    };
    let state_color = if t.state == TunnelState::Disconnected && t.error.is_none() {
        MUTED
    } else {
        accent
    };

    let shield = if t.state == TunnelState::Connected {
        Icon::ShieldCheck
    } else {
        Icon::Shield
    };
    let content = row![
        icon_badge(shield, accent, 68.0),
        column![
            text(&t.name).size(28).font(BOLD).color(TEXT),
            row![
                status_dot(state_color, 9.0, dot_glow),
                text(label).size(14).font(SEMIBOLD).color(state_color),
                text("·").color(DIM),
                text(endpoint(t)).size(13).font(MONO).color(MUTED),
            ]
            .spacing(8)
            .align_y(Alignment::Center),
            container(text(dns_label(t)).size(12).font(MEDIUM))
                .padding([4, 10])
                .style(theme::chip(accent)),
        ]
        .spacing(8),
    ]
    .spacing(20)
    .align_y(Alignment::Center);

    let glow = glow::Glow {
        base: theme::CARD,
        accent,
        accent2: if accent == GREEN {
            theme::BLUE
        } else {
            COPPER_LIGHT
        },
        time: app.anim_time,
        radius: 18.0,
        energy,
    };
    let content = container(content).padding(24).center_y(Fill);
    // With animations off the card is just its own gradient (`theme::hero`), no shader.
    let body: Element<'a, Message> = if app.motion() == crate::motion::Motion::Off {
        content.into()
    } else {
        stack![shader(glow).width(Fill).height(Fill), content].into()
    };
    container(body)
        .height(140)
        .width(Fill)
        .style(theme::hero(accent))
        .into()
}

fn action(t: &TunnelStatus) -> Element<'_, Message> {
    let (label, i, style, msg): (_, _, fn(&iced::Theme, button::Status) -> button::Style, _) = match t.state {
        TunnelState::Disconnected => (
            "Connect",
            Icon::Power,
            theme::connect,
            Message::Connect(t.name.clone()),
        ),
        TunnelState::Connected => ("Disconnect", Icon::Power, theme::disconnect, Message::Disconnect),
        TunnelState::Connecting | TunnelState::Reconnecting => {
            ("Cancel", Icon::Close, theme::disconnect, Message::Disconnect)
        }
    };
    button(
        container(
            row![icon(i, 19.0, Color::WHITE), text(label).size(16).font(SEMIBOLD)]
                .spacing(10)
                .align_y(Alignment::Center),
        )
        .center(Fill),
    )
    .width(Fill)
    .height(54)
    .style(style)
    .on_press(msg)
    .into()
}

fn stat_card<'a>(i: Icon, accent: Color, label: &'a str, value: String, sub: String) -> Element<'a, Message> {
    container(
        column![
            row![
                icon_badge(i, accent, 26.0),
                text(label).size(11).font(SEMIBOLD).color(MUTED)
            ]
            .spacing(10)
            .align_y(Alignment::Center),
            text(value).size(26).font(BOLD).color(TEXT),
            text(sub).size(12).font(MONO).color(DIM),
        ]
        .spacing(10),
    )
    .padding(16)
    .width(Fill)
    .style(theme::card)
    .into()
}

fn stats<'a>(app: &'a App, t: &'a TunnelStatus) -> Element<'a, Message> {
    let (rx, tx) = t.stats.as_ref().map_or((0, 0), |s| {
        s.peers
            .iter()
            .fold((0, 0), |(r, w), p| (r + p.rx_bytes, w + p.tx_bytes))
    });
    let live = t.state != TunnelState::Disconnected;
    let (rx_rate, tx_rate) = if live { app.speeds.last() } else { (0.0, 0.0) };
    let handshake = t.stats.as_ref().and_then(|s| s.last_handshake());
    let dash = || "—".to_string();
    row![
        stat_card(
            Icon::Download,
            GREEN,
            "DOWNLOAD",
            if live { bytes(rx) } else { dash() },
            if live {
                format!("↓ {}", graph::rate(rx_rate))
            } else {
                String::new()
            },
        ),
        stat_card(
            Icon::Upload,
            COPPER,
            "UPLOAD",
            if live { bytes(tx) } else { dash() },
            if live {
                format!("↑ {}", graph::rate(tx_rate))
            } else {
                String::new()
            },
        ),
        stat_card(
            Icon::Activity,
            AMBER,
            "LATENCY",
            match (live, &t.latency) {
                _ if !t.settings.measure_latency => "off".into(),
                (true, Some(l)) => l.rtt_us.map_or("no reply".into(), latency_text),
                (true, None) if handshake.is_none() => "waiting".into(),
                (true, None) => "…".into(),
                (false, _) => dash(),
            },
            match (live, &t.latency) {
                (true, Some(l)) => format!(
                    "to {}{}{}{}",
                    l.target,
                    if l.auto { " · auto" } else { "" },
                    match l.probe {
                        // ICMP is the usual "ping"; say so only when another probe was used.
                        oxiwg_ipc::LatencyProbe::Icmp => String::new(),
                        p if l.rtt_us.is_some() => format!(" · {p}"),
                        _ => String::new(),
                    },
                    if l.loss_pct > 0 && l.rtt_us.is_some() {
                        format!(" · {}% loss", l.loss_pct)
                    } else {
                        String::new()
                    }
                ),
                _ => String::new(),
            },
        ),
    ]
    .spacing(14)
    .into()
}

/// Loss of each section of the way out: the router, the server and the tunnel.
fn path_card(t: &TunnelStatus) -> Option<Element<'_, Message>> {
    let l = t.latency.as_ref().filter(|_| !t.path.is_empty())?;
    // Hosts may answer only some probes. If the tunnel, which goes through both, loses
    // nothing, neither does the way.
    let tunnel_fine = l.loss_pct <= 2;
    let color = |loss: u8| match loss {
        0..=2 => GREEN,
        _ if tunnel_fine => MUTED,
        3..=9 => AMBER,
        _ => RED,
    };
    let section = |label: &'static str, value: String, c: Color, sub: String| {
        column![
            text(label).size(12).color(MUTED),
            text(value).size(18).font(SEMIBOLD).color(c),
            text(sub).size(11).font(MONO).color(DIM),
        ]
        .spacing(4)
        .width(Fill)
    };
    let measured = |label, loss: u8, rtt: Option<u32>, target: &str| {
        let rtt = rtt.map_or("no reply".into(), latency_text);
        section(
            label,
            format!("{loss}% lost"),
            color(loss),
            format!("{rtt} · {target}"),
        )
    };
    let mut sections = row![].spacing(14);
    for h in &t.path {
        let label = match h.hop {
            Hop::Router => "Your router",
            Hop::Server => "VPN server",
        };
        sections = sections.push(match &h.result {
            HopResult::Measured {
                target,
                rtt_us,
                loss_pct,
                ..
            } => measured(label, *loss_pct, *rtt_us, target),
            HopResult::NoAnswer { target } => {
                section(label, "—".into(), DIM, format!("ignores probes · {target}"))
            }
            HopResult::KillSwitch => section(label, "—".into(), DIM, "blocked by the kill switch".into()),
            HopResult::Unknown => section(label, "—".into(), DIM, "address not known".into()),
        });
    }
    sections = sections.push(measured("Through the tunnel", l.loss_pct, l.rtt_us, &l.target));
    let hint = oxiwg_ipc::loss_origin(l, &t.path).map(|o| {
        text(match o {
            LossOrigin::LocalNetwork => "Packets are getting lost in your own network, probably the Wi-Fi.",
            LossOrigin::Internet => {
                "Packets are getting lost between your router and the VPN server: your Internet \
                 connection, or the server's."
            }
            LossOrigin::Server => {
                "The way to the VPN server is fine: packets are getting lost there or beyond."
            }
        })
        .size(12)
        .color(AMBER)
    });
    let skipped = t
        .path
        .iter()
        .any(|h| matches!(h.result, HopResult::Measured { loss_pct: 10.., .. }));
    let hint = hint.or_else(|| {
        (tunnel_fine && skipped).then(|| {
            text("Your traffic isn't losing packets: the router or the server just skips some probes.")
                .size(12)
                .color(MUTED)
        })
    });
    Some(
        container(column![section_label("PACKET LOSS"), sections, hint].spacing(12))
            .padding(18)
            .width(Fill)
            .style(theme::card)
            .into(),
    )
}

fn latency_text(us: u32) -> String {
    if us < 10_000 {
        format!("{:.1} ms", f64::from(us) / 1000.0)
    } else {
        format!("{} ms", us / 1000)
    }
}

fn meta(t: &TunnelStatus) -> Element<'_, Message> {
    let mut parts = Vec::new();
    if let Some(since) = t.connected_since {
        parts.push(format!("Connected {}", ago(since)));
    }
    if let Some(h) = t.stats.as_ref().and_then(|s| s.last_handshake()) {
        parts.push(format!("Handshake {}", ago(h)));
    }
    parts.push(format!("Engine: {}", EngineChoice(t.settings.engine)));
    if let Some(s) = &t.summary {
        parts.push(format!("{} peer{}", s.peers, if s.peers == 1 { "" } else { "s" }));
    }
    row![
        icon(Icon::Clock, 14.0, DIM),
        text(parts.join("  ·  ")).size(12).color(MUTED).width(Fill),
        button(
            row![icon(Icon::Edit, 14.0, TEXT), text("Edit").size(12).font(MEDIUM)]
                .spacing(6)
                .align_y(Alignment::Center)
        )
        .padding([6, 12])
        .style(theme::ghost)
        .on_press(Message::EditTunnel(t.name.clone())),
    ]
    .spacing(8)
    .align_y(Alignment::Center)
    .into()
}

fn value_field<'a>(label: &'a str, value: String) -> Element<'a, Message> {
    column![
        section_label(label),
        container(text(value).size(13).font(MONO).color(TEXT))
            .padding([13, 14])
            .width(Fill)
            .style(theme::field),
    ]
    .spacing(8)
    .width(Fill)
    .into()
}

fn info_row<'a>(label: &'a str, value: String) -> Element<'a, Message> {
    container(
        row![
            text(label).size(13).color(MUTED),
            Space::new().width(Fill),
            text(value)
                .size(13)
                .font(MONO)
                .color(TEXT)
                .align_x(iced::alignment::Horizontal::Right),
        ]
        .spacing(16)
        .align_y(Alignment::Center),
    )
    .padding([8, 16])
    .into()
}

/// Editable latency target: Enter saves it; empty means automatic.
fn latency_field<'a>(app: &'a App, t: &'a TunnelStatus) -> Element<'a, Message> {
    let value = match &app.latency_edit {
        Some((name, v)) if *name == t.name => v.as_str(),
        _ => t.settings.latency_target.as_deref().unwrap_or(""),
    };
    let placeholder = match &t.latency {
        Some(l) if l.auto => format!("Auto: {}", l.target),
        _ => "Auto".to_owned(),
    };
    let name = t.name.clone();
    column![
        section_label("LATENCY TARGET"),
        container(
            row![
                text_input(&placeholder, value)
                    .on_input(move |v| Message::LatencyInput(name.clone(), v))
                    .on_submit(Message::LatencySubmit)
                    .font(MONO)
                    .size(13)
                    .padding(0)
                    .style(|t, s| text_input::Style {
                        background: Color::TRANSPARENT.into(),
                        border: iced::Border::default(),
                        ..theme::search(t, s)
                    }),
                icon(Icon::Edit, 14.0, DIM),
            ]
            .spacing(8)
            .align_y(Alignment::Center),
        )
        .padding([13, 14])
        .width(Fill)
        .style(theme::field),
    ]
    .spacing(8)
    .width(Fill)
    .into()
}

fn addresses<'a>(app: &'a App, t: &'a TunnelStatus) -> Element<'a, Message> {
    let s = t.summary.clone().unwrap_or_default();
    let or_dash = |v: Vec<String>| if v.is_empty() { "—".into() } else { v.join(", ") };
    column![
        row![value_field("ENDPOINT", endpoint(t)), latency_field(app, t)].spacing(14),
        info_row("Address", or_dash(s.addresses)),
        info_row("Allowed IPs", or_dash(s.allowed_ips)),
        t.mtu.map(|m| info_row("MTU", m.to_string())),
    ]
    .spacing(8)
    .into()
}

fn legend<'a>(c: Color, label: String) -> Element<'a, Message> {
    row![
        status_dot(c, 8.0, 0.6),
        text(label).size(12).font(MONO).color(MUTED)
    ]
    .spacing(6)
    .align_y(Alignment::Center)
    .into()
}

fn speed<'a>(app: &'a App, t: &'a TunnelStatus) -> Element<'a, Message> {
    let live = t.state != TunnelState::Disconnected;
    let (rx, tx) = if live { app.speeds.last() } else { (0.0, 0.0) };
    let body: Element<'_, Message> = if live {
        canvas(graph::Graph {
            speeds: &app.speeds,
            cache: &app.graph_cache,
        })
        .width(Fill)
        .height(180)
        .into()
    } else {
        container(text("Connect to see live traffic.").size(13).color(DIM))
            .center_x(Fill)
            .height(90)
            .center_y(90)
            .into()
    };
    let mut header = row![section_label("SPEED"), Space::new().width(Fill)]
        .spacing(16)
        .align_y(Alignment::Center);
    if live {
        header = header
            .push(legend(GREEN, format!("↓ {}", graph::rate(rx))))
            .push(legend(COPPER, format!("↑ {}", graph::rate(tx))));
    }
    container(column![header, body].spacing(10))
        .padding(18)
        .style(theme::card)
        .into()
}

pub(crate) fn option_row<'a>(
    i: Icon,
    title: &'a str,
    description: impl text::IntoFragment<'a>,
    control: Element<'a, Message>,
) -> Element<'a, Message> {
    row![
        icon_badge(i, COPPER, 32.0),
        column![
            text(title).size(14).font(MEDIUM).color(TEXT),
            text(description).size(12).color(MUTED),
        ]
        .spacing(3)
        .width(Fill),
        control,
    ]
    .spacing(14)
    .align_y(Alignment::Center)
    .into()
}

pub(crate) fn switch<'a>(on: bool, f: impl Fn(bool) -> Message + 'a) -> Element<'a, Message> {
    toggler(on).on_toggle(f).size(22).style(theme::switch).into()
}

fn options<'a>(app: &'a App, t: &'a TunnelStatus) -> Element<'a, Message> {
    let s = &t.settings;
    let name = t.name.clone();
    let set = move |f: fn(&mut TunnelSettings, bool)| {
        let (name, s) = (name.clone(), s.clone());
        move |v: bool| {
            let mut s = s.clone();
            f(&mut s, v);
            Message::SetSettings(name.clone(), s)
        }
    };

    let full_tunnel = t
        .summary
        .as_ref()
        .is_some_and(|s| s.allowed_ips.iter().any(|n| n.ends_with("/0")));

    let mut engines: Vec<EngineChoice> = vec![EngineChoice(None)];
    engines.extend(app.engines.iter().map(|e| EngineChoice(Some(*e))));
    let (engine_name, engine_settings) = (t.name.clone(), s.clone());
    let engine = pick_list(engines, Some(EngineChoice(s.engine)), move |c: EngineChoice| {
        Message::SetSettings(
            engine_name.clone(),
            TunnelSettings {
                engine: c.0,
                ..engine_settings.clone()
            },
        )
    })
    .text_size(13)
    .padding([8, 12])
    .style(theme::select);

    let mut col = column![
        row![
            section_label("PROTECTION AND OPTIONS"),
            Space::new().width(Fill),
            if t.state == TunnelState::Disconnected {
                text("")
            } else {
                text("Changes apply right away").size(11).color(DIM)
            },
        ],
        option_row(
            Icon::Shield,
            "Kill switch",
            "Block all traffic outside the tunnel while it is up",
            switch(s.kill_switch, set(|s, v| s.kill_switch = v)),
        ),
        if full_tunnel {
            // A full tunnel always protects DNS (the service forces it), so the switch would
            // do nothing: show it on and locked.
            option_row(
                Icon::Globe,
                "DNS protection",
                "Always on: this tunnel carries all traffic",
                toggler(true).size(22).style(theme::switch).into(),
            )
        } else {
            option_row(
                Icon::Globe,
                "DNS protection",
                "Only the tunnel's DNS servers can be reached",
                switch(s.dns_protection, set(|s, v| s.dns_protection = v)),
            )
        },
        option_row(
            Icon::Lan,
            "Allow local network",
            "Reach printers, NAS and other devices on your LAN",
            switch(s.allow_lan, set(|s, v| s.allow_lan = v)),
        ),
        option_row(
            Icon::Refresh,
            "Reconnect automatically",
            "Bring the tunnel back when the handshake stops",
            switch(s.reconnect, set(|s, v| s.reconnect = v)),
        ),
        option_row(
            Icon::Power,
            "Connect when the service starts",
            "With the system service, this means at boot",
            switch(s.auto_connect, set(|s, v| s.auto_connect = v)),
        ),
        option_row(
            Icon::Activity,
            "Engine",
            "Kernel is fastest; TAP lets IPsec/SSL VPN clients run inside the tunnel",
            engine.into(),
        ),
        option_row(
            Icon::Activity,
            "Measure latency and packet loss",
            if cfg!(feature = "usage-log") {
                "A few small packets every 5 seconds, for this window and the usage log"
            } else {
                "A few small packets every 5 seconds, only while this window is open"
            },
            switch(s.measure_latency, set(|s, v| s.measure_latency = v)),
        ),
    ]
    .spacing(16);

    if s.kill_switch || s.dns_protection || full_tunnel || !s.allowed_interfaces.is_empty() {
        col = col.push(let_through(app, t));
    }
    container(col).padding(20).style(theme::card).into()
}

/// Adapters the kill switch and DNS protection let through (another VPN client's).
fn let_through<'a>(app: &'a App, t: &'a TunnelStatus) -> Element<'a, Message> {
    let s = &t.settings;
    let mut chips = row![].spacing(8).align_y(Alignment::Center);
    for &idx in &s.allowed_interfaces {
        let label = app
            .interfaces
            .iter()
            .find(|i| i.index == idx)
            .map_or_else(|| format!("#{idx}"), |i| Adapter(i.clone()).to_string());
        let mut without = s.clone();
        without.allowed_interfaces.retain(|&i| i != idx);
        chips = chips.push(
            button(
                row![
                    text(label).size(12).font(MEDIUM),
                    icon(Icon::Close, 11.0, COPPER_LIGHT)
                ]
                .spacing(6)
                .align_y(Alignment::Center),
            )
            .padding([5, 10])
            .style(theme::chip_button)
            .on_press(Message::SetSettings(t.name.clone(), without)),
        );
    }
    let choices: Vec<Adapter> = app
        .interfaces
        .iter()
        .filter(|i| {
            !s.allowed_interfaces.contains(&i.index)
                && !matches!(i.name.as_str(), "lo" | "lo0")
                && !i.name.to_ascii_lowercase().starts_with("oxiwg")
        })
        .cloned()
        .map(Adapter)
        .collect();
    if !choices.is_empty() {
        let (name, settings) = (t.name.clone(), s.clone());
        chips = chips.push(
            pick_list(choices, None::<Adapter>, move |a: Adapter| {
                let mut s = settings.clone();
                s.allowed_interfaces.push(a.0.index);
                Message::SetSettings(name.clone(), s)
            })
            .placeholder("Add an adapter…")
            .text_size(12)
            .padding([6, 10])
            .style(theme::select),
        );
    }
    column![
        option_row(
            Icon::Lan,
            "Let through",
            "Adapters that skip the kill switch and keep their own DNS, e.g. another VPN client's",
            Space::new().into(),
        ),
        container(chips.wrap()).padding(Padding::ZERO.left(46.0)),
    ]
    .spacing(10)
    .into()
}

fn danger(t: &TunnelStatus) -> Element<'_, Message> {
    let connected = t.state != TunnelState::Disconnected;
    row![
        column![
            text("Remove tunnel").size(14).font(MEDIUM),
            text(if connected {
                "Disconnect it first."
            } else {
                "Deletes its configuration from this computer."
            })
            .size(12)
            .color(MUTED),
        ]
        .spacing(3)
        .width(Fill),
        button(
            row![
                icon(Icon::Trash, 15.0, if connected { DIM } else { RED }),
                text("Remove").size(13)
            ]
            .spacing(6)
            .align_y(Alignment::Center),
        )
        .padding([8, 14])
        .style(theme::danger_text)
        .on_press_maybe((!connected).then(|| Message::Remove(t.name.clone()))),
    ]
    .spacing(14)
    .align_y(Alignment::Center)
    .padding(Padding::ZERO.bottom(10.0))
    .into()
}

// ---- Logs ----

pub(crate) fn page_header<'a>(title: &'a str, subtitle: &'a str) -> Element<'a, Message> {
    column![
        text(title).size(28).font(BOLD).color(TEXT),
        text(subtitle).size(13).color(MUTED),
    ]
    .spacing(4)
    .into()
}

fn diagnostics_button(app: &App) -> Element<'_, Message> {
    button(
        row![
            icon(Icon::FileText, 16.0, Color::WHITE),
            text(if app.diag_running {
                "Collecting…"
            } else {
                "Save diagnostics report"
            })
            .size(13)
            .font(SEMIBOLD)
        ]
        .spacing(8)
        .align_y(Alignment::Center),
    )
    .padding([9, 16])
    .style(theme::connect)
    .on_press_maybe((app.service_error.is_none() && !app.diag_running).then_some(Message::SaveDiagnostics))
    .into()
}

fn diag_saved(app: &App) -> Option<Element<'_, Message>> {
    app.diag_saved.as_ref().map(|p| {
        container(
            row![
                icon(Icon::ShieldCheck, 16.0, GREEN),
                text(format!("Saved to {}", p.display())).size(12)
            ]
            .spacing(8)
            .align_y(Alignment::Center),
        )
        .padding(10)
        .style(theme::banner(GREEN))
        .into()
    })
}

/// "Open folder", disabled until the folder is known.
pub(crate) fn open_folder_button<'a>(dir: Option<std::path::PathBuf>) -> Element<'a, Message> {
    button(
        row![icon(Icon::Folder, 15.0, TEXT), text("Open folder").size(13)]
            .spacing(6)
            .align_y(Alignment::Center),
    )
    .padding([9, 14])
    .style(theme::ghost)
    .on_press_maybe(dir.map(Message::OpenPath))
    .into()
}

fn logs(app: &App) -> Element<'_, Message> {
    let mut col = column![
        row![
            page_header("Logs", "The service's log, newest at the bottom."),
            Space::new().width(Fill),
            button(
                row![icon(Icon::Refresh, 15.0, TEXT), text("Refresh").size(13)]
                    .spacing(6)
                    .align_y(Alignment::Center)
            )
            .padding([9, 14])
            .style(theme::ghost)
            .on_press(Message::RefreshLog),
            diagnostics_button(app),
        ]
        .spacing(10)
        .align_y(Alignment::Center),
    ]
    .spacing(16)
    .padding(28);
    if let Some(b) = banners(app) {
        col = col.push(b);
    }
    if let Some(s) = diag_saved(app) {
        col = col.push(s);
    }
    let body = if app.log.is_empty() {
        "Nothing yet.".to_owned()
    } else {
        app.log.clone()
    };
    col = col.push(
        container(
            scrollable(
                container(text(body).size(12).font(MONO).color(color_log()))
                    .padding(16)
                    .width(Fill),
            )
            .anchor_bottom()
            .height(Fill)
            .style(theme::scroll),
        )
        .height(Fill)
        .style(theme::log_box),
    );
    container(col)
        .width(Fill)
        .height(Fill)
        .style(theme::detail_pane)
        .into()
}

fn color_log() -> Color {
    Color::from_rgb8(0xc4, 0xc9, 0xd6)
}

// ---- Settings ----

fn settings(app: &App) -> Element<'_, Message> {
    let mut col = column![page_header("Settings", "How OxiWG starts and runs.")]
        .spacing(18)
        .padding(28);
    if let Some(b) = banners(app) {
        col = col.push(b);
    }
    #[cfg(feature = "usage-log")]
    {
        col = col.push(usage::card(app));
    }

    let service_on = app.mode == Some(ServiceMode::Service);
    let mut service = toggler(service_on).size(22).style(theme::switch);
    if app.mode.is_some() && app.busy.is_none() {
        service = service.on_toggle(Message::SetServiceInstalled);
    }
    col = col.push(
        container(
            column![
                section_label("STARTUP"),
                option_row(
                    Icon::Power,
                    "Open OxiWG at login",
                    "Start in the tray when you log in",
                    switch(app.autostart, Message::SetAutostart),
                ),
                option_row(
                    Icon::Shield,
                    "Install as a system service",
                    "Starts at boot and never asks for administrator rights. Without it, OxiWG \
                     starts the service when needed and stops it (disconnecting) when you quit.",
                    service.into(),
                ),
                option_row(
                    Icon::Alert,
                    "Notifications",
                    "Tell you when a tunnel loses its server, is back, or something fails",
                    switch(app.notifications, Message::SetNotifications),
                ),
            ]
            .spacing(16),
        )
        .padding(20)
        .style(theme::card),
    );

    let mut light = column![
        section_label("APPEARANCE"),
        option_row(
            Icon::Activity,
            "Light mode",
            "Draws the window on the CPU instead of the GPU: much less memory (about 25 MB), \
             without the glow effects. Applies the next time OxiWG starts.",
            switch(app.light_renderer, Message::SetLightRenderer),
        ),
    ]
    .spacing(16);
    if app.light_renderer != app.light_now {
        light = light.push(text("Restart OxiWG to apply.").size(13).color(theme::AMBER));
    }
    light = light.push(option_row(
        Icon::Refresh,
        "Animations",
        animations_hint(app),
        pick_list(
            crate::motion::Animations::ALL,
            Some(app.animations),
            Message::SetAnimations,
        )
        .text_size(13)
        .padding([6, 10])
        .style(theme::select)
        .into(),
    ));
    col = col.push(container(light).padding(20).style(theme::card));

    let mut trouble = column![
        section_label("TROUBLESHOOTING"),
        option_row(
            Icon::FileText,
            "Diagnostics report",
            "Service log, adapters, routes, DNS and firewall state in one text file, for bug \
             reports. It holds no keys.",
            diagnostics_button(app),
        ),
        option_row(
            Icon::Folder,
            "Log folder",
            "The service's log and crash reports, on this computer.",
            open_folder_button(app.data_dir.clone()),
        ),
    ]
    .spacing(16);
    if let Some(s) = diag_saved(app) {
        trouble = trouble.push(s);
    }
    col = col.push(container(trouble).padding(20).style(theme::card));

    col = col.push(
        container(
            column![
                section_label("ABOUT"),
                row![
                    icons::logo(48.0),
                    column![
                        text(format!(
                            "OxiWG {}{}",
                            env!("CARGO_PKG_VERSION"),
                            if cfg!(feature = "usage-log") {
                                " · usage-log build"
                            } else {
                                ""
                            }
                        ))
                        .size(16)
                        .font(SEMIBOLD),
                        text("WireGuard client with Kernel, Userspace and TAP engines.")
                            .size(12)
                            .color(MUTED),
                        text("MIT OR Apache-2.0 · Fonts: Inter, JetBrains Mono (SIL OFL 1.1)")
                            .size(11)
                            .color(DIM),
                    ]
                    .spacing(3),
                ]
                .spacing(14)
                .align_y(Alignment::Center),
            ]
            .spacing(14),
        )
        .padding(20)
        .width(Fill)
        .style(theme::card),
    );

    container(scrollable(col).height(Fill).style(theme::scroll))
        .width(Fill)
        .height(Fill)
        .style(theme::detail_pane)
        .into()
}
