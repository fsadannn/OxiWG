//! Network routes page: the system's routing table, with the tunnel's routes highlighted.

use iced::widget::{Space, button, column, container, row, scrollable, text, text_input, toggler};
use iced::{Alignment, Color, Element, Fill, FillPortion, Padding};
use oxiwg_platform::RouteEntry;

use super::icons::{Icon, icon};
use super::section_label;
use super::theme::{self, COPPER, COPPER_LIGHT, DIM, MEDIUM, MONO, MUTED, SEMIBOLD, TEXT};
use crate::{App, Message};

/// The tunnel adapter's name on each system ("oxiwg0", "OxiWG"; macOS uses a `utun`).
fn is_tunnel(r: &RouteEntry) -> bool {
    r.interface.to_ascii_lowercase().starts_with("oxiwg")
}

fn is_default(r: &RouteEntry) -> bool {
    matches!(
        r.destination.as_str(),
        "0.0.0.0/0" | "::/0" | "0.0.0.0/1" | "128.0.0.0/1" | "::/1" | "8000::/1"
    )
}

fn cell<'a>(s: String, portion: u16, color: Color) -> Element<'a, Message> {
    text(s)
        .size(12)
        .font(MONO)
        .color(color)
        .width(FillPortion(portion))
        .into()
}

fn header_cell<'a>(s: &'a str, portion: u16) -> Element<'a, Message> {
    text(s)
        .size(11)
        .font(SEMIBOLD)
        .color(DIM)
        .width(FillPortion(portion))
        .into()
}

fn route_row<'a>(r: &RouteEntry, show_table: bool) -> Element<'a, Message> {
    let tunnel = is_tunnel(r);
    let color = if tunnel { COPPER_LIGHT } else { TEXT };
    let mut dest = row![text(r.destination.clone()).size(12).font(MONO).color(color)]
        .spacing(8)
        .align_y(Alignment::Center);
    if is_default(r) {
        dest = dest.push(
            container(text("default").size(10).font(MEDIUM))
                .padding([1, 7])
                .style(theme::chip(if tunnel { COPPER } else { MUTED })),
        );
    }
    let mut cols = row![
        container(if tunnel {
            icon(Icon::ShieldCheck, 13.0, COPPER)
        } else {
            icon(Icon::Route, 13.0, DIM)
        })
        .width(22),
        container(dest).width(FillPortion(4)),
        cell(
            r.gateway.clone().unwrap_or_else(|| "on-link".into()),
            3,
            if r.gateway.is_some() { TEXT } else { DIM }
        ),
        cell(r.interface.clone(), 2, color),
        cell(r.metric.map_or("—".into(), |m| m.to_string()), 1, MUTED),
    ]
    .spacing(10)
    .align_y(Alignment::Center);
    if show_table {
        cols = cols.push(cell(r.table.clone().unwrap_or_default(), 1, MUTED));
    }
    container(cols)
        .padding([7, 12])
        .width(Fill)
        .style(move |t| {
            if tunnel {
                theme::banner(COPPER)(t)
            } else {
                iced::widget::container::Style::default()
            }
        })
        .into()
}

pub fn view(app: &App) -> Element<'_, Message> {
    let filter = app.routes_filter.trim().to_lowercase();
    let shown: Vec<&RouteEntry> = app
        .routes
        .iter()
        .filter(|r| !app.routes_tunnel_only || is_tunnel(r))
        .filter(|r| {
            filter.is_empty()
                || format!(
                    "{} {} {}",
                    r.destination,
                    r.gateway.as_deref().unwrap_or(""),
                    r.interface
                )
                .to_lowercase()
                .contains(&filter)
        })
        .collect();
    let tunnel_count = app.routes.iter().filter(|r| is_tunnel(r)).count();
    let show_table = app.routes.iter().any(|r| r.table.is_some());

    let header = row![
        column![
            text("Network routes").size(28).font(theme::BOLD).color(TEXT),
            text(format!(
                "{} routes · {} through the tunnel",
                app.routes.len(),
                tunnel_count
            ))
            .size(13)
            .color(MUTED),
        ]
        .spacing(4),
        Space::new().width(Fill),
        button(
            row![icon(Icon::Refresh, 15.0, TEXT), text("Refresh").size(13)]
                .spacing(6)
                .align_y(Alignment::Center)
        )
        .padding([9, 14])
        .style(theme::ghost)
        .on_press(Message::RefreshRoutes),
    ]
    .align_y(Alignment::Center);

    let tools = row![
        container(
            row![
                icon(Icon::Search, 15.0, DIM),
                text_input("Filter by address or interface…", &app.routes_filter)
                    .on_input(Message::RoutesFilter)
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
        .width(Fill)
        .style(theme::field),
        row![
            text("Only the tunnel's").size(13).color(MUTED),
            toggler(app.routes_tunnel_only)
                .on_toggle(Message::RoutesTunnelOnly)
                .size(20)
                .style(theme::switch),
        ]
        .spacing(10)
        .align_y(Alignment::Center),
    ]
    .spacing(16)
    .align_y(Alignment::Center);

    let mut head = row![
        Space::new().width(22),
        header_cell("DESTINATION", 4),
        header_cell("GATEWAY", 3),
        header_cell("INTERFACE", 2),
        header_cell("METRIC", 1),
    ]
    .spacing(10);
    if show_table {
        head = head.push(header_cell("TABLE", 1));
    }

    let list = shown
        .iter()
        .fold(column![].spacing(2), |c, r| c.push(route_row(r, show_table)));
    let body: Element<'_, Message> = if shown.is_empty() {
        container(
            text(if app.routes.is_empty() {
                "Loading…"
            } else {
                "No route matches."
            })
            .size(13)
            .color(DIM),
        )
        .center_x(Fill)
        .padding(30)
        .into()
    } else {
        scrollable(list).height(Fill).style(theme::scroll).into()
    };

    let table = container(
        column![
            container(head).padding(Padding::from([4, 12])),
            container(Space::new())
                .height(1)
                .width(Fill)
                .style(theme::divider),
            body,
        ]
        .spacing(8),
    )
    .padding(14)
    .height(Fill)
    .style(theme::card);

    let mut col = column![header, tools]
        .spacing(16)
        .padding(Padding::new(28.0).top(26.0));
    if let Some(b) = super::banners(app) {
        col = col.push(b);
    }
    col = col.push(section_label("ROUTING TABLE")).push(table);
    container(col)
        .width(Fill)
        .height(Fill)
        .style(theme::detail_pane)
        .into()
}
