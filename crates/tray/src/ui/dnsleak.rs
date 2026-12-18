//! DNS leak test page: where the system's DNS servers are reached (from the service) and,
//! when the user runs it, the online test through bash.ws.

use iced::widget::{Space, button, column, container, row, scrollable, text};
use iced::{Alignment, Color, Element, Fill, FillPortion, Padding};
use oxiwg_dnsleak::{DnsCheck, Level, OnlineResult, ResolverPath, SeenAddress};

use super::icons::{Icon, icon};
use super::section_label;
use super::theme::{self, AMBER, COPPER, DIM, GREEN, MEDIUM, MONO, MUTED, RED, SEMIBOLD, TEXT};
use crate::{App, Message};

/// State of the online half.
#[derive(Debug, Clone, Default)]
pub enum Online {
    #[default]
    NotRun,
    Running,
    Done(OnlineResult),
    Failed(String),
}

fn level_color(l: Level) -> Color {
    match l {
        Level::Pass => GREEN,
        Level::NoTunnel => DIM,
        Level::Warning => AMBER,
        Level::Leak => RED,
    }
}

fn path_chip<'a>(p: ResolverPath) -> Element<'a, Message> {
    let (label, color) = match p {
        ResolverPath::Tunnel => ("Through the tunnel", GREEN),
        ResolverPath::Local => ("Local resolver", MUTED),
        ResolverPath::Blocked => ("Blocked by firewall", MUTED),
        ResolverPath::Allowed => ("Allowed adapter", AMBER),
        ResolverPath::Outside => ("Outside the tunnel", RED),
        ResolverPath::Unreachable => ("No route", DIM),
    };
    container(text(label).size(11).font(MEDIUM))
        .padding([2, 9])
        .style(theme::chip(color))
        .into()
}

fn resolver_row<'a>(
    address: &str,
    interface: Option<&str>,
    path: ResolverPath,
    outside: bool,
) -> Element<'a, Message> {
    let tint = if outside { RED } else { TEXT };
    container(
        row![
            text(address.to_owned())
                .size(13)
                .font(MONO)
                .color(tint)
                .width(FillPortion(5)),
            text(interface.unwrap_or("—").to_owned())
                .size(12)
                .color(MUTED)
                .width(FillPortion(3)),
            container(path_chip(path)).width(FillPortion(4)),
        ]
        .spacing(10)
        .align_y(Alignment::Center),
    )
    .padding([8, 12])
    .width(Fill)
    .into()
}

fn seen_row<'a>(a: &SeenAddress, ok: Option<bool>) -> Element<'a, Message> {
    let mark: Element<'a, Message> = match ok {
        Some(true) => icon(Icon::ShieldCheck, 14.0, GREEN).into(),
        Some(false) => icon(Icon::Alert, 14.0, AMBER).into(),
        None => icon(Icon::Globe, 14.0, DIM).into(),
    };
    container(
        row![
            container(mark).width(22),
            text(a.ip.clone())
                .size(13)
                .font(MONO)
                .color(TEXT)
                .width(FillPortion(4)),
            column![
                text(a.asn.clone().unwrap_or_else(|| "Unknown network".into()))
                    .size(12)
                    .color(TEXT),
                text(a.country.clone().unwrap_or_default()).size(11).color(MUTED),
            ]
            .spacing(1)
            .width(FillPortion(5)),
        ]
        .spacing(10)
        .align_y(Alignment::Center),
    )
    .padding([7, 12])
    .width(Fill)
    .into()
}

fn card<'a>(content: impl Into<Element<'a, Message>>) -> Element<'a, Message> {
    container(content)
        .padding(14)
        .width(Fill)
        .style(theme::card)
        .into()
}

fn verdict_card<'a>(check: Option<&DnsCheck>, online: &Online) -> Element<'a, Message> {
    let Some(check) = check else {
        return card(text("Checking the system's DNS servers…").size(13).color(DIM));
    };
    let result = match online {
        Online::Done(r) => Some(r),
        _ => None,
    };
    let v = oxiwg_dnsleak::verdict(check, result);
    let color = level_color(v.level);
    let badge_icon = match v.level {
        Level::Pass => Icon::ShieldCheck,
        Level::NoTunnel => Icon::Shield,
        Level::Warning | Level::Leak => Icon::Alert,
    };
    let mut findings = column![].spacing(5);
    for f in v.findings {
        findings = findings.push(
            row![
                container(Space::new().width(5).height(5)).style(theme::dot(color, 0.0)),
                text(f).size(13).color(MUTED),
            ]
            .spacing(9)
            .align_y(Alignment::Center),
        );
    }
    let sub = match online {
        Online::NotRun => "Local check only. Run the online test to see which resolvers answer your lookups.",
        Online::Running => "Online test running…",
        Online::Done(_) => "Local check and online test.",
        Online::Failed(_) => "Local check only; the online test failed.",
    };
    container(
        row![
            container(icon(badge_icon, 30.0, color))
                .center(58)
                .style(theme::badge(color, 16.0)),
            column![
                text(v.headline).size(20).font(theme::BOLD).color(TEXT),
                text(sub).size(12).color(DIM),
                findings,
            ]
            .spacing(6),
        ]
        .spacing(18)
        .align_y(Alignment::Center),
    )
    .padding(20)
    .width(Fill)
    .style(theme::hero(color))
    .into()
}

fn local_card<'a>(check: Option<&DnsCheck>) -> Element<'a, Message> {
    let Some(check) = check else {
        return card(Space::new().height(40));
    };
    let mut info = row![].spacing(8);
    let chip = |s: String, c: Color| {
        container(text(s).size(11).font(MEDIUM))
            .padding([2, 9])
            .style(theme::chip(c))
    };
    match &check.tunnel {
        Some(t) => {
            info = info.push(chip(
                format!("{t} · {}", check.tunnel_interface.as_deref().unwrap_or("?")),
                COPPER,
            ));
            if !check.tunnel_dns.is_empty() {
                info = info.push(chip(format!("DNS {}", check.tunnel_dns.join(", ")), COPPER));
            }
            info = info.push(chip(
                if check.dns_protected {
                    "DNS protection on"
                } else {
                    "DNS protection off"
                }
                .into(),
                if check.dns_protected { GREEN } else { MUTED },
            ));
            if check.kill_switch {
                info = info.push(chip("Kill switch on".into(), GREEN));
            }
        }
        None => info = info.push(chip("No tunnel up".into(), MUTED)),
    }
    let outside = check.tunnel.is_some();
    let list = check.resolvers.iter().fold(column![].spacing(2), |c, r| {
        c.push(resolver_row(
            &r.address,
            r.interface.as_deref(),
            r.path,
            outside && r.path == ResolverPath::Outside,
        ))
    });
    let body: Element<'a, Message> = if check.resolvers.is_empty() {
        text("The system reports no DNS servers.")
            .size(13)
            .color(DIM)
            .into()
    } else {
        list.into()
    };
    card(column![info.wrap(), body].spacing(12))
}

fn online_card<'a>(check: Option<&DnsCheck>, online: &Online) -> Element<'a, Message> {
    let explain = "Looks up ten random names under bash.ws through your system's resolver, then asks bash.ws \
                   which DNS servers asked for them, and from which network.";
    let content: Element<'a, Message> = match online {
        Online::NotRun => column![
            text(explain).size(13).color(MUTED),
            text("Nothing is sent until you press Run test.")
                .size(12)
                .color(DIM),
        ]
        .spacing(6)
        .into(),
        Online::Running => text("Looking up the test names and waiting for bash.ws…")
            .size(13)
            .color(MUTED)
            .into(),
        Online::Failed(e) => row![
            icon(Icon::Alert, 15.0, AMBER),
            text(e.clone()).size(13).color(MUTED)
        ]
        .spacing(8)
        .align_y(Alignment::Center)
        .into(),
        Online::Done(r) => {
            let tunnel_dns = check.map(|c| c.tunnel_dns.as_slice()).unwrap_or_default();
            let connected = check.is_some_and(|c| c.tunnel.is_some());
            let mut col = column![section_label("YOUR PUBLIC ADDRESS")].spacing(4);
            for a in &r.public {
                col = col.push(seen_row(a, None));
            }
            col = col
                .push(Space::new().height(6))
                .push(section_label(if r.resolvers.len() == 1 {
                    "1 RESOLVER SEEN"
                } else {
                    "RESOLVERS SEEN"
                }));
            for a in &r.resolvers {
                let ok = connected.then(|| oxiwg_dnsleak::on_tunnel_network(tunnel_dns, r, a));
                col = col.push(seen_row(a, ok));
            }
            if r.resolvers.is_empty() {
                col = col.push(text("No lookup reached bash.ws.").size(13).color(DIM));
            }
            col.into()
        }
    };
    card(content)
}

pub fn view(app: &App) -> Element<'_, Message> {
    let running = matches!(app.dns_online, Online::Running);
    let header = row![
        column![
            text("DNS leak test").size(28).font(theme::BOLD).color(TEXT),
            text("Where your DNS queries go while the tunnel is up")
                .size(13)
                .color(MUTED),
        ]
        .spacing(4),
        Space::new().width(Fill),
        button(
            container(
                row![
                    icon(if running { Icon::Refresh } else { Icon::Search }, 15.0, TEXT),
                    text(if running { "Testing…" } else { "Run test" })
                        .size(13)
                        .font(SEMIBOLD),
                ]
                .spacing(7)
                .align_y(Alignment::Center)
            )
            .center_x(Fill)
        )
        .width(130)
        .padding([10, 14])
        .style(theme::connect)
        .on_press_maybe((!running && app.service_error.is_none()).then_some(Message::RunDnsLeakTest)),
    ]
    .align_y(Alignment::Center);

    let check = app.dns_check.as_ref();
    let mut col = column![header].spacing(16).padding(Padding::new(28.0).top(26.0));
    if let Some(b) = super::banners(app) {
        col = col.push(b);
    }
    col = col
        .push(verdict_card(check, &app.dns_online))
        .push(section_label("SYSTEM DNS SERVERS"))
        .push(local_card(check))
        .push(section_label("SEEN BY THE TEST SERVER"))
        .push(online_card(check, &app.dns_online))
        .push(
            text("The online test uses bash.ws, the service behind the dnsleaktest.sh script.")
                .size(11)
                .color(DIM),
        );
    container(scrollable(col).height(Fill).style(theme::scroll))
        .width(Fill)
        .height(Fill)
        .style(theme::detail_pane)
        .into()
}
