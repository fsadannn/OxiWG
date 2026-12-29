//! History page: past connections, newest first.

use std::time::SystemTime;

use iced::widget::{Space, button, column, container, row, scrollable, text};
use iced::{Alignment, Color, Element, Fill, Padding};
use oxiwg_ipc::{HistoryEntry, Outcome};

use super::icons::{Icon, icon};
use super::theme::{self, AMBER, COPPER, DIM, GREEN, MEDIUM, MONO, MUTED, RED, SEMIBOLD, TEXT};
use super::{bytes, duration};
use crate::{App, Message};

fn outcome(o: &Outcome) -> (Color, String) {
    match o {
        Outcome::Disconnected => (GREEN, "Disconnected".into()),
        Outcome::Replaced => (COPPER, "Switched tunnel".into()),
        Outcome::Removed => (MUTED, "Removed".into()),
        Outcome::ServiceStopped => (AMBER, "Service stopped".into()),
        Outcome::SettingsChanged => (COPPER, "Engine changed".into()),
        Outcome::Interrupted => (AMBER, "Interrupted".into()),
        Outcome::Failed { .. } => (RED, "Failed".into()),
    }
}

/// "3m ago", "2h ago", "yesterday", "5 days ago".
fn when(t: SystemTime) -> String {
    let Ok(d) = SystemTime::now().duration_since(t) else {
        return "just now".into();
    };
    let s = d.as_secs();
    match s {
        0..60 => "just now".into(),
        60..3600 => format!("{}m ago", s / 60),
        3600..86_400 => format!("{}h ago", s / 3600),
        86_400..172_800 => "yesterday".into(),
        _ => format!("{} days ago", s / 86_400),
    }
}

fn entry(e: &HistoryEntry) -> Element<'_, Message> {
    let (color, label) = outcome(&e.outcome);
    let failed = matches!(e.outcome, Outcome::Failed { .. });
    let lasted = e.ended.duration_since(e.started).unwrap_or_default();
    let mut details = vec![when(e.started)];
    if !failed {
        details.push(format!("lasted {}", duration(lasted)));
    }
    if let Outcome::Failed { error } = &e.outcome {
        details.push(error.clone());
    }
    if let Some(engine) = e.engine {
        details.push(engine.to_string());
    }
    if e.reconnects > 0 {
        details.push(format!(
            "{} reconnect{}",
            e.reconnects,
            if e.reconnects == 1 { "" } else { "s" }
        ));
    }

    let mut right = column![].spacing(4).align_x(Alignment::End);
    if !failed {
        right = right
            .push(
                row![
                    icon(Icon::Download, 13.0, GREEN),
                    text(bytes(e.rx_bytes)).size(13).font(MONO).color(TEXT)
                ]
                .spacing(6)
                .align_y(Alignment::Center),
            )
            .push(
                row![
                    icon(Icon::Upload, 13.0, COPPER),
                    text(bytes(e.tx_bytes)).size(13).font(MONO).color(TEXT)
                ]
                .spacing(6)
                .align_y(Alignment::Center),
            );
    }

    container(
        row![
            container(icon(if failed { Icon::Alert } else { Icon::Clock }, 18.0, color))
                .width(38)
                .height(38)
                .center(38)
                .style(theme::badge(color, 11.0)),
            column![
                row![
                    text(&e.tunnel).size(15).font(SEMIBOLD).color(TEXT),
                    container(text(label).size(11).font(MEDIUM))
                        .padding([2, 9])
                        .style(theme::chip(color)),
                ]
                .spacing(10)
                .align_y(Alignment::Center),
                text(details.join("  ·  ")).size(12).color(MUTED),
            ]
            .spacing(5)
            .width(Fill),
            right,
        ]
        .spacing(14)
        .align_y(Alignment::Center),
    )
    .padding(14)
    .width(Fill)
    .style(theme::card)
    .into()
}

pub fn view(app: &App) -> Element<'_, Message> {
    let total: (u64, u64) = app
        .history
        .iter()
        .fold((0, 0), |(r, t), e| (r + e.rx_bytes, t + e.tx_bytes));
    let header = row![
        column![
            text("History").size(28).font(theme::BOLD).color(TEXT),
            text(format!(
                "{} connections · ↓ {} · ↑ {}",
                app.history.len(),
                bytes(total.0),
                bytes(total.1)
            ))
            .size(13)
            .color(MUTED),
        ]
        .spacing(4),
        Space::new().width(Fill),
        button(
            row![icon(Icon::Trash, 15.0, TEXT), text("Clear").size(13)]
                .spacing(6)
                .align_y(Alignment::Center)
        )
        .padding([9, 14])
        .style(theme::ghost)
        .on_press_maybe((!app.history.is_empty()).then_some(Message::ClearHistory)),
    ]
    .align_y(Alignment::Center);

    let mut col = column![header].spacing(16).padding(Padding::new(28.0).top(26.0));
    if let Some(b) = super::banners(app) {
        col = col.push(b);
    }
    if app.history.is_empty() {
        col = col.push(
            container(
                column![
                    icon(Icon::Clock, 48.0, DIM),
                    text("No connections yet").size(18).font(SEMIBOLD),
                    text("Every connection and failed attempt shows up here.")
                        .size(13)
                        .color(MUTED),
                ]
                .spacing(10)
                .align_x(Alignment::Center),
            )
            .center(Fill),
        );
    } else {
        let list = app
            .history
            .iter()
            .fold(column![].spacing(10), |c, e| c.push(entry(e)));
        col = col.push(scrollable(list).height(Fill).style(theme::scroll));
    }
    container(col)
        .width(Fill)
        .height(Fill)
        .style(theme::detail_pane)
        .into()
}
