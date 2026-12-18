//! Usage-log build only: the Settings card that says the usage log is on, with its switch,
//! the verbose mode, "Open folder" and "Export".

use std::fmt;
use std::path::PathBuf;
use std::time::SystemTime;

use iced::widget::{button, column, container, pick_list, row, text};
use iced::{Alignment, Element, Fill};
use oxiwg_ipc::UsageLogInfo;

use super::icons::{Icon, icon};
use super::theme::{self, AMBER, GREEN, MUTED, SEMIBOLD, TEXT};
use super::{bytes, open_folder_button, option_row, section_label, switch};
use crate::{App, Message};

/// Verbose periods offered, in hours.
const HOURS: [u32; 5] = [1, 4, 12, 24, 72];

#[derive(Debug)]
pub struct UsageState {
    /// Last status from the service.
    pub info: Option<UsageLogInfo>,
    /// Verbose period picked.
    pub hours: u32,
    pub exporting: bool,
    /// Last export: where, and how many old files didn't fit.
    pub saved: Option<(PathBuf, u32)>,
}

impl Default for UsageState {
    fn default() -> Self {
        UsageState {
            info: None,
            hours: 4,
            exporting: false,
            saved: None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Hours(u32);

impl fmt::Display for Hours {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0 {
            1 => f.write_str("1 hour"),
            h => write!(f, "{h} hours"),
        }
    }
}

/// Time left, e.g. `3 h 20 min`.
fn left(until: SystemTime) -> String {
    let m = until
        .duration_since(SystemTime::now())
        .map_or(0, |d| d.as_secs() / 60);
    match (m / 60, m % 60) {
        (0, m) => format!("{m} min"),
        (h, 0) => format!("{h} h"),
        (h, m) => format!("{h} h {m} min"),
    }
}

pub fn card(app: &App) -> Element<'_, Message> {
    let state = &app.usage;
    let info = state.info.as_ref();
    let enabled = info.is_some_and(|i| i.enabled);
    let verbose = info.and_then(|i| i.verbose_until);

    let notice = container(
        row![
            icon(Icon::Activity, 18.0, if enabled { AMBER } else { MUTED }),
            column![
                text(if enabled {
                    "Usage log active"
                } else {
                    "Usage log paused"
                })
                .size(14)
                .font(SEMIBOLD),
                text(
                    "This is the usage-log build: connections, reconnects, errors and a summary \
                     of traffic and latency every minute are saved on this computer, without \
                     keys or full public addresses. Nothing is sent anywhere."
                )
                .size(12)
                .color(MUTED),
            ]
            .spacing(3)
            .width(Fill),
        ]
        .spacing(12)
        .align_y(Alignment::Center),
    )
    .padding(12)
    .style(theme::banner(if enabled { AMBER } else { MUTED }));

    let size = info.map_or_else(
        || "Loading…".to_owned(),
        |i| {
            format!(
                "{} in {} files (kept under {}). {}",
                bytes(i.total_bytes),
                i.files,
                bytes(i.cap_bytes),
                i.dir
            )
        },
    );
    let mut record = switch(enabled, Message::SetUsageLog);
    if info.is_none() {
        record = super::toggler(false).size(22).style(theme::switch).into();
    }

    let verbose_text = match verbose {
        Some(until) => format!(
            "Every OxiWG component logs at trace level. Turns itself off in {}.",
            left(until)
        ),
        None => "Logs everything at trace level for a while, to catch a specific problem; \
                 turns itself off when the time is up."
            .to_owned(),
    };
    let hours = pick_list(HOURS.map(Hours).to_vec(), Some(Hours(state.hours)), |h: Hours| {
        Message::VerboseHours(h.0)
    })
    .text_size(13)
    .padding([8, 12])
    .style(theme::select);

    let export = button(
        row![
            icon(Icon::Download, 16.0, iced::Color::WHITE),
            text(if state.exporting {
                "Exporting…"
            } else {
                "Export zip"
            })
            .size(13)
            .font(SEMIBOLD),
        ]
        .spacing(8)
        .align_y(Alignment::Center),
    )
    .padding([9, 16])
    .style(theme::connect)
    .on_press_maybe((app.service_error.is_none() && !state.exporting).then_some(Message::ExportUsage));

    let mut col = column![
        section_label("USAGE LOG"),
        notice,
        option_row(Icon::Logs, "Record usage", size, record),
        option_row(
            Icon::Folder,
            "Usage log folder",
            "Usage events (JSON lines) and a copy of the service log, one file per day.",
            open_folder_button(info.map(|i| PathBuf::from(&i.dir))),
        ),
        option_row(
            Icon::Search,
            "Verbose logging",
            verbose_text,
            row![hours, switch(verbose.is_some(), Message::SetVerbose)]
                .spacing(12)
                .align_y(Alignment::Center)
                .into(),
        ),
        option_row(
            Icon::FileText,
            "Export",
            "One zip on the desktop with the usage log, crash reports, history, the diagnostics \
             report and your tunnels' settings without keys.",
            export.into(),
        ),
    ]
    .spacing(16);
    if let Some((path, omitted)) = &state.saved {
        let note = if *omitted > 0 {
            format!("Saved to {} ({omitted} older files did not fit)", path.display())
        } else {
            format!("Saved to {}", path.display())
        };
        col = col.push(
            container(
                row![
                    icon(Icon::ShieldCheck, 16.0, GREEN),
                    text(note).size(12).color(TEXT).width(Fill),
                    button(text("Show").size(12))
                        .padding([6, 12])
                        .style(theme::ghost)
                        .on_press_maybe(path.parent().map(|p| Message::OpenPath(p.to_path_buf()))),
                ]
                .spacing(8)
                .align_y(Alignment::Center),
            )
            .padding(10)
            .style(theme::banner(GREEN)),
        );
    }
    container(col).padding(20).style(theme::card).into()
}
