//! Line icons, drawn for OxiWG on a 24×24 grid and tinted at draw time.

use std::sync::OnceLock;

use iced::widget::svg::{self, Svg};
use iced::{Color, Length};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Icon {
    Shield,
    ShieldCheck,
    Logs,
    Settings,
    Search,
    Download,
    Upload,
    Clock,
    Import,
    Power,
    Trash,
    Refresh,
    Activity,
    Globe,
    Lan,
    Alert,
    Close,
    FileText,
    Plus,
    Edit,
    Route,
    Radar,
    Folder,
}

const COUNT: usize = 23;

fn path(icon: Icon) -> &'static str {
    match icon {
        Icon::Shield => {
            r#"<path d="M12 2.8 19.5 5.6v5.6c0 4.7-3.1 8.6-7.5 10-4.4-1.4-7.5-5.3-7.5-10V5.6z"/>"#
        }
        Icon::ShieldCheck => {
            r#"<path d="M12 2.8 19.5 5.6v5.6c0 4.7-3.1 8.6-7.5 10-4.4-1.4-7.5-5.3-7.5-10V5.6z"/><path d="m8.8 12 2.3 2.3 4.3-4.6"/>"#
        }
        Icon::Logs => {
            r#"<rect x="3" y="4" width="18" height="16" rx="3"/><path d="m7.5 9.5 3 2.5-3 2.5M12.5 15h4"/>"#
        }
        Icon::Settings => {
            r#"<path d="M4 7h9M17 7h3M4 17h3M11 17h9"/><circle cx="15" cy="7" r="2"/><circle cx="9" cy="17" r="2"/>"#
        }
        Icon::Search => r#"<circle cx="11" cy="11" r="6.5"/><path d="m16 16 4.5 4.5"/>"#,
        Icon::Download => r#"<path d="M12 4v11M7 10.5l5 5 5-5M5 20h14"/>"#,
        Icon::Upload => r#"<path d="M12 16V5M7 9.5l5-5 5 5M5 20h14"/>"#,
        Icon::Clock => r#"<circle cx="12" cy="12" r="8.5"/><path d="M12 7.5V12l3 2"/>"#,
        Icon::Import => {
            r#"<path d="M14 3.5H7a2 2 0 0 0-2 2v13a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2V8.5z"/><path d="M14 3.5v5h5M12 11.5v6M9.5 15l2.5 2.5 2.5-2.5"/>"#
        }
        Icon::Power => r#"<path d="M12 3.5v8"/><path d="M7.2 6.6a7.5 7.5 0 1 0 9.6 0"/>"#,
        Icon::Trash => r#"<path d="M4.5 7h15M9.5 7V4.5h5V7M6.5 7l1 12.5h9l1-12.5M10 11v5M14 11v5"/>"#,
        Icon::Refresh => r#"<path d="M19.5 12a7.5 7.5 0 1 1-2.2-5.3M19.5 4.5v4h-4"/>"#,
        Icon::Activity => r#"<path d="M3.5 12h4l2.5-6 4 12 2.5-6h4"/>"#,
        Icon::Globe => {
            r#"<circle cx="12" cy="12" r="8.5"/><path d="M3.5 12h17M12 3.5c2.4 2.4 3.5 5.2 3.5 8.5s-1.1 6.1-3.5 8.5c-2.4-2.4-3.5-5.2-3.5-8.5S9.6 5.9 12 3.5z"/>"#
        }
        Icon::Lan => {
            r#"<rect x="9" y="3.5" width="6" height="5" rx="1.2"/><rect x="3.5" y="15.5" width="6" height="5" rx="1.2"/><rect x="14.5" y="15.5" width="6" height="5" rx="1.2"/><path d="M12 8.5V12M6.5 15.5V12h11v3.5"/>"#
        }
        Icon::Alert => r#"<path d="M12 4 21 19.5H3z"/><path d="M12 10v4.5M12 17v.2"/>"#,
        Icon::Close => r#"<path d="m6.5 6.5 11 11M17.5 6.5l-11 11"/>"#,
        Icon::Route => {
            r#"<circle cx="6" cy="18" r="2.5"/><circle cx="18" cy="6" r="2.5"/><path d="M8.5 18H15a3 3 0 0 0 0-6H9a3 3 0 0 1 0-6h6.5"/>"#
        }
        Icon::Folder => {
            r#"<path d="M3.5 7.5a2 2 0 0 1 2-2h4l2 2.2h7a2 2 0 0 1 2 2v7.8a2 2 0 0 1-2 2h-13a2 2 0 0 1-2-2z"/>"#
        }
        Icon::Radar => {
            r#"<path d="M20.5 12A8.5 8.5 0 1 1 12 3.5"/><path d="M16.5 12A4.5 4.5 0 1 1 12 7.5"/><path d="M12 12l6.5-6.5"/><circle cx="12" cy="12" r="1.2"/>"#
        }
        Icon::Plus => r#"<path d="M12 5v14M5 12h14"/>"#,
        Icon::Edit => r#"<path d="M4.5 19.5h4l10-10-4-4-10 10zM13 7l4 4"/>"#,
        Icon::FileText => {
            r#"<path d="M14 3.5H7a2 2 0 0 0-2 2v13a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2V8.5z"/><path d="M14 3.5v5h5M8.5 13h7M8.5 16.5h5"/>"#
        }
    }
}

fn handle(icon: Icon) -> svg::Handle {
    static CACHE: OnceLock<Vec<svg::Handle>> = OnceLock::new();
    const ALL: [Icon; COUNT] = [
        Icon::Shield,
        Icon::ShieldCheck,
        Icon::Logs,
        Icon::Settings,
        Icon::Search,
        Icon::Download,
        Icon::Upload,
        Icon::Clock,
        Icon::Import,
        Icon::Power,
        Icon::Trash,
        Icon::Refresh,
        Icon::Activity,
        Icon::Globe,
        Icon::Lan,
        Icon::Alert,
        Icon::Close,
        Icon::FileText,
        Icon::Plus,
        Icon::Edit,
        Icon::Route,
        Icon::Radar,
        Icon::Folder,
    ];
    let cache = CACHE.get_or_init(|| {
        ALL.iter()
            .map(|&i| {
                svg::Handle::from_memory(format!(
                    r#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="white" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round">{}</svg>"#,
                    path(i)
                ).into_bytes())
            })
            .collect()
    });
    let i = ALL.iter().position(|&i| i == icon).unwrap_or(0);
    cache[i].clone()
}

/// The icon at `size` pixels, in `color`.
pub fn icon<'a>(i: Icon, size: f32, color: Color) -> Svg<'a> {
    Svg::new(handle(i))
        .width(Length::Fixed(size))
        .height(Length::Fixed(size))
        .style(move |_, _| svg::Style { color: Some(color) })
}

/// The OxiWG shield logo, in full colour.
pub fn logo<'a>(size: f32) -> Svg<'a> {
    static LOGO: OnceLock<svg::Handle> = OnceLock::new();
    let h = LOGO.get_or_init(|| {
        svg::Handle::from_memory(include_bytes!("../../../../assets/icons/oxiwg.svg").as_slice())
    });
    Svg::new(h.clone())
        .width(Length::Fixed(size))
        .height(Length::Fixed(size))
}
