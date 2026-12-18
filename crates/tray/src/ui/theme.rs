//! OxiWG's dark theme: colours, fonts and the styles of every widget the window uses.

use iced::border::Radius;
use iced::widget::{button, container, pick_list, scrollable, text_input, toggler};
use iced::{Background, Border, Color, Font, Gradient, Shadow, Theme, Vector, color, font, gradient};

// Surfaces, darkest first.
pub const BG: Color = color!(0x111216);
pub const SIDEBAR: Color = color!(0x17181d);
pub const LIST: Color = color!(0x14151a);
pub const CARD: Color = color!(0x1c1e24);
pub const CARD_HI: Color = color!(0x23262e);
pub const FIELD: Color = color!(0x191b21);
pub const LINE: Color = color!(0x2a2d36);

// Text.
pub const TEXT: Color = color!(0xeceef3);
pub const MUTED: Color = color!(0x9096a6);
pub const DIM: Color = color!(0x60667a);

// Accents.
pub const COPPER: Color = color!(0xd9783f);
pub const COPPER_LIGHT: Color = color!(0xf0a06a);
pub const GREEN: Color = color!(0x3dd68c);
pub const AMBER: Color = color!(0xf0b145);
pub const RED: Color = color!(0xf06b6b);
pub const BLUE: Color = color!(0x7c8cff);

pub const INTER: Font = Font::with_name("Inter");
pub const MONO: Font = Font::with_name("JetBrains Mono");

pub const fn weight(w: font::Weight) -> Font {
    Font { weight: w, ..INTER }
}
pub const MEDIUM: Font = weight(font::Weight::Medium);
pub const SEMIBOLD: Font = weight(font::Weight::Semibold);
pub const BOLD: Font = weight(font::Weight::Bold);

/// Fonts bundled in the binary (SIL Open Font License, see `assets/fonts`).
pub const FONTS: [&[u8]; 5] = [
    include_bytes!("../../../../assets/fonts/Inter-Regular.ttf"),
    include_bytes!("../../../../assets/fonts/Inter-Medium.ttf"),
    include_bytes!("../../../../assets/fonts/Inter-SemiBold.ttf"),
    include_bytes!("../../../../assets/fonts/Inter-Bold.ttf"),
    include_bytes!("../../../../assets/fonts/JetBrainsMono-Regular.ttf"),
];

pub fn theme() -> Theme {
    Theme::custom(
        "OxiWG",
        iced::theme::Palette {
            background: BG,
            text: TEXT,
            primary: COPPER,
            success: GREEN,
            warning: AMBER,
            danger: RED,
        },
    )
}

pub fn alpha(c: Color, a: f32) -> Color {
    Color { a, ..c }
}

fn mix(a: Color, b: Color, t: f32) -> Color {
    Color {
        r: a.r + (b.r - a.r) * t,
        g: a.g + (b.g - a.g) * t,
        b: a.b + (b.b - a.b) * t,
        a: a.a + (b.a - a.a) * t,
    }
}

fn vertical(top: Color, bottom: Color) -> Background {
    Background::Gradient(Gradient::Linear(
        gradient::Linear::new(std::f32::consts::PI)
            .add_stop(0.0, top)
            .add_stop(1.0, bottom),
    ))
}

fn diagonal(a: Color, b: Color) -> Background {
    Background::Gradient(Gradient::Linear(
        gradient::Linear::new(2.2).add_stop(0.0, a).add_stop(1.0, b),
    ))
}

fn soft_shadow(alpha_: f32, blur: f32) -> Shadow {
    Shadow {
        color: Color::from_rgba(0.0, 0.0, 0.0, alpha_),
        offset: Vector::new(0.0, 4.0),
        blur_radius: blur,
    }
}

// ---- Containers ----

pub fn sidebar(_: &Theme) -> container::Style {
    container::Style {
        background: Some(vertical(color!(0x1a1b21), SIDEBAR)),
        border: Border {
            color: LINE,
            width: 0.0,
            radius: 0.0.into(),
        },
        ..Default::default()
    }
}

pub fn list_pane(_: &Theme) -> container::Style {
    container::Style {
        background: Some(LIST.into()),
        ..Default::default()
    }
}

pub fn detail_pane(_: &Theme) -> container::Style {
    container::Style {
        background: Some(vertical(color!(0x15161b), BG)),
        ..Default::default()
    }
}

/// Vertical hairline between panes.
pub fn divider(_: &Theme) -> container::Style {
    container::Style {
        background: Some(LINE.into()),
        ..Default::default()
    }
}

pub fn card(_: &Theme) -> container::Style {
    container::Style {
        background: Some(vertical(CARD_HI, CARD)),
        border: Border {
            color: alpha(Color::WHITE, 0.06),
            width: 1.0,
            radius: 14.0.into(),
        },
        shadow: soft_shadow(0.35, 18.0),
        ..Default::default()
    }
}

/// Read-only value box (endpoint, address).
pub fn field(_: &Theme) -> container::Style {
    container::Style {
        background: Some(FIELD.into()),
        border: Border {
            color: LINE,
            width: 1.0,
            radius: 10.0.into(),
        },
        ..Default::default()
    }
}

/// The big status card at the top of a tunnel. The shader draws over it when the GPU
/// renderer is in use; this gradient is what the software renderer shows.
pub fn hero(accent: Color) -> impl Fn(&Theme) -> container::Style {
    move |_| container::Style {
        background: Some(diagonal(mix(CARD, accent, 0.22), mix(BG, accent, 0.05))),
        border: Border {
            color: alpha(accent, 0.45),
            width: 1.0,
            radius: 18.0.into(),
        },
        shadow: Shadow {
            color: alpha(accent, 0.18),
            offset: Vector::new(0.0, 6.0),
            blur_radius: 28.0,
        },
        ..Default::default()
    }
}

/// Rounded square behind an icon, tinted with `accent`.
pub fn badge(accent: Color, radius: f32) -> impl Fn(&Theme) -> container::Style {
    move |_| container::Style {
        background: Some(diagonal(alpha(accent, 0.28), alpha(accent, 0.10))),
        border: Border {
            color: alpha(accent, 0.55),
            width: 1.0,
            radius: radius.into(),
        },
        ..Default::default()
    }
}

/// Small pill, e.g. "DNS: 1.1.1.1".
pub fn chip(accent: Color) -> impl Fn(&Theme) -> container::Style {
    move |_| container::Style {
        background: Some(alpha(accent, 0.12).into()),
        border: Border {
            color: alpha(accent, 0.30),
            width: 1.0,
            radius: 999.0.into(),
        },
        text_color: Some(mix(accent, TEXT, 0.35)),
        ..Default::default()
    }
}

pub fn count_badge(_: &Theme) -> container::Style {
    container::Style {
        background: Some(GREEN.into()),
        border: Border {
            radius: 999.0.into(),
            ..Default::default()
        },
        text_color: Some(color!(0x0b1f15)),
        ..Default::default()
    }
}

pub fn banner(accent: Color) -> impl Fn(&Theme) -> container::Style {
    move |_| container::Style {
        background: Some(alpha(accent, 0.12).into()),
        border: Border {
            color: alpha(accent, 0.45),
            width: 1.0,
            radius: 12.0.into(),
        },
        text_color: Some(mix(accent, TEXT, 0.45)),
        ..Default::default()
    }
}

/// Status dot with a halo.
pub fn dot(c: Color, glow: f32) -> impl Fn(&Theme) -> container::Style {
    move |_| container::Style {
        background: Some(c.into()),
        border: Border {
            color: alpha(c, 0.35),
            width: 2.0,
            radius: 999.0.into(),
        },
        shadow: Shadow {
            color: alpha(c, 0.6 * glow),
            offset: Vector::ZERO,
            blur_radius: 10.0 * glow,
        },
        ..Default::default()
    }
}

pub fn log_box(_: &Theme) -> container::Style {
    container::Style {
        background: Some(color!(0x0d0e11).into()),
        border: Border {
            color: LINE,
            width: 1.0,
            radius: 12.0.into(),
        },
        ..Default::default()
    }
}

// ---- Buttons ----

/// Sidebar entry; `selected` gets the copper highlight.
pub fn nav(selected: bool) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |_, status| {
        let hovered = matches!(status, button::Status::Hovered | button::Status::Pressed);
        let background = if selected {
            Some(diagonal(alpha(COPPER, 0.26), alpha(COPPER, 0.08)))
        } else if hovered {
            Some(alpha(Color::WHITE, 0.04).into())
        } else {
            None
        };
        button::Style {
            background,
            text_color: if selected { COPPER_LIGHT } else { MUTED },
            border: Border {
                color: if selected {
                    alpha(COPPER, 0.35)
                } else {
                    Color::TRANSPARENT
                },
                width: 1.0,
                radius: 10.0.into(),
            },
            ..Default::default()
        }
    }
}

/// Tunnel entry in the list.
pub fn tunnel_item(selected: bool) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |_, status| {
        let hovered = matches!(status, button::Status::Hovered | button::Status::Pressed);
        let background = if selected {
            Some(diagonal(alpha(COPPER, 0.20), alpha(COPPER, 0.05)))
        } else if hovered {
            Some(alpha(Color::WHITE, 0.035).into())
        } else {
            None
        };
        button::Style {
            background,
            text_color: TEXT,
            border: Border {
                color: if selected {
                    alpha(COPPER, 0.40)
                } else {
                    Color::TRANSPARENT
                },
                width: 1.0,
                radius: 12.0.into(),
            },
            ..Default::default()
        }
    }
}

/// Filled call to action (Connect, Import): copper gradient with a glow.
pub fn primary(accent: Color, accent_light: Color) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |_, status| {
        let (top, bottom, glow) = match status {
            button::Status::Hovered => (mix(accent_light, Color::WHITE, 0.10), accent, 0.45),
            button::Status::Pressed => (accent, mix(accent, Color::BLACK, 0.15), 0.25),
            button::Status::Disabled => (alpha(accent, 0.35), alpha(accent, 0.25), 0.0),
            button::Status::Active => (accent_light, accent, 0.32),
        };
        button::Style {
            background: Some(vertical(top, bottom)),
            text_color: if status == button::Status::Disabled {
                alpha(Color::WHITE, 0.5)
            } else {
                Color::WHITE
            },
            border: Border {
                color: alpha(Color::WHITE, 0.14),
                width: 1.0,
                radius: 12.0.into(),
            },
            shadow: Shadow {
                color: alpha(accent, glow),
                offset: Vector::new(0.0, 6.0),
                blur_radius: 22.0,
            },
            snap: true,
        }
    }
}

pub fn connect(theme: &Theme, status: button::Status) -> button::Style {
    primary(COPPER, COPPER_LIGHT)(theme, status)
}

pub fn disconnect(theme: &Theme, status: button::Status) -> button::Style {
    primary(color!(0xe25555), color!(0xf58a7e))(theme, status)
}

/// Outlined, quiet button (Import from the list, Refresh).
pub fn ghost(_: &Theme, status: button::Status) -> button::Style {
    let hovered = matches!(status, button::Status::Hovered | button::Status::Pressed);
    button::Style {
        background: Some(if hovered { CARD_HI } else { CARD }.into()),
        text_color: if status == button::Status::Disabled {
            DIM
        } else {
            TEXT
        },
        border: Border {
            color: if hovered { alpha(COPPER, 0.5) } else { LINE },
            width: 1.0,
            radius: 12.0.into(),
        },
        ..Default::default()
    }
}

/// Text-only red button (Remove).
pub fn danger_text(_: &Theme, status: button::Status) -> button::Style {
    let hovered = matches!(status, button::Status::Hovered | button::Status::Pressed);
    button::Style {
        background: hovered.then(|| alpha(RED, 0.10).into()),
        text_color: if status == button::Status::Disabled {
            DIM
        } else {
            RED
        },
        border: Border {
            color: match status {
                button::Status::Disabled => LINE,
                _ if hovered => alpha(RED, 0.4),
                _ => alpha(RED, 0.2),
            },
            width: 1.0,
            radius: 10.0.into(),
        },
        ..Default::default()
    }
}

/// Removable adapter chip.
pub fn chip_button(_: &Theme, status: button::Status) -> button::Style {
    let hovered = matches!(status, button::Status::Hovered | button::Status::Pressed);
    button::Style {
        background: Some(alpha(COPPER, if hovered { 0.22 } else { 0.12 }).into()),
        text_color: COPPER_LIGHT,
        border: Border {
            color: alpha(COPPER, 0.4),
            width: 1.0,
            radius: 999.0.into(),
        },
        ..Default::default()
    }
}

pub fn icon_button(_: &Theme, status: button::Status) -> button::Style {
    let hovered = matches!(status, button::Status::Hovered | button::Status::Pressed);
    button::Style {
        background: hovered.then(|| alpha(Color::WHITE, 0.06).into()),
        text_color: MUTED,
        border: Border {
            radius: 8.0.into(),
            ..Default::default()
        },
        ..Default::default()
    }
}

// ---- Inputs ----

pub fn search(_: &Theme, status: text_input::Status) -> text_input::Style {
    let focused = matches!(status, text_input::Status::Focused { .. });
    text_input::Style {
        background: FIELD.into(),
        border: Border {
            color: if focused { alpha(COPPER, 0.7) } else { LINE },
            width: 1.0,
            radius: 10.0.into(),
        },
        icon: DIM,
        placeholder: DIM,
        value: TEXT,
        selection: alpha(COPPER, 0.4),
    }
}

pub fn switch(_: &Theme, status: toggler::Status) -> toggler::Style {
    let (on, hovered, locked) = match status {
        toggler::Status::Active { is_toggled } => (is_toggled, false, false),
        toggler::Status::Hovered { is_toggled } => (is_toggled, true, false),
        toggler::Status::Disabled { is_toggled } => (is_toggled, false, true),
    };
    toggler::Style {
        background: if on && locked {
            // Forced on (e.g. DNS protection in a full tunnel): visibly not clickable.
            Background::Color(alpha(COPPER, 0.45))
        } else if on {
            vertical(COPPER_LIGHT, COPPER)
        } else {
            Background::Color(if hovered {
                color!(0x343844)
            } else {
                color!(0x2b2e37)
            })
        },
        background_border_width: 1.0,
        background_border_color: if on { alpha(COPPER_LIGHT, 0.6) } else { LINE },
        foreground: Background::Color(if on { Color::WHITE } else { color!(0xb9bdc9) }),
        foreground_border_width: 0.0,
        foreground_border_color: Color::TRANSPARENT,
        text_color: Some(TEXT),
        border_radius: None,
        padding_ratio: 0.12,
    }
}

pub fn select(_: &Theme, status: pick_list::Status) -> pick_list::Style {
    let hovered = matches!(
        status,
        pick_list::Status::Hovered | pick_list::Status::Opened { .. }
    );
    pick_list::Style {
        text_color: TEXT,
        placeholder_color: DIM,
        handle_color: MUTED,
        background: FIELD.into(),
        border: Border {
            color: if hovered { alpha(COPPER, 0.6) } else { LINE },
            width: 1.0,
            radius: 10.0.into(),
        },
    }
}

pub fn scroll(theme: &Theme, status: scrollable::Status) -> scrollable::Style {
    let mut s = scrollable::default(theme, status);
    for rail in [&mut s.vertical_rail, &mut s.horizontal_rail] {
        rail.background = None;
        rail.border = Border::default();
        rail.scroller.border = Border {
            radius: Radius::from(999.0),
            ..Default::default()
        };
        rail.scroller.background = alpha(Color::WHITE, 0.12).into();
    }
    s
}
