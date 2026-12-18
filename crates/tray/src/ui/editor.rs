//! Tunnel editor: create a tunnel (with a freshly generated key pair) or edit a stored `.conf`,
//! with WireGuard syntax colouring and validation as you type.

use std::ops::Range;

use iced::advanced::text::highlighter::{self, Highlighter};
use iced::widget::{Space, button, column, container, row, text, text_editor, text_input};
use iced::{Alignment, Color, Element, Fill, Padding, Theme};
use oxiwg_config::{PrivateKey, TunnelConfig};

use super::icons::{Icon, icon};
use super::theme::{self, BOLD, COPPER, COPPER_LIGHT, DIM, GREEN, MEDIUM, MONO, MUTED, RED, SEMIBOLD, TEXT};
use crate::Message;

/// What the editor has open.
#[derive(Debug)]
pub struct Editor {
    /// The stored tunnel being edited; `None` for a new one.
    pub original: Option<String>,
    pub name: String,
    pub content: text_editor::Content,
    /// Result of parsing the current text.
    pub check: Result<Summary, String>,
    /// Public key of the `PrivateKey` line, even while the rest is incomplete.
    pub public_key: Option<String>,
}

/// The public key matching the text's `PrivateKey` line, if it holds a valid key.
fn public_key_of(conf: &str) -> Option<String> {
    conf.lines().find_map(|l| {
        let (k, v) = l.split_once('=')?;
        if !k.trim().eq_ignore_ascii_case("privatekey") {
            return None;
        }
        v.trim()
            .parse::<PrivateKey>()
            .ok()
            .map(|p| p.public_key().to_string())
    })
}

/// What a valid `.conf` amounts to, shown next to the editor.
#[derive(Debug, Clone)]
pub struct Summary {
    pub peers: usize,
    pub addresses: String,
}

fn template(key: &PrivateKey) -> String {
    format!(
        "[Interface]
PrivateKey = {}
Address = 10.0.0.2/32
DNS = 1.1.1.1

[Peer]
# The server's public key
PublicKey =
Endpoint = vpn.example.com:51820
AllowedIPs = 0.0.0.0/0, ::/0
PersistentKeepalive = 25
",
        key.to_base64()
    )
}

pub fn check(conf: &str) -> Result<Summary, String> {
    let c: TunnelConfig = conf.parse().map_err(|e| format!("{e}"))?;
    Ok(Summary {
        peers: c.peers.len(),
        addresses: c
            .interface
            .addresses
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(", "),
    })
}

impl Editor {
    /// A new tunnel with a new key pair, named like `tunnel-2` so it doesn't clash.
    pub fn new_tunnel(existing: &[&str]) -> Result<Self, String> {
        let key = PrivateKey::generate().map_err(|e| e.to_string())?;
        let name = (1..)
            .map(|n| {
                if n == 1 {
                    "new-tunnel".to_owned()
                } else {
                    format!("new-tunnel-{n}")
                }
            })
            .find(|n| !existing.contains(&n.as_str()))
            .unwrap_or_default();
        let conf = template(&key);
        Ok(Editor {
            original: None,
            name,
            check: check(&conf),
            public_key: public_key_of(&conf),
            content: text_editor::Content::with_text(&conf),
        })
    }

    pub fn edit(name: &str, conf: &str) -> Self {
        Editor {
            original: Some(name.to_owned()),
            name: name.to_owned(),
            check: check(conf),
            public_key: public_key_of(conf),
            content: text_editor::Content::with_text(conf),
        }
    }

    pub fn perform(&mut self, action: text_editor::Action) {
        let edit = action.is_edit();
        self.content.perform(action);
        if edit {
            let text = self.content.text();
            self.check = check(&text);
            self.public_key = public_key_of(&text);
        }
    }

    /// Replaces the `PrivateKey` line with a new key.
    pub fn regenerate_key(&mut self) -> Result<(), String> {
        let key = PrivateKey::generate().map_err(|e| e.to_string())?;
        let mut replaced = false;
        let text: Vec<String> = self
            .content
            .text()
            .lines()
            .map(|l| {
                let is_key = l
                    .split_once('=')
                    .is_some_and(|(k, _)| k.trim().eq_ignore_ascii_case("privatekey"));
                if is_key && !replaced {
                    replaced = true;
                    format!("PrivateKey = {}", key.to_base64())
                } else {
                    l.to_owned()
                }
            })
            .collect();
        let mut text = text.join("\n");
        if !replaced {
            text = text.replacen(
                "[Interface]",
                &format!("[Interface]\nPrivateKey = {}", key.to_base64()),
                1,
            );
        }
        text.push('\n');
        self.content = text_editor::Content::with_text(&text);
        self.check = check(&text);
        self.public_key = public_key_of(&text);
        Ok(())
    }

    pub fn can_save(&self) -> bool {
        self.check.is_ok() && name_ok(self.name.trim())
    }
}

/// Same rule as the service's store (`wg-quick` interface names): 1 to 15 letters, digits or
/// `_=+.-`, not starting with a dot. The service checks again.
pub fn name_ok(name: &str) -> bool {
    (1..=15).contains(&name.len())
        && !name.starts_with('.')
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "_=+.-".contains(c))
}

// ---- Syntax colouring ----

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Section,
    Key,
    Punct,
    Value,
    Secret,
    Comment,
}

#[derive(Debug)]
pub struct ConfHighlighter {
    line: usize,
}

impl Highlighter for ConfHighlighter {
    type Settings = ();
    type Highlight = Kind;
    type Iterator<'a> = std::vec::IntoIter<(Range<usize>, Kind)>;

    fn new(_: &()) -> Self {
        ConfHighlighter { line: 0 }
    }

    fn update(&mut self, _: &()) {}

    fn change_line(&mut self, line: usize) {
        self.line = self.line.min(line);
    }

    fn highlight_line(&mut self, line: &str) -> Self::Iterator<'_> {
        self.line += 1;
        spans(line).into_iter()
    }

    fn current_line(&self) -> usize {
        self.line
    }
}

/// Colour spans of one `.conf` line.
pub fn spans(line: &str) -> Vec<(Range<usize>, Kind)> {
    let trimmed = line.trim_start();
    let start = line.len() - trimmed.len();
    if trimmed.starts_with('#') || trimmed.starts_with(';') {
        return vec![(start..line.len(), Kind::Comment)];
    }
    if trimmed.starts_with('[') {
        return vec![(start..line.len(), Kind::Section)];
    }
    let Some(eq) = line.find('=') else {
        return vec![(0..line.len(), Kind::Value)];
    };
    let key = line[..eq].trim();
    let value = if key.eq_ignore_ascii_case("privatekey") || key.eq_ignore_ascii_case("presharedkey") {
        Kind::Secret
    } else {
        Kind::Value
    };
    vec![
        (0..eq, Kind::Key),
        (eq..eq + 1, Kind::Punct),
        (eq + 1..line.len(), value),
    ]
}

pub fn format(kind: &Kind, _theme: &Theme) -> highlighter::Format<iced::Font> {
    let (color, font) = match kind {
        Kind::Section => (COPPER_LIGHT, Some(theme::weight(iced::font::Weight::Bold))),
        Kind::Key => (Color::from_rgb8(0x8f, 0xa8, 0xff), None),
        Kind::Punct => (DIM, None),
        Kind::Value => (TEXT, None),
        Kind::Secret => (Color::from_rgb8(0xf0, 0xb1, 0x45), None),
        Kind::Comment => (DIM, None),
    };
    highlighter::Format {
        color: Some(color),
        font: font.map(|f| iced::Font {
            family: MONO.family,
            ..f
        }),
    }
}

// ---- View ----

pub fn view(ed: &Editor) -> Element<'_, Message> {
    let title = if ed.original.is_some() {
        "Edit tunnel"
    } else {
        "New tunnel"
    };
    let subtitle = if ed.original.is_some() {
        "Changes apply the next time it connects."
    } else {
        "A new key pair was generated. Give the public key to the server's administrator."
    };

    let name = column![
        text("NAME").size(11).font(SEMIBOLD).color(DIM),
        text_input("tunnel name", &ed.name)
            .on_input(Message::EditorName)
            .font(MONO)
            .size(14)
            .padding([10, 12])
            .style(theme::search),
    ]
    .spacing(8);

    let code = container(
        text_editor(&ed.content)
            .on_action(Message::EditorAction)
            .font(MONO)
            .size(13)
            .padding(16)
            .wrapping(iced::widget::text::Wrapping::Glyph)
            .height(Fill)
            .highlight_with::<ConfHighlighter>((), format)
            .style(|_, status| {
                let focused = matches!(status, text_editor::Status::Focused { .. });
                text_editor::Style {
                    background: Color::from_rgb8(0x0d, 0x0e, 0x11).into(),
                    border: iced::Border {
                        color: if focused {
                            theme::alpha(COPPER, 0.6)
                        } else {
                            theme::LINE
                        },
                        width: 1.0,
                        radius: 12.0.into(),
                    },
                    placeholder: DIM,
                    value: TEXT,
                    selection: theme::alpha(COPPER, 0.35),
                }
            }),
    )
    .height(Fill);

    // Right column: validation, public key, actions.
    let status: Element<'_, Message> = match &ed.check {
        Ok(s) => column![
            row![
                icon(Icon::ShieldCheck, 18.0, GREEN),
                text("Valid configuration").size(14).font(SEMIBOLD).color(GREEN)
            ]
            .spacing(8)
            .align_y(Alignment::Center),
            text(format!(
                "{} peer{} · {}",
                s.peers,
                if s.peers == 1 { "" } else { "s" },
                if s.addresses.is_empty() {
                    "no address"
                } else {
                    &s.addresses
                }
            ))
            .size(12)
            .color(MUTED),
        ]
        .spacing(6)
        .into(),
        Err(e) => column![
            row![
                icon(Icon::Alert, 18.0, RED),
                text("Not valid yet").size(14).font(SEMIBOLD).color(RED)
            ]
            .spacing(8)
            .align_y(Alignment::Center),
            text(e.as_str()).size(12).color(MUTED),
        ]
        .spacing(6)
        .into(),
    };
    let status = container(status)
        .padding(16)
        .width(Fill)
        .style(theme::banner(if ed.check.is_ok() { GREEN } else { RED }));

    let public_key = ed.public_key.clone();
    let key_card = container(
        column![
            text("YOUR PUBLIC KEY").size(11).font(SEMIBOLD).color(DIM),
            container(
                text(public_key.clone().unwrap_or_else(|| "—".into()))
                    .wrapping(iced::widget::text::Wrapping::Glyph)
                    .size(12)
                    .font(MONO)
                    .color(TEXT)
            )
            .padding([10, 12])
            .width(Fill)
            .style(theme::field),
            row![
                button(
                    row![icon(Icon::FileText, 14.0, TEXT), text("Copy").size(12)]
                        .spacing(6)
                        .align_y(Alignment::Center)
                )
                .padding([7, 12])
                .style(theme::ghost)
                .on_press_maybe(public_key.map(Message::CopyText)),
                button(
                    row![icon(Icon::Refresh, 14.0, TEXT), text("New key pair").size(12)]
                        .spacing(6)
                        .align_y(Alignment::Center)
                )
                .padding([7, 12])
                .style(theme::ghost)
                .on_press(Message::EditorNewKey),
            ]
            .spacing(8),
            text("The private key stays on this computer; only the public key goes to the server.")
                .size(11)
                .color(DIM),
        ]
        .spacing(10),
    )
    .padding(16)
    .width(Fill)
    .style(theme::card);

    let actions = row![
        button(container(text("Cancel").size(14).font(MEDIUM)).center_x(Fill))
            .width(Fill)
            .padding([11, 0])
            .style(theme::ghost)
            .on_press(Message::EditorCancel),
        button(
            container(
                row![
                    icon(Icon::ShieldCheck, 16.0, Color::WHITE),
                    text("Save").size(14).font(SEMIBOLD)
                ]
                .spacing(8)
                .align_y(Alignment::Center)
            )
            .center_x(Fill)
        )
        .width(Fill)
        .padding([11, 0])
        .style(theme::connect)
        .on_press_maybe(ed.can_save().then_some(Message::EditorSave)),
    ]
    .spacing(10);

    let side = column![status, key_card, Space::new().height(Fill), actions]
        .spacing(14)
        .width(300);

    container(
        column![
            column![
                text(title).size(28).font(BOLD).color(TEXT),
                text(subtitle).size(13).color(MUTED),
            ]
            .spacing(4),
            row![column![name, code].spacing(14).width(Fill), side]
                .spacing(18)
                .height(Fill),
        ]
        .spacing(18),
    )
    .padding(Padding::new(28.0).top(26.0))
    .width(Fill)
    .height(Fill)
    .style(theme::detail_pane)
    .into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spans_cover_the_parts() {
        assert_eq!(spans("[Peer]"), vec![(0..6, Kind::Section)]);
        assert_eq!(spans("  # hi"), vec![(2..6, Kind::Comment)]);
        assert_eq!(
            spans("PrivateKey = abc"),
            vec![(0..11, Kind::Key), (11..12, Kind::Punct), (12..16, Kind::Secret)]
        );
        assert_eq!(spans("DNS = 1.1.1.1")[2].1, Kind::Value);
    }

    #[test]
    fn template_needs_the_server_key_then_validates() {
        let ed = Editor::new_tunnel(&["new-tunnel"]).unwrap();
        assert_eq!(ed.name, "new-tunnel-2");
        assert!(ed.check.is_err(), "the peer's PublicKey is still empty");
        let filled: String = ed
            .content
            .text()
            .lines()
            .map(|l| {
                if l.trim() == "PublicKey =" {
                    "PublicKey = HIgo9xNzJMWLKASShiTqIybxZ0U3wGLiUeJ1PKf8ykw=\n".to_owned()
                } else {
                    format!("{l}\n")
                }
            })
            .collect();
        let s = check(&filled).unwrap();
        assert_eq!(s.peers, 1);
        assert_eq!(s.addresses, "10.0.0.2/32");
    }

    #[test]
    fn names() {
        assert!(name_ok("office-2"));
        assert!(!name_ok("a-very-long-tunnel"));
        assert!(!name_ok(".hidden"));
        assert!(!name_ok("a b"));
    }
}
