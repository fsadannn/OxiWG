//! A `wg-quick` `.conf` as lines of text, edited without touching what isn't being changed:
//! comments, `PostUp` and anything unknown stay exactly as they were written.

use std::net::IpAddr;
use std::ops::Range;
use std::str::FromStr;

use ipnet::IpNet;
use oxiwg_config::{Key, PrivateKey};

use crate::error::{Error, Result};
use crate::store::date_secs;

/// Starts every line of a paused device. `wg-quick` sees a comment.
const PAUSED: &str = "#paused# ";
const NAME: &str = "Name";
const KEYS_SINCE: &str = "KeysSince";
/// In a [`Peer`] that only holds the next keys of another one: the public key of that one.
const NEW_KEYS_FOR: &str = "NewKeysFor";
const PERSON: &str = "Person";
const EXPIRES: &str = "Expires";

/// Settings `wg` and `wg-quick` know. A comment that sets one is a setting someone turned off,
/// not a description.
const KNOWN_KEYS: &[&str] = &[
    "privatekey",
    "listenport",
    "fwmark",
    "address",
    "dns",
    "mtu",
    "table",
    "preup",
    "postup",
    "predown",
    "postdown",
    "saveconfig",
    "publickey",
    "presharedkey",
    "allowedips",
    "endpoint",
    "persistentkeepalive",
];

pub(crate) struct Document {
    /// Each line with its line ending.
    lines: Vec<String>,
    eol: &'static str,
    pub interface: Interface,
    pub peers: Vec<Peer>,
    /// Addresses in devices that someone commented out by hand, so they aren't given away.
    pub commented_ips: Vec<IpNet>,
}

#[derive(Default)]
pub(crate) struct Interface {
    pub private_key: Option<PrivateKey>,
    pub addresses: Vec<IpNet>,
    pub listen_port: Option<u16>,
    pub table: Option<String>,
    /// Line of `SaveConfig = true`.
    save_config: Option<usize>,
}

impl Interface {
    pub fn saves_config(&self) -> bool {
        self.save_config.is_some()
    }
}

#[derive(Debug, Clone)]
pub(crate) struct Peer {
    /// First line, with the comments right above `[Peer]`.
    start: usize,
    header: usize,
    end: usize,
    pub paused: bool,
    pub public_key: Key,
    key_line: usize,
    pub preshared_key: Option<Key>,
    psk_line: Option<usize>,
    pub allowed_ips: Vec<IpNet>,
    pub endpoint: Option<String>,
    pub keepalive: Option<String>,
    /// From `# Name = …`, or guessed from the comments around the peer.
    pub name: Option<String>,
    name_line: Option<usize>,
    /// `YYYY-MM-DD` from `# KeysSince = …`.
    pub keys_since: Option<String>,
    keys_since_line: Option<usize>,
    /// This is not another device but new keys for the one with this key.
    pub new_keys_for: Option<Key>,
    /// Whose device it is.
    pub person: Option<String>,
    person_line: Option<usize>,
    /// Last day it can connect, `YYYY-MM-DD` in UTC.
    pub expires: Option<String>,
    expires_line: Option<usize>,
}

enum Line<'a> {
    Blank,
    Comment(&'a str),
    Section(String),
    Setting(String, &'a str),
    /// Not something we understand; kept as it is.
    Other,
}

fn classify(text: &str) -> Line<'_> {
    let text = text.trim();
    if text.is_empty() {
        return Line::Blank;
    }
    if let Some(comment) = text.strip_prefix('#') {
        return Line::Comment(comment.trim_start_matches('#').trim());
    }
    let content = text.split('#').next().unwrap_or_default().trim();
    if content.starts_with('[') && content.ends_with(']') {
        let name = content[1..content.len() - 1].trim().to_ascii_lowercase();
        return Line::Section(name);
    }
    match content.split_once('=') {
        Some((k, v)) => Line::Setting(k.trim().to_ascii_lowercase(), v.trim()),
        None => Line::Other,
    }
}

/// The text of a line without the mark of a paused device, and whether it had it.
fn unpaused(line: &str) -> (&str, bool) {
    match line.strip_prefix(PAUSED) {
        Some(rest) => (rest, true),
        None => (line, false),
    }
}

fn is_known(line: &Line<'_>) -> bool {
    matches!(line, Line::Setting(k, _) if KNOWN_KEYS.contains(&k.as_str()))
}

/// `true` for comments that close the previous device in files made by other tools
/// (`### end ana ###`, `# END_PEER ana`).
fn closes_previous(comment: &str) -> bool {
    let first = comment.split_whitespace().next().unwrap_or_default();
    first.eq_ignore_ascii_case("end") || first.eq_ignore_ascii_case("end_peer")
}

/// The name in a free-form comment, without what other tools put around it.
fn name_from_comment(comment: &str) -> Option<String> {
    let mut text = comment.trim_end_matches('#').trim();
    for prefix in [
        "begin_peer ",
        "begin ",
        "client: ",
        "client ",
        "friendly_name=",
        "friendly_name =",
    ] {
        if text
            .get(..prefix.len())
            .is_some_and(|p| p.eq_ignore_ascii_case(prefix))
        {
            text = text[prefix.len()..].trim();
        }
    }
    let text: String = text.chars().filter(|c| !c.is_control()).collect();
    (!text.is_empty()).then_some(text)
}

fn parse_net(value: &str) -> Option<IpNet> {
    value
        .parse::<IpNet>()
        .ok()
        .or_else(|| value.parse::<IpAddr>().ok().map(IpNet::from))
}

fn parse_nets(value: &str, line: usize) -> Result<Vec<IpNet>> {
    value
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| parse_net(s).ok_or_else(|| conf(line, format!("`{s}` is not an address"))))
        .collect()
}

fn conf(index: usize, message: impl Into<String>) -> Error {
    Error::Conf {
        line: index + 1,
        message: message.into(),
    }
}

fn parse<T: FromStr>(value: &str, line: usize, what: &str) -> Result<T> {
    // Never quotes the value: it may be a key.
    value
        .parse()
        .map_err(|_| conf(line, format!("{what} is not valid")))
}

#[derive(Default)]
struct PeerBuilder {
    header: usize,
    paused: bool,
    public_key: Option<(Key, usize)>,
    preshared_key: Option<(Key, usize)>,
    allowed_ips: Vec<IpNet>,
    endpoint: Option<String>,
    keepalive: Option<String>,
    /// Last line with a setting.
    last: usize,
}

/// What the comments of a peer say.
#[derive(Default)]
struct Notes {
    name: Option<String>,
    name_line: Option<usize>,
    keys_since: Option<String>,
    keys_since_line: Option<usize>,
    new_keys_for: Option<Key>,
    person: Option<String>,
    person_line: Option<usize>,
    expires: Option<String>,
    expires_line: Option<usize>,
    /// A free-form comment that looks like the name.
    guess: Option<String>,
}

impl Notes {
    fn read(lines: &[String], start: usize, header: usize, end: usize) -> Self {
        let mut notes = Self::default();
        // `[Peer] # Ana`, then the comment closest above, then the first one inside.
        let inline = unpaused(&lines[header]).0.split_once('#');
        let inline = inline.and_then(|(_, c)| name_from_comment(c));
        let (mut above, mut inside) = (None, None);
        for (i, line) in lines.iter().enumerate().take(end).skip(start) {
            let Line::Comment(comment) = classify(unpaused(line).0) else {
                continue;
            };
            let inner = classify(comment);
            if let Line::Setting(key, _) = &inner {
                // The value as written: a name may hold a `#`.
                let value = comment.split_once('=').map_or("", |(_, v)| v).trim().to_owned();
                if key.eq_ignore_ascii_case(NAME) && notes.name_line.is_none() {
                    notes.name = Some(value).filter(|v| !v.is_empty());
                    notes.name_line = Some(i);
                    continue;
                }
                if key.eq_ignore_ascii_case(KEYS_SINCE) && notes.keys_since_line.is_none() {
                    notes.keys_since = Some(value);
                    notes.keys_since_line = Some(i);
                    continue;
                }
                if key.eq_ignore_ascii_case(PERSON) && notes.person_line.is_none() {
                    notes.person = Some(value).filter(|v| !v.is_empty());
                    notes.person_line = Some(i);
                    continue;
                }
                if key.eq_ignore_ascii_case(EXPIRES) && notes.expires_line.is_none() {
                    notes.expires = Some(value);
                    notes.expires_line = Some(i);
                    continue;
                }
                if key.eq_ignore_ascii_case(NEW_KEYS_FOR) {
                    notes.new_keys_for = value.parse().ok();
                    continue;
                }
            }
            if is_known(&inner) || matches!(inner, Line::Section(_)) {
                continue;
            }
            if i < header {
                above = name_from_comment(comment).or(above);
            } else if inside.is_none() {
                inside = name_from_comment(comment);
            }
        }
        notes.guess = inline.or(above).or(inside);
        notes
    }
}

enum Current {
    None,
    Interface,
    Peer,
}

impl Document {
    pub fn parse(text: &str) -> Result<Self> {
        let lines = text.split_inclusive('\n').map(str::to_owned).collect();
        Self::from_lines(lines)
    }

    fn from_lines(lines: Vec<String>) -> Result<Self> {
        let mut interface = Interface::default();
        let mut has_interface = false;
        let mut builders: Vec<PeerBuilder> = Vec::new();
        let mut commented_ips = Vec::new();
        let mut current = Current::None;

        for (i, raw) in lines.iter().enumerate() {
            let (text, paused) = unpaused(raw);
            match classify(text) {
                Line::Blank => {}
                Line::Section(name) if name == "peer" => {
                    current = Current::Peer;
                    builders.push(PeerBuilder {
                        header: i,
                        paused,
                        last: i,
                        ..Default::default()
                    });
                }
                Line::Section(name) if name == "interface" && !paused => {
                    has_interface = true;
                    current = Current::Interface;
                }
                Line::Section(name) => return Err(conf(i, format!("unknown section [{name}]"))),
                Line::Comment(comment) => {
                    if let Line::Setting(k, v) = classify(comment)
                        && k == "allowedips"
                    {
                        commented_ips.extend(v.split(',').filter_map(|s| parse_net(s.trim())));
                    }
                }
                Line::Setting(key, value) => match current {
                    Current::None => return Err(conf(i, "setting outside of a section")),
                    Current::Interface => match key.as_str() {
                        "privatekey" => interface.private_key = Some(parse(value, i, "PrivateKey")?),
                        "address" => interface.addresses.extend(parse_nets(value, i)?),
                        "listenport" => interface.listen_port = Some(parse(value, i, "ListenPort")?),
                        "table" => interface.table = Some(value.to_owned()),
                        "saveconfig" => interface.save_config = (value == "true").then_some(i),
                        _ => {}
                    },
                    Current::Peer => {
                        let peer = builders.last_mut().expect("in a peer");
                        if peer.paused != paused {
                            return Err(conf(
                                i,
                                "this setting is right after a paused device, so it is not clear which \
                                 device it belongs to: move it next to its own [Peer]",
                            ));
                        }
                        peer.last = i;
                        match key.as_str() {
                            "publickey" => peer.public_key = Some((parse(value, i, "PublicKey")?, i)),
                            "presharedkey" => {
                                peer.preshared_key = Some((parse(value, i, "PresharedKey")?, i));
                            }
                            "allowedips" => peer.allowed_ips.extend(parse_nets(value, i)?),
                            "endpoint" => peer.endpoint = Some(value.to_owned()),
                            "persistentkeepalive" => peer.keepalive = Some(value.to_owned()),
                            _ => {}
                        }
                    }
                },
                Line::Other => {
                    if let (Current::Peer, Some(peer)) = (&current, builders.last_mut()) {
                        peer.last = i;
                    }
                }
            }
        }
        if !has_interface {
            return Err(conf(0, "there is no [Interface] section"));
        }

        let starts: Vec<usize> = builders.iter().map(|b| leading(&lines, b.header)).collect();
        let mut peers: Vec<Peer> = Vec::with_capacity(builders.len());
        for (n, b) in builders.into_iter().enumerate() {
            let limit = starts.get(n + 1).copied().unwrap_or(lines.len());
            let start = starts[n];
            let (public_key, key_line) = b
                .public_key
                .ok_or_else(|| conf(b.header, "this [Peer] has no PublicKey"))?;
            if let Some(other) = peers.iter().find(|p| p.public_key == public_key) {
                return Err(conf(
                    b.header,
                    format!(
                        "this [Peer] has the same PublicKey as the one in line {}: leave only one",
                        other.header + 1
                    ),
                ));
            }
            let end = trailing(&lines, b.last, limit);
            let notes = Notes::read(&lines, start, b.header, end);
            if let (Some(date), Some(line)) = (&notes.expires, notes.expires_line)
                && date_secs(date).is_none()
            {
                // Taking it as "never" would leave someone in without anybody noticing.
                return Err(conf(
                    line,
                    format!("`{date}` in {EXPIRES} is not a date like 2027-01-31"),
                ));
            }
            peers.push(Peer {
                start,
                header: b.header,
                end,
                paused: b.paused,
                public_key,
                key_line,
                preshared_key: b.preshared_key.map(|(k, _)| k),
                psk_line: b.preshared_key.map(|(_, l)| l),
                allowed_ips: b.allowed_ips.iter().map(IpNet::trunc).collect(),
                endpoint: b.endpoint,
                keepalive: b.keepalive,
                name: notes.name.or(notes.guess),
                name_line: notes.name_line,
                keys_since: notes.keys_since,
                keys_since_line: notes.keys_since_line,
                new_keys_for: notes.new_keys_for,
                person: notes.person,
                person_line: notes.person_line,
                expires: notes.expires,
                expires_line: notes.expires_line,
            });
        }

        let eol = if lines.first().is_some_and(|l| l.ends_with("\r\n")) {
            "\r\n"
        } else {
            "\n"
        };
        Ok(Self {
            lines,
            eol,
            interface,
            peers,
            commented_ips,
        })
    }

    pub fn text(&self) -> String {
        self.lines.concat()
    }

    /// Same document after `edit`, parsed again.
    pub fn edited(&self, edit: impl FnOnce(&mut Vec<String>)) -> Result<Self> {
        let mut lines = self.lines.clone();
        edit(&mut lines);
        Self::from_lines(lines)
    }

    pub fn add_peer(
        &self,
        name: &str,
        public_key: &Key,
        preshared_key: &Key,
        allowed_ips: &[IpNet],
        today: &str,
    ) -> Result<Self> {
        let ips: Vec<String> = allowed_ips.iter().map(ToString::to_string).collect();
        self.append_peer(&[
            format!("# {NAME} = {name}"),
            format!("# {KEYS_SINCE} = {today}"),
            format!("PublicKey = {public_key}"),
            format!("PresharedKey = {preshared_key}"),
            format!("AllowedIPs = {}", ips.join(", ")),
        ])
    }

    /// New keys for `peer`, which keeps the ones it has. They can connect but have no address:
    /// WireGuard gives each address to a single peer.
    pub fn add_new_keys(&self, peer: &Peer, public_key: &Key, preshared: &Key, today: &str) -> Result<Self> {
        self.append_peer(&[
            format!("# {NEW_KEYS_FOR} = {}", peer.public_key),
            format!("# {KEYS_SINCE} = {today}"),
            format!("PublicKey = {public_key}"),
            format!("PresharedKey = {preshared}"),
        ])
    }

    fn append_peer(&self, settings: &[String]) -> Result<Self> {
        self.edited(|lines| {
            if let Some(last) = lines.last_mut() {
                if !last.ends_with('\n') {
                    last.push_str(self.eol);
                }
                if !last.trim().is_empty() {
                    lines.push(self.eol.to_owned());
                }
            }
            lines.push(format!("[Peer]{}", self.eol));
            lines.extend(settings.iter().map(|line| format!("{line}{}", self.eol)));
        })
    }

    pub fn remove_peer(&self, peer: &Peer) -> Result<Self> {
        self.edited(|lines| {
            let blank = |lines: &Vec<String>, i: usize| lines.get(i).is_none_or(|l| l.trim().is_empty());
            lines.drain(peer.start..peer.end);
            // Don't leave two blank lines where the device was, or one at the end.
            if peer.start > 0 && blank(lines, peer.start - 1) && blank(lines, peer.start) {
                lines.remove(peer.start - 1);
            }
        })
    }

    pub fn pause_peer(&self, peer: &Peer) -> Result<Self> {
        self.edited(|lines| {
            for line in &mut lines[peer.header..peer.end] {
                if !line.trim().is_empty() {
                    line.insert_str(0, PAUSED);
                }
            }
        })
    }

    pub fn resume_peer(&self, peer: &Peer) -> Result<Self> {
        self.edited(|lines| {
            for line in &mut lines[peer.header..peer.end] {
                *line = unpaused(line).0.to_owned();
            }
        })
    }

    pub fn rename_peer(&self, peer: &Peer, name: &str) -> Result<Self> {
        self.edited(|lines| match peer.name_line {
            Some(i) => set_value(&mut lines[i], name),
            None => lines.insert(peer.header + 1, self.comment(peer, NAME, name)),
        })
    }

    /// `None` leaves it without a person.
    pub fn set_person(&self, peer: &Peer, person: Option<&str>) -> Result<Self> {
        self.set_note(peer, PERSON, peer.person_line, person)
    }

    /// `None` for a device that doesn't expire.
    pub fn set_expires(&self, peer: &Peer, date: Option<&str>) -> Result<Self> {
        self.set_note(peer, EXPIRES, peer.expires_line, date)
    }

    fn set_note(&self, peer: &Peer, key: &str, line: Option<usize>, value: Option<&str>) -> Result<Self> {
        self.edited(|lines| match (line, value) {
            (Some(i), Some(value)) => set_value(&mut lines[i], value),
            (Some(i), None) => drop(lines.remove(i)),
            // After the name, if it is where this tool writes it.
            (None, Some(value)) => {
                let after = peer.name_line.filter(|i| *i > peer.header).unwrap_or(peer.header);
                lines.insert(after + 1, self.comment(peer, key, value));
            }
            (None, None) => {}
        })
    }

    pub fn rotate_peer(&self, peer: &Peer, public_key: &Key, preshared: &Key, today: &str) -> Result<Self> {
        self.edited(|lines| {
            set_value(&mut lines[peer.key_line], &public_key.to_string());
            if let Some(i) = peer.psk_line {
                set_value(&mut lines[i], &preshared.to_string());
            }
            if let Some(i) = peer.keys_since_line {
                set_value(&mut lines[i], today);
            }
            // Insertions last and from the bottom up, so the lines above keep their place.
            if peer.psk_line.is_none() {
                let mark = if peer.paused { PAUSED } else { "" };
                let mut line = format!("{mark}PresharedKey = {preshared}{}", self.eol);
                let key_line = &mut lines[peer.key_line];
                if !key_line.ends_with('\n') {
                    key_line.push_str(self.eol);
                    line.truncate(line.len() - self.eol.len());
                }
                lines.insert(peer.key_line + 1, line);
            }
            if peer.keys_since_line.is_none() {
                lines.insert(peer.header + 1, self.comment(peer, KEYS_SINCE, today));
            }
        })
    }

    /// Turns `SaveConfig = true` off.
    pub fn stop_saving(&self) -> Result<Self> {
        self.edited(|lines| {
            if let Some(i) = self.interface.save_config {
                set_value(&mut lines[i], "false");
            }
        })
    }

    fn comment(&self, peer: &Peer, key: &str, value: &str) -> String {
        let mark = if peer.paused { PAUSED } else { "" };
        format!("{mark}# {key} = {value}{}", self.eol)
    }
}

/// First line of the comments right above the `[Peer]` in line `header`.
fn leading(lines: &[String], header: usize) -> usize {
    let mut start = header;
    while start > 0 {
        let line = &lines[start - 1];
        match classify(line) {
            Line::Comment(c) if !unpaused(line).1 && !closes_previous(c) => {
                let inner = classify(c);
                if is_known(&inner) || matches!(inner, Line::Section(_)) {
                    break;
                }
            }
            _ => break,
        }
        start -= 1;
    }
    start
}

/// End (exclusive) of a peer whose last setting is in line `last`: takes the comments stuck to
/// it, but not a peer someone commented out.
fn trailing(lines: &[String], last: usize, limit: usize) -> usize {
    let mut end = last + 1;
    while end < limit {
        match classify(unpaused(&lines[end]).0) {
            Line::Comment(c) if !matches!(classify(c), Line::Section(_)) => end += 1,
            _ => break,
        }
    }
    end
}

/// Range of the value in `Key = value  # comment`. In a commented setting the value goes on to
/// the end of the line.
fn value_range(line: &str) -> Option<Range<usize>> {
    let eq = line.find('=')? + 1;
    let commented = line.trim_start().starts_with('#') && !line.starts_with(PAUSED)
        || line.starts_with(PAUSED) && line[PAUSED.len()..].trim_start().starts_with('#');
    let rest = &line[eq..];
    let rest = match rest.find('#') {
        Some(i) if !commented => &rest[..i],
        _ => rest,
    };
    let start = eq + (rest.len() - rest.trim_start().len());
    Some(start.min(eq + rest.trim_end().len()).max(eq)..(eq + rest.trim_end().len()).max(eq))
}

fn set_value(line: &mut String, value: &str) {
    if let Some(range) = value_range(line) {
        line.replace_range(range, value);
    }
}

/// `line` without its value if it is a secret, to show changes on screen.
pub fn redact(line: &str) -> String {
    let key = line.split('=').next().unwrap_or_default().to_ascii_lowercase();
    let mut out = line.to_owned();
    if key.contains("privatekey") || key.contains("presharedkey") {
        out.truncate(line.find('=').map_or(0, |i| i + 1));
        out.push_str(" (hidden)");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: &str = "HIgo9xNzJMWLKASShiTqIybxZ0U3wGLiUeJ1PKf8ykw=";
    const B: &str = "xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=";
    const C: &str = "TrMvSoP4jYQlY6RIzBgbssQqY3vxI2Pi+y71lOWWXX0=";

    fn hand_written() -> String {
        format!(
            "# my server
[Interface]
Address = 10.8.0.1/24
PrivateKey = yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=
ListenPort = 51820
PostUp = iptables -A FORWARD -i %i -j ACCEPT; echo a=b
PostDown = iptables -D FORWARD -i %i -j ACCEPT
SomethingNew = yes

# --- friends ---

# Ana phone
[Peer]
PublicKey = {A}   # from her phone
AllowedIPs = 10.8.0.2/32
# likes to travel

[peer]
# Beto
publickey={B}
PresharedKey = {C}
allowedips=10.8.0.3, fd00::3
allowedips=192.168.7.0/24

#[Peer]
#PublicKey = old
#AllowedIPs = 10.8.0.4/32
[Peer] # Caro
PublicKey = {C}
AllowedIPs = 10.8.0.5/32"
        )
    }

    fn doc(text: &str) -> Document {
        Document::parse(text).unwrap()
    }

    #[test]
    fn reads_a_hand_written_file() {
        let text = hand_written();
        let d = doc(&text);
        assert_eq!(d.text(), text);
        let names: Vec<_> = d.peers.iter().map(|p| p.name.as_deref().unwrap()).collect();
        assert_eq!(names, ["Ana phone", "Beto", "Caro"]);
        assert_eq!(d.peers[1].allowed_ips.len(), 3);
        assert_eq!(d.commented_ips, ["10.8.0.4/32".parse().unwrap()]);
        assert_eq!(d.interface.listen_port, Some(51820));
        assert!(!d.interface.saves_config());
    }

    #[test]
    fn removing_takes_only_that_device() {
        let text = hand_written();
        let d = doc(&text);
        let gone = d.remove_peer(&d.peers[0]).unwrap().text();
        let expected = text.replace(
            &format!(
                "# Ana phone\n[Peer]\nPublicKey = {A}   # from her phone\nAllowedIPs = 10.8.0.2/32\n# likes to travel\n\n"
            ),
            "",
        );
        assert_eq!(gone, expected);
        // A peer commented out by hand right above is not part of the one below.
        let gone = d.remove_peer(&d.peers[2]).unwrap().text();
        assert!(gone.ends_with("#AllowedIPs = 10.8.0.4/32\n"), "{gone}");
    }

    #[test]
    fn pause_and_resume_give_back_the_same_file() {
        let text = hand_written();
        for i in 0..3 {
            let d = doc(&text);
            let paused = d.pause_peer(&d.peers[i]).unwrap();
            assert!(paused.peers[i].paused);
            assert_eq!(paused.peers[i].name, d.peers[i].name);
            assert_eq!(paused.peers[i].allowed_ips, d.peers[i].allowed_ips);
            assert_eq!(paused.peers.iter().filter(|p| p.paused).count(), 1);
            // wg-quick, which knows nothing about pausing, no longer sees it.
            let seen: oxiwg_config::TunnelConfig = paused.text().parse().unwrap();
            assert_eq!(seen.peers.len(), 2);
            assert_eq!(paused.resume_peer(&paused.peers[i]).unwrap().text(), text);
        }
    }

    #[test]
    fn rotating_changes_only_the_keys() {
        let text = hand_written();
        let d = doc(&text);
        let (key, psk): (Key, Key) = (Key([1; 32]), Key([2; 32]));
        let r = d.rotate_peer(&d.peers[1], &key, &psk, "2026-12-30").unwrap();
        let expected = text
            .replace(&format!("publickey={B}"), &format!("publickey={key}"))
            .replace(&format!("PresharedKey = {C}"), &format!("PresharedKey = {psk}"))
            .replace("[peer]\n", "[peer]\n# KeysSince = 2026-12-30\n");
        assert_eq!(r.text(), expected);
        // Without a preshared key, and with a comment after the key.
        let r = d.rotate_peer(&d.peers[0], &key, &psk, "2026-12-30").unwrap();
        assert!(r.text().contains(&format!(
            "PublicKey = {key}   # from her phone\nPresharedKey = {psk}\n"
        )));
        assert_eq!(r.peers[0].name.as_deref(), Some("Ana phone"));
        // Paused, twice.
        let d = r.pause_peer(&r.peers[2]).unwrap();
        let d = d
            .rotate_peer(&d.peers[2], &Key([3; 32]), &psk, "2027-01-01")
            .unwrap();
        let d = d
            .rotate_peer(&d.peers[2], &Key([4; 32]), &psk, "2027-01-02")
            .unwrap();
        assert!(d.peers[2].paused);
        assert_eq!(d.peers[2].keys_since.as_deref(), Some("2027-01-02"));
        assert_eq!(d.peers[2].public_key, Key([4; 32]));
    }

    #[test]
    fn adds_after_a_file_without_final_newline() {
        let text = hand_written();
        let d = doc(&text)
            .add_peer(
                "Dani #2",
                &Key([9; 32]),
                &Key([8; 32]),
                &["10.8.0.6/32".parse().unwrap()],
                "2026-12-30",
            )
            .unwrap();
        assert!(
            d.text()
                .starts_with(&(text.clone() + "\n\n[Peer]\n# Name = Dani #2\n"))
        );
        assert_eq!(d.peers[3].name.as_deref(), Some("Dani #2"));
        let renamed = d.rename_peer(&d.peers[3], "Dani").unwrap();
        assert_eq!(renamed.peers[3].name.as_deref(), Some("Dani"));
        let back = d.remove_peer(&d.peers[3]).unwrap().text();
        assert_eq!(back, text + "\n");
    }

    #[test]
    fn names_a_device_that_had_none() {
        let d = doc(&hand_written());
        let d = d.rename_peer(&d.peers[0], "ana-celu").unwrap();
        assert!(d.text().contains("# Ana phone\n[Peer]\n# Name = ana-celu\n"));
        assert_eq!(d.peers[0].name.as_deref(), Some("ana-celu"));
    }

    #[test]
    fn keeps_windows_line_endings() {
        let text = hand_written().replace('\n', "\r\n");
        let d = doc(&text);
        assert_eq!(d.peers.len(), 3);
        let d = d
            .rotate_peer(&d.peers[2], &Key([1; 32]), &Key([2; 32]), "2026-12-30")
            .unwrap();
        assert!(!d.text().replace("\r\n", "").contains('\n'));
    }

    #[test]
    fn understands_blocks_from_other_tools() {
        let text = format!(
            "[Interface]\nAddress = 10.6.0.1/24\n### begin ana ###\n[Peer]\nPublicKey = {A}\nAllowedIPs = 10.6.0.2/32\n\
             ### end ana ###\n### begin beto ###\n[Peer]\nPublicKey = {B}\nAllowedIPs = 10.6.0.3/32\n### end beto ###\n\
             \n### Client caro\n[Peer]\nPublicKey = {C}\n"
        );
        let d = doc(&text);
        let names: Vec<_> = d.peers.iter().map(|p| p.name.as_deref().unwrap()).collect();
        assert_eq!(names, ["ana", "beto", "caro"]);
        let left = d.remove_peer(&d.peers[1]).unwrap().text();
        assert!(!left.contains("beto") && left.contains("### end ana ###\n\n### Client caro"));
    }

    #[test]
    fn refuses_what_would_be_guesswork() {
        let base = "[Interface]\nAddress = 10.8.0.1/24\n";
        let err = |rest: &str| {
            Document::parse(&format!("{base}{rest}"))
                .err()
                .unwrap()
                .to_string()
        };
        assert!(err("[Peer]\nAllowedIPs = 10.8.0.2\n").contains("line 3"));
        assert!(
            err(&format!("[Peer]\nPublicKey = {A}\n[Peer]\nPublicKey = {A}\n")).contains("same PublicKey")
        );
        assert!(
            err(&format!(
                "[Peer]\nPublicKey = {A}\n#paused# [Peer]\n#paused# PublicKey = {B}\nAllowedIPs = 10.8.0.2\n"
            ))
            .contains("paused")
        );
        // A broken key is not repeated in the message.
        assert!(!err("[Peer]\nPresharedKey = secret\n").contains("secret"));
        assert!(Document::parse("").is_err());
    }

    #[test]
    fn turns_save_config_off() {
        let d = doc("[Interface]\nSaveConfig = true # careful\n");
        assert!(d.interface.saves_config());
        let d = d.stop_saving().unwrap();
        assert_eq!(d.text(), "[Interface]\nSaveConfig = false # careful\n");
        assert!(!d.interface.saves_config());
    }

    #[test]
    fn hides_secrets() {
        assert_eq!(
            redact("#paused# PresharedKey = abc="),
            "#paused# PresharedKey = (hidden)"
        );
        assert_eq!(redact("PublicKey = abc="), "PublicKey = abc=");
    }
}
