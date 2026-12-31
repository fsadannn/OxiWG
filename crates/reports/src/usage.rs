//! Local usage log (`usage-log` feature only): what happened while OxiWG was used, so its
//! author can improve it from real use without any telemetry. Everything stays in one folder
//! on this machine (`<data folder>/usage`) until someone exports it by hand.
//!
//! - `usage-YYYY-MM-DD.jsonl`: one JSON object per line, `{"t":…,"ev":…,…}` (see [`record`]).
//! - `service-YYYY-MM-DD.log`: a copy of the service log ([`ServiceLog`]), at trace level
//!   while verbose mode is on ([`set_verbose`]).
//!
//! Files rotate every day (and every [`PART_MAX`] within a day); the folder is kept under
//! [`CAP`] by deleting the oldest. Before anything is written, public IP addresses are cut
//! to their first half and anything shaped like a WireGuard key is replaced ([`scrub`]).
//! The usage log can be turned off and on ([`set_enabled`]); off, nothing is written.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use oxiwg_ipc::UsageLogInfo;
#[doc(hidden)]
pub use serde_json::json as __json;
use serde_json::{Map, Value};

/// Largest size of the usage folder; the oldest files are deleted beyond it.
pub const CAP: u64 = 50_000_000;
/// A file is continued in a new part past this size, so old data can go in pieces.
pub const PART_MAX: u64 = 8_000_000;
/// Written bytes between two checks of [`CAP`].
const CHECK_EVERY: u64 = 1024 * 1024;
/// Present when the user turned the usage log off.
const DISABLED_FILE: &str = "disabled";
/// Unix time until which verbose mode is on.
const VERBOSE_FILE: &str = "verbose-until";
/// Longest verbose period accepted.
pub const MAX_VERBOSE_HOURS: u32 = 72;

struct UsageLog {
    dir: PathBuf,
    enabled: AtomicBool,
    events: Mutex<Rotating>,
    service: Mutex<Rotating>,
}

static LOG: OnceLock<UsageLog> = OnceLock::new();

/// Opens the usage log in `dir` (created if needed). Call once at service start, before
/// [`record`] or [`ServiceLog`] are used; until then they do nothing.
pub fn init(dir: PathBuf) -> io::Result<()> {
    fs::create_dir_all(&dir)?;
    let enabled = !dir.join(DISABLED_FILE).exists();
    enforce_cap(&dir, CAP, &[]);
    let log = UsageLog {
        events: Mutex::new(Rotating::new(dir.clone(), "usage", "jsonl")),
        service: Mutex::new(Rotating::new(dir.clone(), "service", "log")),
        enabled: AtomicBool::new(enabled),
        dir,
    };
    let _ = LOG.set(log);
    Ok(())
}

/// The usage folder, once [`init`] ran.
pub fn dir() -> Option<&'static Path> {
    LOG.get().map(|l| l.dir.as_path())
}

pub fn enabled() -> bool {
    LOG.get().is_some_and(|l| l.enabled.load(Ordering::Relaxed))
}

/// Turns recording on or off, remembered across restarts. What was saved stays.
pub fn set_enabled(on: bool) -> io::Result<()> {
    let Some(log) = LOG.get() else {
        return Err(io::Error::other("the usage log is not open"));
    };
    if !on {
        record("usage_log", __json!({ "enabled": false }));
    }
    let marker = log.dir.join(DISABLED_FILE);
    if on {
        match fs::remove_file(&marker) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
            _ => {}
        }
    } else {
        fs::write(&marker, b"")?;
    }
    log.enabled.store(on, Ordering::Relaxed);
    if on {
        record("usage_log", __json!({ "enabled": true }));
    }
    Ok(())
}

/// Appends one event: `{"t":"2026-12-17T13:05:22.123Z","ev":<event>,<fields>…}`. Use the
/// [`usage!`](crate::usage!) macro, which compiles to nothing in other builds.
pub fn record(event: &str, fields: Value) {
    let Some(log) = LOG.get().filter(|l| l.enabled.load(Ordering::Relaxed)) else {
        return;
    };
    let mut obj = Map::new();
    obj.insert("t".into(), Value::String(timestamp(SystemTime::now())));
    obj.insert("ev".into(), Value::String(event.to_owned()));
    if let Value::Object(f) = fields {
        obj.extend(f);
    }
    let mut line = scrub(&Value::Object(obj).to_string());
    line.push('\n');
    let mut w = log.events.lock().unwrap_or_else(|e| e.into_inner());
    let _ = w.write(line.as_bytes());
}

/// `2026-12-17T13:05:22.123Z`.
pub fn timestamp(t: SystemTime) -> String {
    let d = t.duration_since(UNIX_EPOCH).unwrap_or_default();
    let u = oxiwg_ipc::utc_time(d.as_secs());
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:03}Z",
        u.year,
        u.month,
        u.day,
        u.hour,
        u.minute,
        u.second,
        d.subsec_millis()
    )
}

// ---- Service log copy ----

/// `MakeWriter` for a `tracing_subscriber::fmt` layer that copies the service log into the
/// usage folder (scrubbed, rotated). Writes nothing while the usage log is off.
#[derive(Debug, Clone, Copy, Default)]
pub struct ServiceLog;

impl Write for ServiceLog {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if let Some(log) = LOG.get().filter(|l| l.enabled.load(Ordering::Relaxed)) {
            let text = scrub(&String::from_utf8_lossy(buf));
            let mut w = log.service.lock().unwrap_or_else(|e| e.into_inner());
            w.write(text.as_bytes())?;
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for ServiceLog {
    type Writer = ServiceLog;
    fn make_writer(&'a self) -> Self::Writer {
        ServiceLog
    }
}

/// A `tracing` layer that records every warning and error as a `log` event, so problems show
/// up in the usage log next to what was going on.
#[derive(Debug, Clone, Copy, Default)]
pub struct WarningsLayer;

impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for WarningsLayer {
    fn on_event(&self, event: &tracing::Event<'_>, _ctx: tracing_subscriber::layer::Context<'_, S>) {
        let level = *event.metadata().level();
        if level > tracing::Level::WARN || !enabled() {
            return;
        }
        let mut fields = Fields::default();
        event.record(&mut fields);
        record(
            "log",
            __json!({
                "level": level.as_str().to_ascii_lowercase(),
                "target": event.metadata().target(),
                "msg": fields.message,
                "fields": fields.rest,
            }),
        );
    }
}

#[derive(Default)]
struct Fields {
    message: String,
    rest: Map<String, Value>,
}

impl tracing::field::Visit for Fields {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        let v = format!("{value:?}");
        if field.name() == "message" {
            self.message = v;
        } else if !field.name().starts_with("log.") {
            // `log.file` & co. (events from the `log` crate) name the source file on the
            // machine that built OxiWG, user folder included; they say nothing useful here.
            self.rest.insert(field.name().to_owned(), Value::String(v));
        }
    }

    fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
        if field.name() == "message" {
            self.message = value.to_owned();
        } else if !field.name().starts_with("log.") {
            self.rest
                .insert(field.name().to_owned(), Value::String(value.to_owned()));
        }
    }
}

// ---- Verbose mode ----

/// Until when verbose (trace-level) logging is on; `None` when off or expired.
pub fn verbose_until() -> Option<SystemTime> {
    let dir = dir()?;
    let secs: u64 = fs::read_to_string(dir.join(VERBOSE_FILE))
        .ok()?
        .trim()
        .parse()
        .ok()?;
    let until = UNIX_EPOCH + Duration::from_secs(secs);
    (until > SystemTime::now()).then_some(until)
}

/// Turns verbose mode on for `hours` (at most [`MAX_VERBOSE_HOURS`]), or off with 0, and
/// returns until when it is on. The service applies it ([`verbose_until`]).
pub fn set_verbose(hours: u32) -> io::Result<Option<SystemTime>> {
    let dir = dir().ok_or_else(|| io::Error::other("the usage log is not open"))?;
    let path = dir.join(VERBOSE_FILE);
    if hours == 0 {
        match fs::remove_file(&path) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
            _ => {}
        }
        record("verbose", __json!({ "on": false }));
        return Ok(None);
    }
    let hours = hours.min(MAX_VERBOSE_HOURS);
    let until = SystemTime::now() + Duration::from_secs(u64::from(hours) * 3600);
    let secs = until.duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
    fs::write(&path, secs.to_string())?;
    record("verbose", __json!({ "on": true, "hours": hours }));
    Ok(Some(until))
}

/// Forgets an expired verbose period (so it doesn't come back with a clock change).
pub fn clear_expired_verbose() {
    if let Some(dir) = dir()
        && dir.join(VERBOSE_FILE).exists()
        && verbose_until().is_none()
    {
        let _ = fs::remove_file(dir.join(VERBOSE_FILE));
        record("verbose", __json!({ "on": false, "expired": true }));
    }
}

/// Folder, size and verbose mode, for the window and the CLI.
pub fn info() -> UsageLogInfo {
    let dir = dir().map(Path::to_path_buf).unwrap_or_default();
    let files = log_files(&dir);
    UsageLogInfo {
        enabled: enabled(),
        dir: dir.display().to_string(),
        files: u32::try_from(files.len()).unwrap_or(u32::MAX),
        total_bytes: files.iter().map(|(_, len, _)| len).sum(),
        cap_bytes: CAP,
        verbose_until: verbose_until(),
    }
}

// ---- Files ----

/// Writes `<prefix>-<day>[-<part>].<ext>` in `dir`, switching files at midnight UTC and past
/// [`PART_MAX`], and keeping the folder under [`CAP`].
struct Rotating {
    dir: PathBuf,
    prefix: &'static str,
    ext: &'static str,
    file: Option<File>,
    name: String,
    day: String,
    part: u32,
    size: u64,
    since_check: u64,
}

impl Rotating {
    fn new(dir: PathBuf, prefix: &'static str, ext: &'static str) -> Self {
        Rotating {
            dir,
            prefix,
            ext,
            file: None,
            name: String::new(),
            day: String::new(),
            part: 0,
            size: 0,
            since_check: 0,
        }
    }

    /// Opens the first part from `part` on with room left.
    fn open(&mut self, day: String, mut part: u32) -> io::Result<()> {
        loop {
            let name = if part == 0 {
                format!("{}-{day}.{}", self.prefix, self.ext)
            } else {
                format!("{}-{day}-{part}.{}", self.prefix, self.ext)
            };
            let path = self.dir.join(&name);
            let size = fs::metadata(&path).map_or(0, |m| m.len());
            if size < PART_MAX {
                let file = OpenOptions::new().create(true).append(true).open(&path)?;
                self.file = Some(file);
                self.name = name;
                self.size = size;
                self.day = day;
                self.part = part;
                return Ok(());
            }
            part += 1;
        }
    }

    fn write(&mut self, buf: &[u8]) -> io::Result<()> {
        let day = day(SystemTime::now());
        if self.file.is_none() || day != self.day || self.size >= PART_MAX {
            let part = if day == self.day && self.size >= PART_MAX {
                self.part + 1
            } else {
                0
            };
            self.file = None;
            self.open(day, part)?;
            enforce_cap(&self.dir, CAP, &[self.name.as_str()]);
        }
        let file = self.file.as_mut().ok_or_else(|| io::Error::other("no file"))?;
        file.write_all(buf)?;
        let n = buf.len() as u64;
        self.size += n;
        self.since_check += n;
        if self.since_check >= CHECK_EVERY {
            self.since_check = 0;
            enforce_cap(&self.dir, CAP, &[self.name.as_str()]);
        }
        Ok(())
    }
}

/// `YYYY-MM-DD` (UTC).
fn day(t: SystemTime) -> String {
    let u = oxiwg_ipc::utc_time(t.duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs()));
    format!("{:04}-{:02}-{:02}", u.year, u.month, u.day)
}

/// Log files in `dir` (`.jsonl`, `.log`) with size and modification time, oldest first.
pub fn log_files(dir: &Path) -> Vec<(PathBuf, u64, SystemTime)> {
    let Ok(entries) = fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut files: Vec<_> = entries
        .filter_map(|e| e.ok())
        .filter(|e| e.file_type().is_ok_and(|t| t.is_file()))
        .filter(|e| {
            let p = e.path();
            matches!(p.extension().and_then(|x| x.to_str()), Some("jsonl" | "log"))
        })
        .filter_map(|e| {
            // Not `e.metadata()`: on Windows that is the folder's copy, which stays as it was when
            // the file was opened while the file is still being written.
            let m = fs::metadata(e.path()).ok()?;
            Some((e.path(), m.len(), m.modified().unwrap_or(UNIX_EPOCH)))
        })
        .collect();
    files.sort_by(|a, b| a.2.cmp(&b.2).then_with(|| a.0.cmp(&b.0)));
    files
}

/// Deletes the oldest log files until the folder is under `cap`, never the ones in `keep`
/// (file names), which are being written.
fn enforce_cap(dir: &Path, cap: u64, keep: &[&str]) {
    let files = log_files(dir);
    let mut total: u64 = files.iter().map(|f| f.1).sum();
    for (path, len, _) in files {
        if total <= cap {
            break;
        }
        let name = path.file_name().and_then(|n| n.to_str()).unwrap_or_default();
        if keep.contains(&name) {
            continue;
        }
        if fs::remove_file(&path).is_ok() {
            total -= len;
        }
    }
}

// ---- Scrubbing ----

/// Cuts public IP addresses to their first half (`203.0.x.x`, `2001:db8:x::`) and replaces
/// anything shaped like a WireGuard key (44 base64 characters ending in `=`) with `<key>`.
/// Private, loopback and link-local addresses stay: they say which network was in use
/// without saying where.
pub fn scrub(text: &str) -> String {
    let text = replace_tokens(
        text,
        |c| c.is_ascii_digit() || c == '.',
        |t| {
            t.parse::<Ipv4Addr>()
                .ok()
                .filter(|ip| is_public(IpAddr::V4(*ip)) && !is_netmask(*ip))
                .map(|ip| {
                    let o = ip.octets();
                    format!("{}.{}.x.x", o[0], o[1])
                })
        },
    );
    let text = replace_tokens(
        &text,
        |c| c.is_ascii_hexdigit() || c == ':',
        |t| {
            if t.matches(':').count() < 2 {
                return None;
            }
            t.parse::<Ipv6Addr>()
                .ok()
                .filter(|ip| is_public(IpAddr::V6(*ip)))
                .map(|ip| {
                    let s = ip.segments();
                    format!("{:x}:{:x}:x::", s[0], s[1])
                })
        },
    );
    let text = replace_tokens(
        &text,
        |c| c.is_ascii_hexdigit() || c == '-' || c == ':',
        |t| {
            let sep = if t.contains('-') { '-' } else { ':' };
            let parts: Vec<&str> = t.split(sep).collect();
            if !parts.iter().all(|p| p.len() == 2) {
                return None;
            }
            match parts.len() {
                // A MAC address: the maker's part (first half) stays, the device's part goes.
                6 => Some(format!(
                    "{}{sep}{}{sep}{}{sep}xx{sep}xx{sep}xx",
                    parts[0], parts[1], parts[2]
                )),
                // A longer byte string, such as a DHCPv6 DUID: it usually ends with a MAC
                // address, so only its type (the first two bytes) stays.
                n if n > 6 => {
                    let mut s = format!("{}{sep}{}", parts[0], parts[1]);
                    for _ in 2..n {
                        s.push(sep);
                        s.push_str("xx");
                    }
                    Some(s)
                }
                _ => None,
            }
        },
    );
    let text = hide_spaced_macs(&text);
    let text = hide_user_folders(&text);
    hide_keys(&hide_host_name(&text))
}

/// MAC addresses written as six bytes with spaces (`d8 bb c1 ad 6f 42`, as in the interface
/// list of Windows' `route print`): the maker's part stays, the device's part goes.
fn hide_spaced_macs(text: &str) -> String {
    const LEN: usize = 17; // "hh hh hh hh hh hh"
    let b = text.as_bytes();
    let is_mac = |i: usize| {
        i + LEN <= b.len()
            && (0..6).all(|k| b[i + 3 * k].is_ascii_hexdigit() && b[i + 3 * k + 1].is_ascii_hexdigit())
            && (0..5).all(|k| b[i + 3 * k + 2] == b' ')
            && (i == 0 || !b[i - 1].is_ascii_alphanumeric())
            && b.get(i + LEN).is_none_or(|c| !c.is_ascii_alphanumeric())
    };
    let mut out = String::with_capacity(text.len());
    let mut last = 0;
    let mut i = 0;
    while i < b.len() {
        if is_mac(i) {
            out.push_str(&text[last..i + 8]);
            out.push_str(" xx xx xx");
            i += LEN;
            last = i;
        } else {
            i += 1;
        }
    }
    out.push_str(&text[last..]);
    out
}

/// `C:\Users\<name>`, `/home/<name>`, `/Users/<name>`: the account name becomes `<user>`
/// (backslashes doubled in JSON are handled too).
fn hide_user_folders(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    loop {
        let found = ["Users", "users", "home"]
            .iter()
            .flat_map(|m| rest.match_indices(m).map(|(i, m)| (i, m.len())))
            .filter(|&(i, len)| {
                let before = rest[..i].chars().next_back();
                let after = rest[i + len..].chars().next();
                matches!(before, Some('\\' | '/')) && matches!(after, Some('\\' | '/'))
            })
            .min();
        let Some((i, len)) = found else {
            out.push_str(rest);
            return out;
        };
        let mut j = i + len;
        let seps = rest[j..].len() - rest[j..].trim_start_matches(['\\', '/']).len();
        j += seps;
        let name_len = rest[j..]
            .find(|c: char| matches!(c, '\\' | '/' | '"' | '\'') || c.is_whitespace())
            .unwrap_or(rest.len() - j);
        out.push_str(&rest[..j]);
        if name_len > 0 {
            out.push_str("<user>");
        }
        rest = &rest[j + name_len..];
    }
}

/// The computer's name, wherever it appears, becomes `<host>`.
fn hide_host_name(text: &str) -> String {
    static HOST: std::sync::OnceLock<Option<String>> = std::sync::OnceLock::new();
    let host = HOST.get_or_init(|| {
        std::env::var("COMPUTERNAME")
            .or_else(|_| std::env::var("HOSTNAME"))
            .ok()
            .or_else(|| std::fs::read_to_string("/etc/hostname").ok())
            .map(|h| h.trim().to_owned())
            // Too short a name would hit ordinary words.
            .filter(|h| h.len() >= 4)
    });
    match host {
        Some(h) => replace_word_ci(text, h, "<host>"),
        None => text.to_owned(),
    }
}

/// Replaces `word` (ASCII case ignored) where it is not part of a longer word.
fn replace_word_ci(text: &str, word: &str, with: &str) -> String {
    let lower = text.to_ascii_lowercase();
    let w = word.to_ascii_lowercase();
    let is_word = |c: Option<char>| c.is_some_and(|c| c.is_ascii_alphanumeric() || c == '_');
    let mut out = String::with_capacity(text.len());
    let mut last = 0;
    let mut from = 0;
    while let Some(k) = lower[from..].find(&w) {
        let i = from + k;
        let end = i + w.len();
        if !is_word(text[..i].chars().next_back()) && !is_word(text[end..].chars().next()) {
            out.push_str(&text[last..i]);
            out.push_str(with);
            last = end;
        }
        from = end;
    }
    out.push_str(&text[last..]);
    out
}

/// Replaces every run of exactly 43 base64 characters followed by `=` (a WireGuard key).
fn hide_keys(text: &str) -> String {
    let b64 = |c: u8| c.is_ascii_alphanumeric() || c == b'+' || c == b'/';
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut copied = 0;
    let mut run = 0;
    for (i, &c) in bytes.iter().enumerate() {
        if b64(c) {
            run += 1;
            continue;
        }
        let next_b64 = bytes.get(i + 1).is_some_and(|&n| b64(n) || n == b'=');
        if c == b'=' && run == 43 && !next_b64 {
            let start = i - 43;
            out.push_str(&text[copied..start]);
            out.push_str("<key>");
            copied = i + 1;
        }
        run = 0;
    }
    out.push_str(&text[copied..]);
    out
}

/// Replaces each maximal run of `is_token` characters for which `f` returns a value. A run
/// touching other letters or digits (part of a longer word) is left alone.
fn replace_tokens(text: &str, is_token: impl Fn(char) -> bool, f: impl Fn(&str) -> Option<String>) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.char_indices().peekable();
    let mut prev: Option<char> = None;
    while let Some((start, c)) = chars.next() {
        if !is_token(c) {
            out.push(c);
            prev = Some(c);
            continue;
        }
        let mut end = start + c.len_utf8();
        let mut last = c;
        while let Some(&(i, c)) = chars.peek() {
            if !is_token(c) {
                break;
            }
            end = i + c.len_utf8();
            last = c;
            chars.next();
        }
        let token = &text[start..end];
        let next = chars.peek().map(|&(_, c)| c);
        let glued = prev.is_some_and(|p| p.is_ascii_alphanumeric())
            || next.is_some_and(|n| n.is_ascii_alphanumeric());
        // Trailing dots end sentences, not addresses.
        let trimmed = token.trim_end_matches('.');
        match (!glued).then(|| f(trimmed)).flatten() {
            Some(r) => {
                out.push_str(&r);
                out.push_str(&token[trimmed.len()..]);
            }
            None => out.push_str(token),
        }
        prev = Some(last);
    }
    out
}

/// `255.255.255.0`, `128.0.0.0`: a network mask (ones, then zeros), which says nothing about
/// where the machine is and is needed to read a routing table.
fn is_netmask(ip: Ipv4Addr) -> bool {
    let n = u32::from(ip);
    n != 0 && n.leading_ones() + n.trailing_zeros() == 32
}

fn is_public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            !(v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_multicast()
                // Carrier-grade NAT, 100.64.0.0/10.
                || (o[0] == 100 && (o[1] & 0xc0) == 64))
        }
        IpAddr::V6(v6) => {
            let s = v6.segments();
            !(v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (s[0] & 0xfe00) == 0xfc00 // unique local
                || (s[0] & 0xffc0) == 0xfe80) // link-local
        }
    }
}

/// A tunnel's `.conf` with nothing secret or identifying: keys removed (public keys cut to
/// their first characters), endpoint host names replaced by a short hash, public addresses
/// cut ([`scrub`]), comments dropped.
pub fn anonymize_conf(conf: &str) -> String {
    let mut out = String::new();
    for line in conf.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('#') || trimmed.starts_with(';') {
            continue;
        }
        let Some((key, value)) = trimmed.split_once('=') else {
            out.push_str(&scrub(trimmed));
            out.push('\n');
            continue;
        };
        let (key, value) = (key.trim(), value.trim());
        let value = match key.to_ascii_lowercase().as_str() {
            "privatekey" | "presharedkey" => "(removed)".to_owned(),
            "publickey" => format!("{}…", value.chars().take(4).collect::<String>()),
            "endpoint" => anonymize_endpoint(value),
            _ => scrub(value),
        };
        out.push_str(&format!("{key} = {value}\n"));
    }
    out
}

fn anonymize_endpoint(value: &str) -> String {
    let (host, port) = match value.rsplit_once(':') {
        Some((h, p)) if p.chars().all(|c| c.is_ascii_digit()) => (h, Some(p)),
        _ => (value, None),
    };
    let bare = host.trim_start_matches('[').trim_end_matches(']');
    let host = if bare.parse::<IpAddr>().is_ok() {
        scrub(host)
    } else {
        // FNV-1a: the same host gets the same name in every file of one export.
        let hash = bare
            .to_ascii_lowercase()
            .bytes()
            .fold(0xcbf2_9ce4_8422_2325u64, |h, b| {
                (h ^ u64::from(b)).wrapping_mul(0x100_0000_01b3)
            });
        format!("host-{:08x}", hash as u32)
    };
    match port {
        Some(p) => format!("{host}:{p}"),
        None => host,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scrubs_public_addresses_and_keys() {
        assert_eq!(
            scrub("endpoint 203.0.113.7:51820 via 192.168.1.1, dns 10.0.0.1."),
            "endpoint 203.0.x.x:51820 via 192.168.1.1, dns 10.0.0.1."
        );
        assert_eq!(scrub("peer [2001:db8:1:2::5]:51820"), "peer [2001:db8:x::]:51820");
        assert_eq!(
            scrub("fe80::1 and fd00::2 and ::1"),
            "fe80::1 and fd00::2 and ::1"
        );
        assert_eq!(scrub("cgnat 100.100.1.2"), "cgnat 100.100.1.2");
        assert_eq!(
            scrub("key=xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg= done"),
            "key=<key> done"
        );
        // Versions, times and words stay.
        assert_eq!(
            scrub("v0.1.0 at 13:05:22 on host8.8.8.8x"),
            "v0.1.0 at 13:05:22 on host8.8.8.8x"
        );
        assert_eq!(scrub(r#"{"ip":"8.8.8.8"}"#), r#"{"ip":"8.8.x.x"}"#);
        // MAC addresses keep their maker's half; times and GUID-like runs stay.
        assert_eq!(
            scrub("Wi-Fi  00-00-5E-00-53-2A up, lladdr 02:6f:78:69:77:67 at 13:05:22"),
            "Wi-Fi  00-00-5E-xx-xx-xx up, lladdr 02:6f:78:xx:xx:xx at 13:05:22"
        );
        assert_eq!(scrub("guid 5d0e8f5a-0b2c-4f2e"), "guid 5d0e8f5a-0b2c-4f2e");
    }

    #[test]
    fn scrubs_spaced_macs_and_duids() {
        // `route print`'s interface list.
        assert_eq!(
            scrub(" 22...00 00 5e 00 53 2a ......Realtek PCIe GbE Family Controller"),
            " 22...00 00 5e xx xx xx ......Realtek PCIe GbE Family Controller"
        );
        // A DHCPv6 DUID ends with a MAC address.
        assert_eq!(
            scrub("DUID . . : 00-01-00-01-31-C3-B6-43-00-00-5E-00-53-2A"),
            "DUID . . : 00-01-xx-xx-xx-xx-xx-xx-xx-xx-xx-xx-xx-xx"
        );
        // Five or seven spaced bytes, or bytes glued to words, are not MAC addresses.
        assert_eq!(scrub("ab cd ef 01 23"), "ab cd ef 01 23");
        assert_eq!(scrub("x0 00 5e 00 53 2a"), "x0 00 5e 00 53 2a");
    }

    #[test]
    fn keeps_network_masks() {
        assert_eq!(
            scrub("0.0.0.0  128.0.0.0  On-link  10.0.0.2  mask 255.255.255.0, 240.0.0.0"),
            "0.0.0.0  128.0.0.0  On-link  10.0.0.2  mask 255.255.255.0, 240.0.0.0"
        );
        // A public address is still cut, even one that starts with ones.
        assert_eq!(scrub("203.0.113.1 and 128.0.0.1"), "203.0.x.x and 128.0.x.x");
    }

    #[test]
    fn hides_user_folders_and_host() {
        assert_eq!(
            hide_user_folders(r#"{"f":"C:\\Users\\alice\\.cargo\\x.rs"} C:\Users\alice\a /home/alice/b"#),
            r#"{"f":"C:\\Users\\<user>\\.cargo\\x.rs"} C:\Users\<user>\a /home/<user>/b"#
        );
        assert_eq!(hide_user_folders("Users of /home"), "Users of /home");
        // The word on its own doesn't stop the search.
        assert_eq!(
            hide_user_folders("home router, Users: /home/alice/a"),
            "home router, Users: /home/<user>/a"
        );
        assert_eq!(
            replace_word_ci("Host Name: WONDERLAND, wonderlands", "Wonderland", "<host>"),
            "Host Name: <host>, wonderlands"
        );
    }

    #[test]
    fn anonymizes_a_conf() {
        let conf = "[Interface]\n# home\nPrivateKey = yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=\n\
                    Address = 10.0.0.2/32\n\n[Peer]\nPublicKey = xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=\n\
                    PresharedKey = abc\nEndpoint = vpn.example.com:51820\nAllowedIPs = 0.0.0.0/0, 8.8.8.8/32\n";
        let a = anonymize_conf(conf);
        assert!(!a.contains("yAnz") && !a.contains("abc") && !a.contains("example"));
        assert!(!a.contains("# home"));
        assert!(a.contains("PublicKey = xTIB…"));
        assert!(a.contains("Address = 10.0.0.2/32"));
        assert!(a.contains("AllowedIPs = 0.0.0.0/0, 8.8.x.x/32"));
        assert!(a.contains("Endpoint = host-") && a.contains(":51820"));
        assert_eq!(anonymize_endpoint("198.51.100.4:443"), "198.51.x.x:443");
    }

    #[test]
    fn rotation_and_cap() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let dir = std::env::temp_dir().join(format!("oxiwg-usage-{}-{nanos}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        // Old files beyond the cap go, the one being written stays.
        for (i, name) in [
            "usage-2026-01-01.jsonl",
            "usage-2026-01-02.jsonl",
            "usage-2026-01-03.jsonl",
        ]
        .iter()
        .enumerate()
        {
            fs::write(dir.join(name), vec![b'x'; 100]).unwrap();
            let t = UNIX_EPOCH + Duration::from_secs(1_700_000_000 + i as u64);
            File::options()
                .write(true)
                .open(dir.join(name))
                .unwrap()
                .set_modified(t)
                .unwrap();
        }
        fs::write(dir.join("verbose-until"), "1").unwrap();
        enforce_cap(&dir, 150, &["usage-2026-01-01.jsonl"]);
        let left: Vec<String> = log_files(&dir)
            .iter()
            .map(|f| f.0.file_name().unwrap().to_string_lossy().into_owned())
            .collect();
        assert_eq!(left, ["usage-2026-01-01.jsonl"]);
        assert!(dir.join("verbose-until").exists());

        let mut r = Rotating::new(dir.clone(), "service", "log");
        r.write(b"hello\n").unwrap();
        let today = day(SystemTime::now());
        assert_eq!(
            fs::read(dir.join(format!("service-{today}.log"))).unwrap(),
            b"hello\n"
        );
        // A full part continues in the next one.
        r.size = PART_MAX;
        r.write(b"more\n").unwrap();
        assert_eq!(
            fs::read(dir.join(format!("service-{today}-1.log"))).unwrap(),
            b"more\n"
        );
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn timestamps() {
        let t = UNIX_EPOCH + Duration::from_millis(1_797_456_905_042);
        assert_eq!(timestamp(t), "2026-12-16T21:35:05.042Z");
    }
}
