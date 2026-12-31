//! What the commands print.

use std::time::{Duration, SystemTime};

use oxiwg_server::{Backup, Device, Isolation, Overview, Settings, Status, utc_time};

/// There is no systemd, or its service was turned off.
pub const UNATTENDED: &str = "Nothing is running to switch devices to their new keys, pause the ones that \
     expire and keep them isolated: leave `oxiwg-server watch` running.";

pub fn list<T: ToString>(items: &[T]) -> String {
    items
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(", ")
}

fn plural(n: u64, unit: &str) -> String {
    format!("{n} {unit}{} ago", if n == 1 { "" } else { "s" })
}

pub fn ago(elapsed: Duration) -> String {
    let secs = elapsed.as_secs();
    match secs {
        0..60 => "just now".into(),
        60..3_600 => plural(secs / 60, "minute"),
        3_600..86_400 => plural(secs / 3_600, "hour"),
        _ => plural(secs / 86_400, "day"),
    }
}

pub fn bytes(n: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let (mut value, mut unit) = (n as f64, 0);
    while value >= 1000.0 && unit + 1 < UNITS.len() {
        value /= 1000.0;
        unit += 1;
    }
    if unit == 0 || value >= 100.0 {
        format!("{value:.0} {}", UNITS[unit])
    } else {
        format!("{value:.1} {}", UNITS[unit])
    }
}

fn state(d: &Device, up: bool, now: SystemTime) -> String {
    match d.status {
        Status::Paused => return "paused".into(),
        Status::NotRunning => return "in the file, not running".into(),
        Status::OnlyRunning => return "running, not in the file".into(),
        Status::Active => {}
    }
    match d.seen.map(|t| now.duration_since(t).unwrap_or_default()) {
        _ if d.is_connected(now) => "connected".into(),
        Some(e) => format!("seen {}", ago(e)),
        None if up => "not seen yet".into(),
        None => "-".into(),
    }
}

pub fn overview(interface: &str, o: &Overview, now: SystemTime) -> String {
    let up = o.up == Some(true);
    let mut out = format!(
        "{interface}: {}, {}",
        match o.up {
            Some(true) => "up",
            Some(false) => "down",
            None => "file only",
        },
        if o.addresses.is_empty() {
            "no address".into()
        } else {
            list(&o.addresses)
        }
    );
    if let Some(port) = o.listen_port {
        out += &format!(", port {port}");
    }
    out.push('\n');
    if o.devices.is_empty() {
        return out + "no devices yet\n";
    }
    let name = |d: &Device| {
        let key = || format!("({}...)", &d.public_key.to_string()[..8]);
        d.name.clone().unwrap_or_else(key)
    };
    let width =
        |f: &dyn Fn(&Device) -> String| o.devices.iter().map(|d| f(d).chars().count()).max().unwrap_or(0);
    let first_ip = |d: &Device| d.allowed_ips.first().map_or("-".into(), |n| n.addr().to_string());
    let (names, ips) = (width(&name), width(&first_ip));
    // By person, in the order of the file; first the ones of nobody.
    let mut people: Vec<Option<&str>> = vec![None];
    for d in &o.devices {
        if !people.contains(&d.person.as_deref()) {
            people.push(d.person.as_deref());
        }
    }
    let grouped = people.iter().flat_map(|person| {
        let of_person = o.devices.iter().filter(move |d| d.person.as_deref() == *person);
        of_person
            .enumerate()
            .map(move |(i, d)| (person.filter(|_| i == 0), d))
    });
    for (person, d) in grouped {
        if let Some(person) = person {
            out += &format!("{person}:\n");
        }
        let mut line = format!(
            "  {:names$}  {:ips$}  {}",
            name(d),
            first_ip(d),
            state(d, up, now)
        );
        if let Some(l) = d.live.as_ref().filter(|l| l.sent + l.received > 0) {
            // Seen from the device.
            line += &format!(", down {}, up {}", bytes(l.sent), bytes(l.received));
        }
        if let Some(date) = &d.expires {
            let verb = if d.expired { "expired" } else { "expires" };
            line += &format!(", {verb} {date}");
        }
        if d.new_keys.is_some() {
            line += ", new keys not used yet";
        }
        if let Some(days) = d.unused {
            line += &format!(", UNUSED for {days} days");
        }
        if let Some(days) = d.old_keys {
            line += &format!(", keys {days} days old");
        }
        if d.has_preshared_key == Some(false) {
            line += ", no preshared key";
        }
        out += line.trim_end();
        out.push('\n');
    }
    let count = |f: &dyn Fn(&&Device) -> bool| o.devices.iter().filter(f).count();
    if o.isolation_missing {
        out += "\nThe devices are NOT isolated: the firewall doesn't have the rules. `oxiwg-server isolate` puts \
                them back or says why it can't.\n";
    }
    if o.unattended {
        out += &format!("\n{UNATTENDED}\n");
    }
    if count(&|d| d.unused.is_some()) > 0 {
        out += "\nIf nobody needs an unused device, pause or remove it: its keys still open the VPN.\n";
    }
    if count(&|d| d.old_keys.is_some()) > 0 {
        out += "\nChange old keys with `rotate <device> --keep-old`, which doesn't cut the device.\n";
    }
    if count(&|d| d.has_preshared_key == Some(false)) > 0 {
        out += "\nDevices without a preshared key get one when you rotate them.\n";
    }
    if count(&|d| d.status == Status::OnlyRunning) > 0 {
        out += "\nDevices that are running but not in the file will be gone after a restart.\n";
    }
    if count(&|d| d.status == Status::NotRunning) > 0 {
        out += &format!(
            "\nDevices not running yet will come up with `systemctl restart wg-quick@{interface}`.\n"
        );
    }
    if o.saves_config {
        out +=
            "\nSaveConfig is on: turn it off with `oxiwg-server setup --save-config off` to make changes.\n";
    }
    out
}

pub fn settings(s: &Settings, listen_port: Option<u16>) -> String {
    let none = |s: String| if s.is_empty() { "none".into() } else { s };
    let endpoint = match (&s.endpoint, listen_port) {
        (Some(e), Some(port)) if e.port.is_none() => format!("{e}, port {port}"),
        (Some(e), _) => e.to_string(),
        (None, _) => "not set (--endpoint)".into(),
    };
    let days = |n: u16| if n == 0 { "off".into() } else { format!("{n} days") };
    format!(
        "New devices get:\n  endpoint     {endpoint}\n  dns          {}\n  allowed-ips  {}\n  mtu          {}\n  \
         keepalive    {}\nWarnings:\n  warn-unused  {}\n  warn-keys    {}\nBetween devices:\n  \
         isolate      {}\n",
        none(list(&s.dns)),
        list(&s.allowed_ips),
        s.mtu.map_or("auto".into(), |m| m.to_string()),
        if s.keepalive == 0 {
            "off".into()
        } else {
            format!("{} s", s.keepalive)
        },
        days(s.warn_unused),
        days(s.warn_keys),
        match s.isolate {
            Isolation::Off => "off: they can reach each other",
            Isolation::People => "people: only the ones of the same person reach each other",
            Isolation::Devices => "devices: they can't reach each other",
        },
    )
}

pub fn backups(all: &[Backup]) -> String {
    if all.is_empty() {
        return "no backups yet\n".into();
    }
    let width = all.iter().map(|b| b.id.chars().count()).max().unwrap_or(0);
    let line = |b: &Backup| {
        let what = match &b.before {
            Some(change) => format!("before: {change}"),
            None => "saved by you".into(),
        };
        format!("  {:width$}  {} UTC  {what}\n", b.id, utc_time(b.time))
    };
    all.iter().map(line).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn readable_amounts() {
        let sizes = [0, 999, 1_500, 250_000_000, 1_234_567_890].map(bytes);
        assert_eq!(sizes, ["0 B", "999 B", "1.5 KB", "250 MB", "1.2 GB"]);
        let times = [5, 60, 7_200, 200_000].map(|s| ago(Duration::from_secs(s)));
        assert_eq!(times, ["just now", "1 minute ago", "2 hours ago", "2 days ago"]);
    }
}
