use std::io::{self, IsTerminal, Write};
use std::path::Path;
use std::process::ExitCode;
use std::time::{Duration, Instant, SystemTime};

use oxiwg_server::{Admin, Applied, Details, Plan, Settings, Status};

use crate::args::Args;
use crate::qr::Qr;
use crate::{show, ssh};

const USAGE: &str = "\
Manages the devices of a WireGuard server that runs with wg-quick. Run it with sudo.

usage: oxiwg-server [-i <interface>] <command>

devices:
  list                      devices, last time seen and traffic since the interface started
  add <name> [--ip <ip>] [--person <name>] [--expires <date>]
                            new device: keys, a free address and its QR code
  rotate <device>           new keys and QR code; the old ones stop working at once
  rotate <device> --keep-old  the old ones work until the device connects with the new ones
  rotate <device> --cancel  discard new keys that it hasn't used yet
  pause <device>            disconnect it and keep it for later
  resume <device>
  remove <device>
  rename <device> <name>
  person <device> <name|none>  whose it is; `list` groups them
  expire <device> <date|30d|never>  last day it can connect (UTC); then it is paused
  pause|resume|remove --person <name>  all the devices of a person
A <device> is its name, its address or the start of its public key.

backups (one is taken before every change):
  undo                      take back the last change, then the one before...
  backup <name>             save a copy that is kept until you delete it
  backups                   list them
  restore <number|name>     go back to one of them
  delete-backup <name>

server:
  watch [--once]            switch devices that connect with new keys, pause the ones that expire
                            and keep them isolated; with systemd, it runs on its own when needed
  isolate                   put the isolation rules back in the firewall, if `setup` asks for them
  setup                     show what new devices get
  setup --endpoint <host[:port]>  public name or address of this server
        --dns <ip,...>|none   --allowed-ips <net,...>   --mtu <n>|auto
        --keepalive <seconds>|off   --save-config off
        --warn-unused <days>|off   --warn-keys <days>|off   when `list` warns about a device
        --isolate people|devices|off  each person's devices, or each device, can't reach the others
  panel [--port <n>]        web panel, only for this SSH session (port 8765):
                            ssh -t -L 8765:127.0.0.1:8765 <server> sudo oxiwg-server panel

options:
  --conf         with add and rotate, print the configuration as text instead of a QR code
                 (--conf --qr prints both). `ssh server sudo oxiwg-server add pc --conf > pc.conf`
  --dry-run      show what would change and do nothing
  -y, --yes      don't ask
  -i, --interface <name>    needed if /etc/wireguard has more than one
  --config-dir <dir>        work on a copy of the .conf in another folder, to practice; never
                            touches the running interface

Private keys of the devices are shown once and never saved on the server.";

type Result<T = ()> = std::result::Result<T, String>;

pub fn main() -> ExitCode {
    let result = Args::parse(std::env::args().skip(1)).and_then(|args| run(&args));
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("oxiwg-server: {e}");
            ExitCode::FAILURE
        }
    }
}

fn text<E: std::fmt::Display>(e: E) -> String {
    e.to_string()
}

/// Prints to stdout; a closed pipe (`| head`) is not worth a panic.
fn print(text: &str) {
    let mut out = io::stdout().lock();
    let _ = out.write_all(text.as_bytes()).and_then(|()| out.flush());
}

fn admin(args: &Args) -> Result<Admin> {
    let interface = args.option("--interface");
    let admin = match args.option("--config-dir") {
        Some(dir) => Admin::file_only(Path::new(dir), interface),
        None => Admin::system(interface),
    };
    admin.map_err(hint_root)
}

fn hint_root(e: oxiwg_server::Error) -> String {
    let denied = matches!(&e, oxiwg_server::Error::File { source, .. }
        if source.kind() == io::ErrorKind::PermissionDenied);
    if denied {
        format!("{e}. Try with sudo")
    } else {
        e.to_string()
    }
}

fn run(args: &Args) -> Result {
    if args.flag("--version") {
        print(concat!("oxiwg-server ", env!("CARGO_PKG_VERSION"), "\n"));
        return Ok(());
    }
    let words: Vec<&str> = args.words.iter().map(String::as_str).collect();
    if args.flag("--help") || matches!(words[..], [] | ["help"]) {
        print(&format!("{USAGE}\n"));
        return Ok(());
    }
    const CHANGE: &[&str] = &["--dry-run", "--yes"];
    const KEYS: &[&str] = &["--dry-run", "--yes", "--conf", "--qr"];
    match words[..] {
        ["list"] => {
            args.only(&[])?;
            let admin = admin(args)?;
            let overview = admin.overview().map_err(hint_root)?;
            print(&show::overview(admin.interface(), &overview, SystemTime::now()));
            Ok(())
        }
        ["add", name] => {
            args.only(&[KEYS, &["--ip", "--person", "--expires"]].concat())?;
            let ips = match args.option("--ip") {
                Some(ips) => values(ips, "--ip")?,
                None => Vec::new(),
            };
            let admin = admin(args)?;
            let details = Details {
                name: None,
                person: args.option("--person"),
                expires: args.option("--expires"),
            };
            let plan = admin.plan_add(name, &ips, details).map_err(hint_root)?;
            commit(args, &admin, &plan, None)?;
            warn_unattended(args, &admin)
        }
        ["rotate", device] => {
            args.only(&[KEYS, &["--keep-old", "--cancel"]].concat())?;
            let admin = admin(args)?;
            if args.flag("--cancel") {
                args.only(&[CHANGE, &["--cancel"]].concat())?;
                let plan = admin.plan_cancel_rotation(device).map_err(hint_root)?;
                return commit(args, &admin, &plan, None);
            }
            if args.flag("--keep-old") {
                let plan = admin.plan_rotate_keeping_old(device).map_err(hint_root)?;
                commit(args, &admin, &plan, None)?;
                if !args.flag("--dry-run") {
                    eprintln!(
                        "The old keys work until the device connects with the new ones. Then it gets its \
                         address, and the old ones stop working."
                    );
                }
                return warn_unattended(args, &admin);
            }
            let plan = admin.plan_rotate(device).map_err(hint_root)?;
            let ask = "It will be disconnected until it gets the new configuration.";
            commit(args, &admin, &plan, Some(ask))
        }
        ["pause", device] => {
            args.only(CHANGE)?;
            let admin = admin(args)?;
            commit(args, &admin, &admin.plan_pause(device).map_err(hint_root)?, None)
        }
        ["resume", device] => {
            args.only(CHANGE)?;
            let admin = admin(args)?;
            commit(args, &admin, &admin.plan_resume(device).map_err(hint_root)?, None)
        }
        ["remove", device] => {
            args.only(CHANGE)?;
            let admin = admin(args)?;
            let plan = admin.plan_remove(device).map_err(hint_root)?;
            commit(
                args,
                &admin,
                &plan,
                Some("It will not be able to connect any more."),
            )
        }
        ["rename", device, name] => {
            args.only(CHANGE)?;
            let admin = admin(args)?;
            commit(
                args,
                &admin,
                &admin.plan_rename(device, name).map_err(hint_root)?,
                None,
            )
        }
        ["person", device, person] => {
            args.only(CHANGE)?;
            let details = Details {
                person: Some(person),
                ..Details::default()
            };
            let admin = admin(args)?;
            let plan = admin.plan_edit(device, details).map_err(hint_root)?;
            commit(args, &admin, &plan, None)
        }
        ["expire", device, date] => {
            args.only(CHANGE)?;
            let details = Details {
                expires: Some(date),
                ..Details::default()
            };
            let admin = admin(args)?;
            let plan = admin.plan_edit(device, details).map_err(hint_root)?;
            commit(args, &admin, &plan, None)?;
            warn_unattended(args, &admin)
        }
        [verb @ ("pause" | "resume" | "remove")] if args.option("--person").is_some() => {
            args.only(&[CHANGE, &["--person"]].concat())?;
            let person = args.option("--person").expect("just checked");
            let admin = admin(args)?;
            let plan = match verb {
                "pause" => admin.plan_pause_person(person),
                "resume" => admin.plan_resume_person(person),
                _ => admin.plan_remove_person(person),
            };
            let ask = "They will not be able to connect any more.";
            let ask = (verb == "remove").then_some(ask);
            commit(args, &admin, &plan.map_err(hint_root)?, ask)
        }
        ["undo"] => {
            args.only(&["--dry-run", "--yes", "--force"])?;
            let admin = admin(args)?;
            let plan = admin.plan_undo(args.flag("--force")).map_err(|e| match e {
                oxiwg_server::Error::EditedSince { .. } => format!("{e}. Use --force to do it anyway"),
                e => hint_root(e),
            })?;
            commit(
                args,
                &admin,
                &plan,
                Some("The file goes back to how it was before."),
            )?;
            if !args.flag("--dry-run") {
                let path = admin.undone_path();
                eprintln!("The file as it was until now is in {}", path.display());
            }
            Ok(())
        }
        ["backup", name] => {
            args.only(&[])?;
            admin(args)?.save_backup(name).map_err(hint_root)?;
            eprintln!("saved backup {name}");
            Ok(())
        }
        ["backups"] => {
            args.only(&[])?;
            print(&show::backups(&admin(args)?.backups().map_err(hint_root)?));
            Ok(())
        }
        ["restore", backup] => {
            args.only(CHANGE)?;
            let admin = admin(args)?;
            let plan = admin.plan_restore(backup).map_err(hint_root)?;
            let ask = "Devices added since will be gone, and rotated ones go back to their old keys.";
            commit(args, &admin, &plan, Some(ask))
        }
        ["delete-backup", name] => {
            args.only(&["--yes"])?;
            let admin = admin(args)?;
            confirm(args, &format!("Delete backup {name}? It can't be recovered."))?;
            admin.delete_backup(name).map_err(hint_root)?;
            eprintln!("deleted backup {name}");
            Ok(())
        }
        ["isolate"] => {
            args.only(&[])?;
            admin(args)?.keep_isolated().map_err(hint_root)
        }
        ["watch"] => {
            args.only(&["--once"])?;
            watch(&admin(args)?, args.flag("--once"))
        }
        ["setup"] => setup(args),
        ["panel"] => panel(args),
        [command, ..] => Err(format!(
            "`{command}` isn't used like that; see `oxiwg-server --help`"
        )),
        [] => unreachable!("handled above"),
    }
}

/// If the change needs something to happen later and the server can't do it on its own.
fn warn_unattended(args: &Args, admin: &Admin) -> Result {
    if !args.flag("--dry-run") && admin.overview().map_err(hint_root)?.unattended {
        eprintln!("{}", show::UNATTENDED);
    }
    Ok(())
}

/// How often to look if a device has connected with its new keys. Until then it has no Internet.
const LOOK_EVERY: Duration = Duration::from_secs(2);
/// Something may empty the firewall, like reloading its service.
const KEEP_ISOLATED_EVERY: Duration = Duration::from_secs(15);
const AFTER_ERROR: Duration = Duration::from_secs(10);

fn watch(admin: &Admin, once: bool) -> Result {
    let act = || -> std::result::Result<bool, oxiwg_server::Error> {
        if let Some(plan) = admin.plan_due()? {
            admin.commit(&plan)?;
            eprintln!("{}: done", plan.action);
        }
        admin.nothing_due()
    };
    let (mut remembered, mut isolated) = (None, None);
    loop {
        if isolated.is_none_or(|t: Instant| t.elapsed() > KEEP_ISOLATED_EVERY) {
            match admin.keep_isolated() {
                Err(e) if once => return Err(hint_root(e)),
                Err(e) => eprintln!("isolation: {e}; trying again"),
                Ok(()) => {}
            }
            isolated = Some(Instant::now());
        }
        // While it runs anyway: every hour, what `list` would write down.
        if remembered.is_none_or(|t: Instant| t.elapsed() > Duration::from_secs(3_600)) {
            let _ = admin.remember();
            remembered = Some(Instant::now());
        }
        match act() {
            Ok(true) => return Ok(()),
            Ok(false) if once => return Ok(()),
            Ok(false) => std::thread::sleep(LOOK_EVERY),
            Err(e) if once => return Err(hint_root(e)),
            // Someone may be changing the file right now.
            Err(e) => {
                eprintln!("{e}; trying again");
                std::thread::sleep(AFTER_ERROR);
            }
        }
    }
}

/// A comma-separated list.
fn values<T: std::str::FromStr>(list: &str, option: &str) -> Result<Vec<T>> {
    list.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.parse().map_err(|_| format!("{option}: `{s}` is not valid")))
        .collect()
}

fn setup(args: &Args) -> Result {
    args.only(&[
        "--endpoint",
        "--dns",
        "--allowed-ips",
        "--mtu",
        "--keepalive",
        "--warn-unused",
        "--warn-keys",
        "--isolate",
        "--save-config",
        "--dry-run",
        "--yes",
    ])?;
    let admin = admin(args)?;
    let old = admin.settings().map_err(hint_root)?;
    let mut new = old.clone();
    for option in [
        "--endpoint",
        "--dns",
        "--allowed-ips",
        "--mtu",
        "--keepalive",
        "--warn-unused",
        "--warn-keys",
        "--isolate",
    ] {
        if let Some(value) = args.option(option) {
            new.set(&option[2..], value)?;
        }
    }
    if let Some(v) = args.option("--save-config") {
        if v != "off" {
            return Err("--save-config can only be turned off".into());
        }
        match admin.plan_stop_saving().map_err(hint_root)? {
            Some(plan) => commit(args, &admin, &plan, None)?,
            None => eprintln!("SaveConfig is already off"),
        }
    }
    if new != old && !args.flag("--dry-run") {
        admin.save_settings(&new).map_err(hint_root)?;
    }
    show_setup(&admin, &new)
}

fn show_setup(admin: &Admin, settings: &Settings) -> Result {
    let port = admin.overview().map_err(hint_root)?.listen_port;
    print(&show::settings(settings, port));
    Ok(())
}

/// Port of the web panel. Not one that other programs on a server usually take.
const PANEL_PORT: u16 = 8765;

fn panel(args: &Args) -> Result {
    args.only(&["--port"])?;
    let port = match args.option("--port") {
        Some(p) => p.parse().map_err(|_| "--port is a number from 1 to 65535")?,
        None => PANEL_PORT,
    };
    // Now, and not at the first click, is when to say that something is missing.
    let admin = admin(args)?;
    admin.overview().map_err(hint_root)?;
    let interface = admin.interface().to_owned();
    let dir = args.option("--config-dir").map(str::to_owned);
    let open = {
        let interface = interface.clone();
        move || match &dir {
            Some(dir) => Admin::file_only(Path::new(dir), Some(&interface)),
            None => Admin::system(Some(&interface)),
        }
    };
    let panel = oxiwg_server_panel::Panel::bind(port, open, ssh::client())
        .map_err(|e| format!("port {port}: {e}. Choose another one with --port"))?;
    print(&format!(
        "Panel for {interface}. Open it in the browser of the device you use SSH on:\n\n  {}\n\n\
         It needs an SSH connection with -L {port}:127.0.0.1:{port}. Only that link opens it.\n\
         Ctrl+C closes it, and so do {} minutes without use.\n",
        panel.url(),
        oxiwg_server_panel::IDLE.as_secs() / 60,
    ));
    panel.serve();
    eprintln!("panel closed");
    Ok(())
}

fn confirm(args: &Args, question: &str) -> Result {
    if args.flag("--yes") {
        return Ok(());
    }
    if !io::stdin().is_terminal() {
        return Err(format!("{question} Use --yes to go on"));
    }
    eprint!("{question} Go on? [y/N] ");
    let mut answer = String::new();
    io::stdin().read_line(&mut answer).map_err(text)?;
    match answer.trim().to_ascii_lowercase().as_str() {
        "y" | "yes" | "s" | "si" | "sí" => Ok(()),
        _ => Err("nothing was changed".into()),
    }
}

/// The device this SSH session comes through, if the change disconnects it.
fn cuts_this_session(admin: &Admin, plan: &Plan) -> Option<String> {
    let client = ssh::client()?;
    let overview = admin.overview().ok()?;
    let device = overview.devices.into_iter().find(|d| {
        d.status == Status::Active
            && d.allowed_ips
                .iter()
                .any(|n| n.prefix_len() > 0 && n.contains(&client))
    })?;
    let removed = plan
        .steps
        .iter()
        .any(|s| matches!(s, oxiwg_server::Step::RemovePeer(k) if *k == device.public_key));
    removed.then(|| device.name.unwrap_or_else(|| client.to_string()))
}

fn terminal_width() -> Option<usize> {
    let size = rustix::termios::tcgetwinsize(io::stdout()).ok()?;
    Some(usize::from(size.ws_col)).filter(|w| *w > 0)
}

/// Asks what has to be asked, makes the change and shows the new configuration, if there is one.
fn commit(args: &Args, admin: &Admin, plan: &Plan, warning: Option<&str>) -> Result {
    if args.flag("--dry-run") {
        let mut out = format!(
            "{} (not done)\n\nin {}:\n",
            plan.action,
            admin.conf_path().display()
        );
        for line in plan.diff() {
            out += &format!("  {line}\n");
        }
        if !plan.steps.is_empty() {
            out += &format!("\non {}, if it is up:\n", admin.interface());
            for step in &plan.steps {
                out += &format!("  {step}\n");
            }
        }
        print(&out);
        return Ok(());
    }

    // Everything that could go wrong with showing the keys, before they exist anywhere: they
    // are shown only once.
    let mut qr = None;
    let mut conf = args.flag("--conf");
    if let Some(client) = &plan.client {
        let terminal = io::stdout().is_terminal();
        // Redirected to a file, what makes sense is the text.
        conf |= !terminal && !args.flag("--qr");
        if args.flag("--qr") || !conf {
            let code = Qr::new(&client.text)?;
            if let Some(columns) = terminal_width().filter(|w| terminal && *w < code.width()) {
                return Err(format!(
                    "the QR code needs {} columns and this terminal has {columns}: make the text smaller or turn \
                     the phone, or use --conf to get text. Nothing was changed",
                    code.width()
                ));
            }
            qr = Some(code);
        }
    }

    if let Some(device) = cuts_this_session(admin, plan) {
        confirm(
            args,
            &format!("You are connected to this server through {device}: this will cut you off."),
        )?;
    } else if let Some(warning) = warning {
        confirm(args, &format!("{}: {warning}", plan.action))?;
    }

    let applied = admin.commit(plan).map_err(hint_root)?;
    eprintln!(
        "{}: done{}",
        plan.action,
        match applied {
            Applied::Live => "",
            Applied::InterfaceDown => " (the interface is down; it will take effect when it starts)",
            Applied::FileOnly => " (only in the file)",
        }
    );
    if let Some(client) = &plan.client {
        if let Some(qr) = qr {
            print(&qr.draw());
        }
        if conf {
            print(&client.text);
        }
        eprintln!("This is the only time it is shown. If it gets lost, use `rotate` again.");
    }
    Ok(())
}
