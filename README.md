# OxiWG

A WireGuard client for Windows, macOS and Linux, written in Rust.

OxiWG is inspired by [WireGuide](https://github.com/korjwl1/wireguide), but it is a separate
project that goes its own way: its own engines (kernel, userspace and a layer-2 TAP engine so that
corporate IPsec/SSL VPN clients keep working inside the tunnel), its own service and interface, and
features WireGuide doesn't have.

> **Status:** personal, experimental project. It works on Linux and Windows; macOS support is written but still being tested on real machines. Expect rough edges.

![The OxiWG window with a connected tunnel](docs/images/window-connected.png)

## Features

- **Light native app.** A tray icon plus a window that only exists while it is open (no WebView). It
  renders on the GPU and falls back to software rendering, or you can pick _Light mode_ in Settings.
- **Import, create and edit tunnels.** Open standard WireGuard `.conf` files (file picker or drag and
  drop), or create a new tunnel with freshly generated keys.
- **Kill switch.** Blocks all traffic outside the tunnel while it is up, so nothing leaks if the tunnel
  drops.
- **DNS protection.** DNS queries only go to the tunnel's DNS servers (on automatically for full tunnels).
- **IPv6 leak protection.** When a tunnel carries all IPv4 traffic but no IPv6, IPv6 is blocked outside
  the tunnel, so programs can't go around it.
- **Allow local network** (optional, off by default). Reach printers, NAS and other devices on your LAN
  while connected.
- **Let other VPNs through.** If you also run another VPN client (for example a corporate IPsec or SSL
  VPN), let its adapter through the kill switch and DNS protection. Adapters of common VPN clients are
  marked "(VPN client)" in the list.
- **Automatic reconnect** when the handshake stops.
- **Live stats.** Download/upload speed graph, last handshake, latency to a host you choose, and where
  packets get lost: in your own network, on the way to the server or past it.
- **Notifications** when a tunnel loses its server, when it is back and when something fails.
- **Connection history**, **network routes** viewer and **logs**.
- **DNS leak test.** Shows whether your DNS queries go through the tunnel, both locally and with an
  online test.
- **Diagnostics report.** One text file with everything needed for a bug report, with no private keys.
- **Crash reports, kept local.** If OxiWG crashes, what happened is saved on your computer and shown the
  next time you open the window. OxiWG has no telemetry: nothing is ever sent anywhere.
- **Usage-log build (optional).** A separate build that keeps a local log of how OxiWG is used, to
  improve it from real use (see [Usage-log build](#usage-log-build)).
- **Several engines** per tunnel, chosen automatically or by hand (see [Engines](#engines)).
- **No permanent install needed.** By default the privileged part only runs while the app is open; you
  can optionally install it as a system service to connect at boot.
- **Command line** (`oxiwg`) for everything the window does.

<table>
  <tr>
    <td><img src="docs/images/window-options.png" alt="Tunnel options" width="400"></td>
    <td><img src="docs/images/window-editor.png" alt="Creating a tunnel" width="400"></td>
  </tr>
  <tr>
    <td><img src="docs/images/window-dnsleak.png" alt="DNS leak test" width="400"></td>
    <td><img src="docs/images/window-history.png" alt="Connection history" width="400"></td>
  </tr>
  <tr>
    <td><img src="docs/images/window-latency.png" alt="Latency" width="400"></td>
    <td><img src="docs/images/window-routes.png" alt="Network routes" width="400"></td>
  </tr>
</table>

## Getting OxiWG

The [downloads page](https://fsadannn.github.io/OxiWG/) has the latest version of each program: this
client and the [server tool](docs/server.md).

- **Windows installer.** `oxiwg-<version>-windows-x64-setup.exe` on the
  [Releases page](https://github.com/fsadannn/OxiWG/releases) installs OxiWG like any other program:
  into `Program Files\OxiWG`, with a Start menu entry, an entry in _Settings → Apps_ to uninstall it,
  and optionally the background service (see [How the service runs](#how-the-service-runs)). See
  [Windows installer](#windows-installer) below.
- **Download a release archive.** Ready-made archives for Windows (and, when available, Linux and macOS) are
  on the [Releases page](https://github.com/fsadannn/OxiWG/releases). Each one holds `oxiwg-tray`,
  `oxiwg-service` and `oxiwg`, plus a `THIRD-PARTY` folder with every third-party license. The Windows
  `.exe` files need no Visual C++ redistributable, and the WireGuard drivers' DLLs are built in.
  Until the first release is published, build from source.
- **Build from source** with a stable Rust toolchain:
  ```sh
  cargo build --release -p oxiwg-tray -p oxiwg-service -p oxiwg-cli
  ```
  The programs end up in `target/release/`. `cargo xtask dist` builds the same folder as a release
  archive. See the [developer guide](docs/DEVELOPMENT.md) for details, including the
  [usage-log build](#usage-log-build).

Keep the three programs together in one folder, which should be their final place if you plan to
install the system service. On Windows, the service is only installed from a folder other users can't
change, such as one inside `Program Files`.

### Windows installer

- **Install:** run the setup program and accept the administrator prompt. Windows SmartScreen may warn
  that the publisher is unknown (the installer isn't code-signed): _More info → Run anyway_. The
  optional _Install the background service_ box does the same as the switch in the app's settings.
- **Update:** run the setup program of a newer version. It closes OxiWG, stops the service, replaces
  the files and starts everything again; tunnels, settings and the service stay as they were. A setup
  program of an older version refuses to install over a newer one: uninstall first to go back. Running
  the same version again repairs the installation. OxiWG never checks for updates by itself.
- **Uninstall:** _Settings → Apps → OxiWG → Uninstall_. It removes the programs and the service, and
  asks whether to delete your tunnels (they hold your private keys), settings and logs as well; the
  answer defaults to keeping them.
- **Unattended:** `oxiwg-…-setup.exe /S` installs silently; add `/SERVICE` for the background
  service and `/DESKTOP` for a desktop shortcut. `uninstall.exe /S` in the install folder uninstalls
  silently and keeps tunnels and settings.

If you used OxiWG from an archive before, quit it (tray icon → _Quit_) before running the installer.

### Requirements

- **Windows** 10 version 2004 or later. Administrator rights to start the service (a UAC prompt).
- **macOS:** administrator rights to start the service.
- **Linux:** `iproute2`, and `nftables` for the kill switch and DNS protection. PolicyKit (`pkexec`) to
  start the service from the app. For the tray icon, a desktop with StatusNotifierItem support (KDE,
  COSMIC, GNOME with the AppIndicator extension…); without one, the window opens directly. The Kernel
  engine needs Linux 5.6 or later.

## Using the app

Start `oxiwg-tray`. The first time it needs the service, it asks for administrator rights. Then:

1. Click **Import tunnel** and pick your `.conf` file (or drop it on the window), or click
   **New tunnel** to create one.
2. Select the tunnel and set its options: kill switch, DNS protection, allow local network, engine…
   Changes apply right away, also while connected (the tunnel is rebuilt in a moment, without
   letting traffic out). A tunnel that carries all traffic (`AllowedIPs = 0.0.0.0/0`) always
   has DNS protection, so its switch shows on and locked.
3. Click **Connect**. The status card, speed graph and stats update live.

Only one tunnel is active at a time: connecting another one disconnects the current one. Closing the
window keeps OxiWG running in the tray; quitting from the tray menu disconnects and stops the service
(unless it is installed as a system service). Only one copy of the app runs per user: starting it
again opens the running one's window.

The sidebar also has:

- **History:** past connections.
- **Network routes:** the system's routing table.
- **DNS leak test:** see [below](#dns-leak-test).
- **Logs:** the service's log.
- **Settings:** open OxiWG at login, install it as a system service, Notifications, Light mode, Animations, the
  diagnostics report and **Open folder** for the service's log and crash reports.

**Animations** (Settings → Appearance) sets how much the window moves:

| Level             | What it does                                                                                                                                                                    |
| ----------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Full              | The status card's background moves all the time while the window has the focus.                                                                                                 |
| Reduced (default) | The card animates for a moment when a tunnel connects or disconnects, then stays still. The window only redraws when its data changes, so it uses almost no CPU or GPU at rest. |
| None              | Nothing moves and the card is a plain gradient.                                                                                                                                 |

If your system asks apps to reduce motion (Windows: _Animation effects_ off; macOS: _Reduce motion_;
GNOME: _Reduce animation_; KDE: animation speed _Instant_), nothing moves whatever the level.

### Tunnel options

| Option                          | What it does                                                                                                                                                                                                                                                                             |
| ------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Kill switch                     | Blocks all traffic outside the tunnel while it is up (Linux: nftables, Windows: WFP, macOS: pf).                                                                                                                                                                                         |
| DNS protection                  | DNS only goes to the tunnel's DNS servers. On automatically for full tunnels (`0.0.0.0/0`).                                                                                                                                                                                              |
| Allow local network             | Private ranges (`10/8`, `172.16/12`, `192.168/16`, `fc00::/7`) go through your normal network, so you can reach local devices. Ranges the VPN itself uses stay in the tunnel. Off by default.                                                                                            |
| Reconnect automatically         | Brings the tunnel back when there is no handshake for 180 s.                                                                                                                                                                                                                             |
| Connect when the service starts | With the system service installed, this means at boot, before anyone logs in.                                                                                                                                                                                                            |
| Engine                          | `Auto` (recommended), `Kernel`, `Userspace` or `TAP`. See [Engines](#engines).                                                                                                                                                                                                           |
| Let through                     | Network adapters that the kill switch and DNS protection let through, such as another VPN's. They also keep their own DNS.                                                                                                                                                               |
| Latency target                  | Host pinged for the latency card: automatic (the tunnel's DNS server, or a host inside the tunnel) or one you choose. When ICMP gets no answer (the server or a local firewall drops it), the card times a TCP connection instead and says so (`tcp 443`, or `tcp 53` for a DNS server). |
| Measure latency                 | Probes the latency and the packet loss: a few small packets every 5 seconds, and only while the window is open. On by default.                                                                                                                                                           |

**MTU.** Some networks (phone hotspots, PPPoE lines, a VPN inside another one) carry smaller packets than
usual, and then big ones get lost: pages load halfway, transfers hang. On every connect OxiWG measures the
biggest packet that reaches the server and sets the tunnel's MTU to fit, never above the usual 1420. The
window shows the result next to the tunnel's addresses. If the server doesn't answer pings, or a local
firewall blocks them, the MTU comes from your network adapter's instead, which misses limits further along
the way. To choose it yourself, put `MTU = …` in the tunnel's `[Interface]` section; nothing is measured
then. Changing networks while connected doesn't measure again until the next connect or reconnect.

**IPv6.** A tunnel with `AllowedIPs = 0.0.0.0/0` and no `::/0` carries only IPv4. On a network with IPv6,
programs would use it outside the tunnel without telling you, so OxiWG blocks it while the tunnel is up;
the local network and the adapters under _Let through_ keep working. If your server supports IPv6, add
`::/0` to `AllowedIPs` (and an IPv6 address to the tunnel) to use it.

**Packet loss.** While the window is open, the _Packet loss_ card compares three sections: up to your
router, up to the VPN server outside the tunnel, and through the tunnel. Many losses already at the
router usually mean a poor Wi-Fi signal. Some routers and servers ignore these probes, and the kill
switch blocks the ones outside the tunnel (with _Allow local network_, the router's still pass): that
section then shows a dash, not loss.

### Engines

| Engine    | Windows      | macOS  | Linux                                  |
| --------- | ------------ | ------ | -------------------------------------- |
| Kernel    | WireGuardNT  | —      | `wireguard` module                     |
| Userspace | Wintun       | `utun` | `/dev/net/tun`                         |
| TAP       | TAP-Windows6 | —      | `/dev/net/tun` (TAP mode, for testing) |

`Auto` uses the system's preferred engine and falls back to the next one if its driver is missing.

**TAP** is for software that needs an Ethernet adapter under it. For example, the IPsec drivers of
some corporate VPN clients drop traffic over the layer-3 adapters that WireGuardNT and Wintun create,
so to run such a VPN client _inside_ an OxiWG tunnel, use the TAP engine. On Windows it needs the TAP-Windows6 (`tap0901`) driver
from OpenVPN. If it is missing, OxiWG installs it the first time you connect with the TAP engine,
using the official TAP-Windows 9.24.7 installer that ships inside OxiWG (no download, no extra
prompt beyond the usual administrator one). It shows up in Windows' installed apps as
"TAP-Windows" and can be uninstalled from there. TAP-Windows is GPLv2 software; see
[third-party/README.md](third-party/README.md).

### DNS leak test

The **DNS leak test** page (or `oxiwg dnsleak`) checks where your DNS queries go:

- **Local check:** lists the system's DNS servers and whether each is reached through the tunnel, blocked
  by the firewall or reached outside it.
- **Online test** (only when you ask for it): looks up random names through
  [bash.ws](https://bash.ws/dnsleak) and shows which resolvers asked for them and from which network,
  flagging those outside the tunnel's exit network. Resolvers of a well-known public DNS provider set as
  the tunnel's `DNS =` (Cloudflare, Google, Quad9, OpenDNS, AdGuard, NextDNS, Mullvad) are expected:
  `1.1.1.1` is answered by Cloudflare's own servers, not from your VPN's exit.

![DNS leak test finding a leak](docs/images/window-dnsleak-leak.png)

### How the service runs

OxiWG has three programs: the tray app (`oxiwg-tray`) and the command line (`oxiwg`) run as your user,
and the service (`oxiwg-service`) does the privileged work.

- **On demand (default).** When the app finds no service, it starts one with administrator rights (UAC on
  Windows, `pkexec` on Linux, the administrator prompt on macOS). Quitting the app stops it and its
  tunnel. Nothing privileged stays installed.
- **System service (optional).** In **Settings → Install as a system service**, or by hand:
  ```sh
  sudo ./oxiwg-service install     # Windows service, launchd or systemd unit
  sudo ./oxiwg-service uninstall
  sudo ./oxiwg-service stop        # stop it (and any on-demand one) without removing it
  ```
  Then OxiWG never asks for administrator rights again, and a tunnel can connect at boot.
  `install` registers the program from where it is, so put OxiWG in its final folder first.

## Command line

The `oxiwg` command talks to the service without privileges:

```sh
oxiwg import my-tunnel.conf       # stored as "my-tunnel"
oxiwg set my-tunnel --kill-switch on --engine auto
oxiwg connect my-tunnel
oxiwg status
oxiwg disconnect
```

```
oxiwg status
oxiwg import <file.conf> [name]
oxiwg remove <name>
oxiwg connect <name>
oxiwg disconnect
oxiwg set <name> [--engine auto|kernel|userspace|tap] [--kill-switch on|off]
                 [--dns-protection on|off] [--reconnect on|off] [--auto-connect on|off]
                 [--allow-lan on|off] [--latency-target <host>|auto] [--measure-latency on|off]
                 [--allow-if <index>]... [--clear-allow-if]
oxiwg engines             engines available on this system
oxiwg interfaces          network adapters and their index, for --allow-if
oxiwg history             past connections, newest first
oxiwg routes              the system's routing table
oxiwg dnsleak [--local]   DNS leak test (--local skips the online part)
oxiwg diag [file]         diagnostics report for bug reports (no keys)
oxiwg crashes             crash reports the service saved
```

The service must be running: start the tray app, install the system service, or run
`sudo oxiwg-service run` in another terminal.

## Managing your own server

If your WireGuard server is a Linux machine with `wg-quick`, `oxiwg-server` saves you from editing its
`.conf` by hand: it adds, pauses, rotates and removes devices, shows a QR code for each new one and keeps
backups, with commands or from a web page that only opens through SSH. It is a separate program, used on the server over SSH. It has its own versions and
[releases](https://github.com/fsadannn/OxiWG/releases?q=server-v). See the [server guide](docs/server.md).

## Usage-log build

OxiWG has no telemetry. To still learn from real use, there is a separate build, the _usage-log build_
(`cargo xtask dist-log`, or **usage_log** in the Release build workflow), meant for whoever wants to help
improve OxiWG with their own data. Normal builds contain none of this. In it:

- **Settings → Usage log** says the log is active, and has a **Record usage** switch (on by default;
  turning it off stops recording and keeps what was saved).
- It records connects and disconnects (engine, options, how long it took, why it ended), engine
  fallbacks, failed connects, reconnects and their cause, handshakes that stopped, network adapter
  changes, warnings and errors, and every minute a summary of traffic and latency. It also keeps a copy
  of the service log. **Never keys**: anything shaped like a key is replaced, public IP addresses
  are cut to their first half (`203.0.x.x`), MAC addresses keep only their maker's half, and the
  computer's name and user folder names are replaced by `<host>` and `<user>`.
- Files go to the `usage` folder next to the service log (see below), one per day, and the folder is kept
  under 50 MB by deleting the oldest. **Open folder** opens it.
- **Verbose logging** turns trace-level logging on for 1 to 72 hours, to catch a specific problem; it
  turns itself off when the time is up, also across restarts.
- **Export zip** saves one zip to the desktop with the usage log, crash reports, history, the
  diagnostics report and each tunnel's `.conf` without keys (endpoint names hashed). Nothing leaves the
  computer unless you send that file.

From the command line: `oxiwg usage-log [on|off]`, `oxiwg verbose <hours>|off` and
`oxiwg diag --zip [file]`. The tray and the service must both be from the usage-log build; mixing them
with a normal build fails with a clear message.

## Where things are stored

|         | Tunnels                                              | Service log                                                                                             |
| ------- | ---------------------------------------------------- | ------------------------------------------------------------------------------------------------------- |
| Windows | `%ProgramData%\OxiWG\tunnels` (encrypted with DPAPI) | `%ProgramData%\OxiWG\oxiwg-service.log`                                                                 |
| macOS   | `/Library/Application Support/OxiWG/tunnels`         | `/Library/Application Support/OxiWG/oxiwg-service.log`; installed service: `/var/log/oxiwg-service.log` |
| Linux   | `/etc/oxiwg/tunnels`                                 | `/etc/oxiwg/oxiwg-service.log`; installed service: `journalctl -u oxiwg`                                |

Crash reports go to a `crashes` folder: the service's next to its log (for example
`%ProgramData%\OxiWG\crashes`), the tray's in your user settings folder (`%APPDATA%\OxiWG\crashes`,
`~/Library/Application Support/OxiWG/crashes`, `~/.config/oxiwg/crashes`). The newest 20 are kept. The
usage-log build's `usage` folder is next to the service log too.

The **Logs** page in the window shows the service's log on every system.

Who may use the service: on Linux, members of the `oxiwg` group (otherwise `sudo` or `wheel`; create it
with `sudo groupadd oxiwg && sudo usermod -aG oxiwg $USER`); on macOS, the `admin` group; on Windows,
administrators and the user who started the on-demand service or installed the system service from the
app. A system service installed by the setup program or by hand accepts every interactively logged-on
user of the computer; on a shared one, turn _Install as a system service_ off and on in the app to keep
it to yourself. On Linux and macOS, the on-demand service only accepts the user who started it.

## Troubleshooting

- **Something doesn't work?** Save a diagnostics report (**Settings → Diagnostics report**, saved to the
  desktop, or `oxiwg diag report.txt`) and attach it to an
  [issue](https://github.com/fsadannn/OxiWG/issues/new/choose). It holds no private keys, but review
  it before sharing: it includes addresses and routes.
- **More detailed logs:** start the service with `OXIWG_LOG=debug`.
- **OxiWG crashed?** The window shows the crash report the next time it opens (**Open report**), and
  the diagnostics report includes the service's latest ones. Attach them to the issue.
- **"Cannot reach the service":** start the tray app, or check the system service is running.
- **"No TAP-Windows adapter could be used" (Windows, TAP engine):** the error names each TAP adapter
  and why it failed. Adapters left by an old or another program's TAP driver don't answer correctly:
  OxiWG then reinstalls TAP-Windows once to update their driver. If that doesn't help, remove those
  adapters in Device Manager (Network adapters) and connect again, or restart Windows.
- **After a crash**, the service cleans up the firewall rules, DNS settings and interfaces a previous run
  left behind when it starts again.
- **Testing on Windows:** there is a step-by-step checklist in
  [docs/windows-testing.md](docs/windows-testing.md).

- **Found a security problem?** Please report it privately, as [SECURITY.md](SECURITY.md) explains,
  not in a public issue.

## Changelog

What changed in each version is in [CHANGELOG.md](CHANGELOG.md).

## Developers

Architecture, building, tests, checks and the manual GitHub workflows are in the
**[developer guide](docs/DEVELOPMENT.md)**. To contribute, see [CONTRIBUTING.md](CONTRIBUTING.md).

## License

OxiWG is licensed under **MIT or Apache-2.0**, at your option
([LICENSE-MIT](LICENSE-MIT), [LICENSE-APACHE](LICENSE-APACHE)). The bundled Inter and JetBrains Mono
fonts are under the SIL Open Font License 1.1.
On Windows, the embedded `wintun.dll` and `wireguard.dll` are the official prebuilt binaries from
WireGuard LLC, under their Prebuilt Binaries License, and the embedded TAP-Windows6 installer is GPL-2.0.
Release packages carry every third-party license, including those of the Rust crates, in their
`THIRD-PARTY` folder (sources in [third-party](third-party/README.md)).

## Trademarks

"WireGuard" and the "WireGuard" logo are registered trademarks of Jason A. Donenfeld. OxiWG is an
independent project, not affiliated with or endorsed by the WireGuard project, WireGuard LLC or
WireGuide.
