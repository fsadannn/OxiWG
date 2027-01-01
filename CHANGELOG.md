# Changelog

What changes for people who use OxiWG, newest version first. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

## [0.1.6] - 2027-01-01

### Security

- **Linux:** updated the D-Bus library (zbus) that the tray icon and the notifications use. Another
  program on the same desktop session could make OxiWG's window use a lot of memory or lose its tray icon.
- **Userspace and TAP:** security review of the WireGuard engine, with fixes. None of the problems showed
  keys or traffic with a normal configuration. After 100 handshake messages, or a flood of them, the
  engine asked every new connection for an extra check until the tunnel was restarted; garbage packets
  cost more processor time than they should; and a forged message could make a server that no longer
  answers look alive.
- **Userspace and TAP:** the numbers that identify a session on the network are now random. They were
  predictable, which made it easier to follow a device from one network to another.
- **All engines:** security review of the rest of OxiWG, with these fixes:
  - **Windows and macOS:** with the kill switch on, DNS queries only leave through the tunnel, also while it
    is reconnecting. A DNS server of your local network still works with _Allow local network_.
  - **Windows:** computers with several users are better protected from each other: OxiWG's data folder can
    only be changed by administrators, and OxiWG's programs check who they are talking to. Anything in that
    folder that another user put there is set aside, with a name ending in `.untrusted-` and a number.
  - **Windows:** the system service is only installed from a folder that other users of the computer can't
    change, such as Program Files, where the setup program puts it. If you use the archive from another
    folder, move it there first. A service that is already installed keeps working.
  - New tunnels can't have a name that starts with `-` or that Windows reserves, such as `CON`. Existing ones
    keep working.
  - The preshared key could end up in a debug message.

### Fixed

- **Userspace and TAP:** fewer unneeded reconnections and keepalives after a quiet period or with a weak
  signal, and an idle tunnel with a persistent keepalive is always ready to send. While it reconnects, the
  newest packets are kept instead of the oldest.
- Changing from the Userspace or TAP engine to Kernel left the tunnel without traffic for up to half a
  minute.
- **Userspace and TAP:** the tunnel keeps trying to reconnect after a minute and a half without an answer
  from the server, if it has a persistent keepalive. Before, it waited until some program sent something.
- **Userspace and TAP:** the first packet after the computer slept could be lost, and both sides
  connecting at the same time could take several tries.
- **Windows:** tunnels saved while OxiWG was installed as a system service could not be connected after
  turning that off, and the other way round (_Key not valid for use in specified state_). Existing tunnels
  are converted when this version starts; one saved before the last switch has to be imported again, or
  switch back once so that it is converted too.
- A mistake in `DNS =`, such as `1.1.1.300`, is reported when importing or saving the tunnel. Before, it was
  taken as a search domain and the tunnel went up without that server.
- With DNS protection on, a WireGuard server that listens on port 53 was blocked.
- **Linux:** the system service didn't start if the path of the program had a `%`. With quotes or backslashes,
  which systemd doesn't allow, it now says so.
- **Userspace and TAP:** a packet too big for the tunnel could stop the engine, and an error of the network
  that didn't go away could use a whole processor core.

## [0.1.5] - 2026-12-29

### Added

- **Connects by itself when the network is back.** Connecting without a network (just after turning the
  computer on, for example) now says so and keeps trying until there is one, if _Reconnect_ is on.
  Before, it failed with a system error and stopped.
- The history shows a tunnel that was up when the computer restarted or lost power, as _Interrupted_.
- The service keeps the logs of its last three runs, and the diagnostics report includes them.

### Changed

- **Windows:** the tunnel is closed properly when Windows shuts down or the user signs out.

### Fixed

- An engine that never finished closing or starting could leave the computer without DNS and OxiWG not
  answering until a restart, for example after changing a tunnel's engine. OxiWG now gives up on it
  after a while, frees the network and says what happened.
- Changing the engine left the tunnel disconnected if the previous engine reported an error while closing.
- The window said "No tunnels yet" when the service was busy.
- **Windows, usage-log build:** the size of the usage log left out what was written since the service
  started.

## [0.1.4] - 2026-12-22

### Added

- **Packet loss by section.** While the window is open, it shows where packets get lost: up to your
  router, up to the VPN server, or through the tunnel. `oxiwg status` shows it too. The new _Measure
  latency_ option of each tunnel (`--measure-latency on|off`) turns these probes off.
- **Desktop notifications** when a tunnel loses its server, when it is back and when something fails.
  They can be turned off in Settings.
- **MTU measured on connect.** OxiWG finds the biggest packet that reaches the server and sets the
  tunnel's MTU to fit, up to 1420, so transfers no longer hang on networks with smaller packets. The
  window and `oxiwg status` show the result. `MTU =` in the `.conf` still wins.

### Changed

- A tunnel whose server stops answering now shows as reconnecting instead of connected. With automatic
  reconnect off, it shows an error.

### Fixed

- Tunnels whose `Endpoint` is a host name could fail to come back after a reconnect or a settings change
  while the kill switch or DNS protection was on. OxiWG now remembers the server's last known address.
- **Windows:** the Kernel engine ignored `MTU =` in the `.conf`.
- **Windows:** connecting with the Userspace engine no longer logs a harmless "Failed to find matching
  adapter name" error.

### Security

- **IPv6 leak protection.** When a tunnel carries all IPv4 traffic but no IPv6, IPv6 outside the tunnel
  is now blocked while it is connected. Before, programs could go around the tunnel over IPv6 unless the
  kill switch was on.
- **Windows:** only administrators and the user who started OxiWG's service, or installed it from the
  app, can now control it. Before, any user logged on to the computer could, and could also read the
  tunnels' private keys. If the setup program installed the service, turn _Install as a system service_
  off and on in Settings to get this protection.

## [0.1.2] - 2026-12-21

The first version on the Releases page, for Windows 10 (version 2004) or later. On Linux and macOS, build
it from source; macOS is still being tested.

### Added

- **Tunnels:** import standard WireGuard `.conf` files, or create and edit tunnels in the app.
- **Protection:** kill switch, DNS protection and a DNS leak test.
- **Local network and other VPNs:** options to reach your local devices while connected, and to let
  another VPN's adapter through.
- **Engines:** Kernel, Userspace and TAP, chosen automatically or per tunnel. TAP is for corporate VPN
  clients that need an Ethernet adapter under them.
- **Connection:** automatic reconnect, and an optional system service that can connect at boot.
- **Information:** live speed and latency, connection history, network routes and logs.
- **Reports:** diagnostics and crash reports that stay on your computer. OxiWG has no telemetry.
- **Command line:** `oxiwg` does everything the window does.
- **Windows setup program** that installs, updates and uninstalls OxiWG.

[Unreleased]: https://github.com/fsadannn/OxiWG/compare/v0.1.6...main
[0.1.6]: https://github.com/fsadannn/OxiWG/releases/tag/v0.1.6
[0.1.5]: https://github.com/fsadannn/OxiWG/releases/tag/v0.1.5
[0.1.4]: https://github.com/fsadannn/OxiWG/releases/tag/v0.1.4
[0.1.2]: https://github.com/fsadannn/OxiWG/releases/tag/v0.1.2
