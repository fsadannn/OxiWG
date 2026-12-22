# Changelog

What changes for people who use OxiWG, newest version first. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

## [0.1.4] - 2026-12-22

### Fixed

- **Windows:** the service log and the diagnostics report no longer include your Windows user's identifier
  (SID).
- **Windows:** connecting with the Userspace engine no longer logs a harmless "Failed to find matching
  adapter name" error.

## [0.1.3] - 2026-12-22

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

[Unreleased]: https://github.com/fsadannn/OxiWG/compare/v0.1.4...main
[0.1.4]: https://github.com/fsadannn/OxiWG/releases/tag/v0.1.4
[0.1.3]: https://github.com/fsadannn/OxiWG/releases/tag/v0.1.3
[0.1.2]: https://github.com/fsadannn/OxiWG/releases/tag/v0.1.2
