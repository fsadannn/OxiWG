# oxiwg-server changelog

What changes for people who use `oxiwg-server`, newest version first. The client has
[its own](../../CHANGELOG.md).

## [0.2.0]

- **Web panel.** `oxiwg-server panel` opens a page to do the same as the commands from a browser, on a
  phone too: devices, QR codes, backups and settings. It is only reachable through your SSH connection,
  needs the link it prints, and closes with the session. See the
  [guide](../../docs/server.md#web-panel).
- Programs for x64 only.

## [0.1.0]

First version. Manages the devices of a Linux WireGuard server that runs with `wg-quick`:

- Add, list, pause, resume, rotate, rename and remove devices, without disconnecting the others.
- A QR code in the terminal for each new or rotated device, always with a preshared key.
- A backup before every change, `undo`, and backups with a name that can be restored any time.
- Works on the server's own `.conf` and keeps your comments and `PostUp` lines.
