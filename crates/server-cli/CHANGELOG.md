# oxiwg-server changelog

What changes for people who use `oxiwg-server`, newest version first. The client has
[its own](../../CHANGELOG.md).

## [0.1.0]

First version. Manages the devices of a Linux WireGuard server that runs with `wg-quick`:

- Add, list, pause, resume, rotate, rename and remove devices, without disconnecting the others.
- A QR code in the terminal for each new or rotated device, always with a preshared key.
- A backup before every change, `undo`, and backups with a name that can be restored any time.
- Works on the server's own `.conf` and keeps your comments and `PostUp` lines.
