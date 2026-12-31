# oxiwg-server changelog

What changes for people who use `oxiwg-server`, newest version first. The client has
[its own](../../CHANGELOG.md).

## [0.5.0]

- **Isolation**, off unless you turn it on: with `setup --isolate people`, or in the panel's settings, the
  devices of one person can't reach the ones of the others through the VPN. With `devices`, none can. The
  Internet, the server and your own firewall rules stay as they are. See the
  [guide](https://github.com/fsadannn/OxiWG/blob/main/docs/server.md#isolating-devices).

## [0.4.0]

- **Warnings** about devices that haven't connected in 60 days and keys that are a year old, in `list` and
  in the panel. Change the days with `setup --warn-unused` and `--warn-keys`, or turn them off. See the
  [guide](https://github.com/fsadannn/OxiWG/blob/main/docs/server.md#unused-devices-and-old-keys).
- `list` and the panel remember when each device was last seen after a restart of the server.

## [0.3.0]

- **New keys without cutting the device.** `oxiwg-server rotate <device> --keep-old`, and _New keys_ in the
  panel, leave the old keys working until the device connects with the new ones. Then it gets the address
  it had and the old keys stop working, all on its own. See the
  [guide](https://github.com/fsadannn/OxiWG/blob/main/docs/server.md#new-keys-without-cutting-the-device).
- `rotate <device> --cancel` discards new keys that the device hasn't used yet.
- **People.** Say whose each device is, with `person` or _Edit_ in the panel. They are listed together, and
  you can pause, resume or remove all of a person's devices at once.
- **Expiry dates.** A device can have a last day, with `expire` or _Edit_: after it, the device is paused.
- For these, a small systemd service runs while some device needs it, and turns itself off afterwards.

## [0.2.0]

- **Web panel.** `oxiwg-server panel` opens a page to do the same as the commands from a browser, on a
  phone too: devices, QR codes, backups and settings. It is only reachable through your SSH connection,
  needs the link it prints, and closes with the session. See the
  [guide](https://github.com/fsadannn/OxiWG/blob/main/docs/server.md#web-panel).
- Programs for x64 only.

## [0.1.0]

First version. Manages the devices of a Linux WireGuard server that runs with `wg-quick`:

- Add, list, pause, resume, rotate, rename and remove devices, without disconnecting the others.
- A QR code in the terminal for each new or rotated device, always with a preshared key.
- A backup before every change, `undo`, and backups with a name that can be restored any time.
- Works on the server's own `.conf` and keeps your comments and `PostUp` lines.
