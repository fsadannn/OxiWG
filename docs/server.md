# Managing a WireGuard server

`oxiwg-server` manages the devices of a WireGuard server that runs on Linux with `wg-quick`. It edits the
server's own `/etc/wireguard/wg0.conf`, so there is nothing to migrate: if you delete the program,
everything keeps working as before.

- Changes apply right away and don't disconnect the other devices.
- Your comments, `PostUp` lines and anything else you wrote in the file stay as they are.
- Every new or rotated device gets a preshared key.
- A device's private key is shown once and never saved on the server.

## Install

It has its own versions, apart from the OxiWG client: on the
[Releases page](https://github.com/fsadannn/OxiWG/releases?q=server-v) they are the ones called
`server-v…`. On the server (x64 only for now;
for ARM, [build it](DEVELOPMENT.md#server-tool-cargo-xtask-dist-server)):

```sh
curl -LO https://github.com/fsadannn/OxiWG/releases/download/server-v0.5.0/oxiwg-server-linux-x64.tar.gz
tar -xzf oxiwg-server-linux-x64.tar.gz
sudo install oxiwg-server-linux-x64/oxiwg-server /usr/local/bin/
```

It needs `wireguard-tools` and `iproute2`, which a server with `wg-quick` already has. To update it, do
the same with the new version. To remove it, turn isolation off if you use it
(`sudo oxiwg-server setup --isolate off`) and delete `/usr/local/bin/oxiwg-server`,
`/etc/systemd/system/oxiwg-server-watch@.service` if it is there and, if you don't want the backups,
`/var/lib/oxiwg-server`.

## First steps

```sh
sudo oxiwg-server list
sudo oxiwg-server setup --endpoint vpn.example.com
sudo oxiwg-server backup original
```

`list` changes nothing: it shows the devices you already have. Their names come from your comments; give
them others with `rename`. `setup` saves what the `.conf` doesn't say: the server's public name or address,
which goes into each new device's configuration. It uses the server's `ListenPort` unless you add another
port. Alone, `setup` shows what new devices get and when to warn, and these options change it:

| Option          | Default           |                                                  |
| --------------- | ----------------- | ------------------------------------------------ |
| `--dns`         | `1.1.1.1`         | Addresses separated by commas, or `none`         |
| `--allowed-ips` | `0.0.0.0/0, ::/0` | What goes through the VPN; everything by default |
| `--mtu`         | `auto`            |                                                  |
| `--keepalive`   | `25`              | Seconds, or `off`                                |
| `--warn-unused` | `60`              | Days without connecting, or `off`                |
| `--warn-keys`   | `365`             | Age of the keys in days, or `off`                |
| `--isolate`     | `off`             | `people` or `devices`: [see below](#isolating-devices) |

If you want to practice first, copy the `.conf` to another folder and add `--config-dir <folder>` to any
command: it never touches the running VPN. `--dry-run` shows what a command would do.

## Web panel

The same as the commands, from a browser. It is not a service: it runs while you use it, and it can only be
reached through your SSH connection, so nothing is open to the Internet or to the other devices of the VPN.

```sh
ssh -t -L 8765:127.0.0.1:8765 your-server sudo oxiwg-server panel
```

It prints a link; open it in the browser of the same computer or phone. The link has a key that is new each
time and without which nobody gets in, not even another user of the server. Close it with Ctrl+C or by
ending the SSH session; it also closes after 30 minutes without use.

**From a phone:** on Android, that command works in Termux (`pkg install openssh`). In an SSH app with
port forwarding, forward local port 8765 to `127.0.0.1:8765`, connect and run `sudo oxiwg-server panel`. The
app has to stay open in the background.

<p>
  <img src="images/server-devices.png" alt="Devices in the web panel" width="260">
  <img src="images/server-qr.png" alt="A new device's QR code" width="260">
  <img src="images/server-backups.png" alt="Backups" width="260">
</p>

If port 8765 is taken, use another one with `--port`, also in `-L`. If you are connected to the server
through the VPN, the panel marks your device and warns you before cutting it.

## Devices

A device is its name, its address or the start of its public key.

```sh
sudo oxiwg-server add ana-phone          # keys, a free address and a QR code
sudo oxiwg-server pause ana-phone        # disconnect it, keep it for later
sudo oxiwg-server resume ana-phone
sudo oxiwg-server rotate ana-phone       # new keys and QR code, same address
sudo oxiwg-server rename ana-phone ana
sudo oxiwg-server remove ana
```

- **QR code:** scan it with the WireGuard app. It needs about 70 columns; on a phone, make the terminal's
  text smaller or turn it. If it doesn't fit, nothing is changed.
- **As text:** `--conf`. To get a file on your computer in one step:
  `ssh server sudo oxiwg-server add laptop --conf > laptop.conf`.
- **Rotate** disconnects the device until it gets the new configuration. It also adds the preshared key to
  a device that had none (`list` marks them).
- A paused device keeps its address. After `resume`, it may take around 15 seconds to connect again.
- If a command would disconnect the device you are connected through, it warns you first.

### New keys without cutting the device

`rotate` cuts the device at once, which is what you want if it was lost. To change the keys of one that is in
use, for example a friend's, keep the old ones for a while:

```sh
sudo oxiwg-server rotate ana-phone --keep-old
sudo oxiwg-server rotate ana-phone --cancel     # changed your mind: discard the new keys
```

1. You get the new QR code or file. The device goes on working with the configuration it has.
2. When it connects with the new one, the server gives it the same address and removes the old keys. The
   first time, that takes around 2 seconds.

There is no time limit, and a device that only disconnects doesn't lose its old keys. Meanwhile, `list` says
_new keys not used yet_. Whoever gets the new configuration takes the device's place, so send it as you
would a password.

### People and expiry dates

```sh
sudo oxiwg-server add caro-tv --person Caro --expires 30d
sudo oxiwg-server person ana-phone Ana          # or none
sudo oxiwg-server expire ana-phone 2027-01-31   # or 30d, or never
sudo oxiwg-server pause --person Caro           # also resume and remove
```

- `list` and the panel group the devices by person, and you can pause, resume or remove all of a person's
  devices at once.
- The date is the last day the device can connect, in UTC. After it, the device is paused, not removed: to
  let it in again, give it another date (or `never`) and `resume` it.
- If you `undo` a pause because of the date, the device stays in until you change its date.

### Unused devices and old keys

`list` and the panel mark the devices that haven't connected in 60 days and the ones whose keys are over a
year old. They are only warnings: nothing is changed. A device nobody uses still has keys that open the VPN,
so pause it or remove it; old keys can be changed with `rotate <device> --keep-old`.

WireGuard forgets when it saw each device every time it starts, so the tool writes it down when you use it
(in `/var/lib/oxiwg-server`, only the times). If the server restarts and you hadn't used the tool for over a
week, it can't know what it missed and starts counting again. For keys you made by hand, it counts from the
first time it saw them.

### Isolating devices

If your server forwards traffic, the devices of the VPN can usually reach each other: a friend's laptop can
open what yours shares. To prevent it:

```sh
sudo oxiwg-server setup --isolate people    # each person's devices only reach each other
sudo oxiwg-server setup --isolate devices   # no device reaches another
sudo oxiwg-server setup --isolate off
```

With `people`, say first whose each device is, yours too: one that belongs to nobody reaches no other.

- It only affects traffic from one device of the VPN to another, including the networks behind them. The
  Internet and the server itself work as before, and so do ports you forward to a device.
- The rules are in an nftables table of their own, `oxiwg_server_wg0`. It only blocks: your firewall and
  your `PostUp` lines stay as they are and go on deciding about everything else. It needs `nft` (package
  `nftables`), also if your own rules use `iptables`.
- If something empties the firewall, the rules come back within 15 seconds. `list` and the panel say so if
  they are missing.
- It doesn't hide the server: what it offers to the VPN is still open to every device.

### What runs on its own

Something has to notice that new keys are in use or that a day has passed, and keep isolated devices that way. It is a small systemd service,
`oxiwg-server-watch@wg0`. The tool starts it when a device needs it, it comes back after a restart of the
server, and it turns itself off when there is nothing left to wait for. On a server without systemd, leave
`sudo oxiwg-server watch` running.

## Backups

A backup is taken before every change, and the last 50 are kept. You can also save your own, which stay
until you delete them.

```sh
sudo oxiwg-server undo                   # take back the last change; again, the one before
sudo oxiwg-server backup before-trip     # save one with a name
sudo oxiwg-server backups                # list them
sudo oxiwg-server restore before-trip    # go back to one, by name or number
sudo oxiwg-server delete-backup before-trip
```

`restore` is one more change, so `undo` takes it back. Going back also brings back removed devices and the
old keys of rotated ones. If you edited the file by hand after the last change, `undo` stops instead of
losing your edit.

The backups are in `/var/lib/oxiwg-server`, readable only by root, because they hold the server's private
key. They are on the same disk as the server: copy that folder elsewhere if you want to survive losing it.

## If something is refused

- **`SaveConfig = true`:** with it, `wg-quick` rewrites the file every time the VPN stops, and would erase
  names and paused devices. Turn it off once with `sudo oxiwg-server setup --save-config off`.
- **Several interfaces:** choose one with `-i wg0`.
- **A device that is "running, not in the file":** someone added it with `wg set`. It works until the next
  restart. To keep it, add it to the file as a `[Peer]`.
