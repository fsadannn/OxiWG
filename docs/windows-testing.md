# Testing OxiWG on Windows

A checklist for a real Windows 10/11 machine. CI never runs this; tick the boxes by hand and note the
OxiWG commit you tested. The TAP engine and running another VPN client inside it are in [their own section](#tap-engine-and-another-vpn-client).

## 0. Build

Easiest: on GitHub, Actions → **Release build** → Run workflow (branch to test, `windows`), then
download `oxiwg-<commit>-windows-x64` from the run's *Artifacts* and unzip it.

Or build on Windows with the MSVC toolchain (the build downloads the pinned `wintun.dll`, `wireguard.dll` and TAP-Windows installer;
offline, set `OXIWG_DLL_DIR`):

```powershell
cargo build --release -p oxiwg-service -p oxiwg-tray -p oxiwg-cli
```

Copy `oxiwg-service.exe`, `oxiwg-tray.exe` and `oxiwg.exe` from `target\release` into one folder, for
example `C:\Program Files\OxiWG\`. They must stay together: the tray starts `oxiwg-service.exe` from
its own folder, and `install` registers the service from wherever it is, unless other users of the
computer can change that folder (as in most folders outside `Program Files` and your user folder).

Logs: `%ProgramData%\OxiWG\oxiwg-service.log` (helper and Windows service), or the console when the
service runs by hand. More detail: `$env:OXIWG_LOG="debug"`.

**Reporting a problem:** while it is happening, click "Save diagnostics report" in the window (or run
`.\oxiwg.exe diag report.txt`) and attach the file. It has the service log, adapters, `ipconfig /all`,
routes, neighbours and DNS, and no private keys. It needs the service running (tray, helper or
installed service), not `oxiwg-service up`.

## 1. Engines, by hand (elevated PowerShell)

```powershell
.\oxiwg-service.exe check my-tunnel.conf
.\oxiwg-service.exe up my-tunnel.conf userspace     # Wintun
.\oxiwg-service.exe up my-tunnel.conf kernel        # WireGuardNT
```

Changing engines, from the window with a tunnel up (Kernel → Userspace → TAP → Kernel, also after hours
connected):

- [ ] Each change reconnects and browsing works. The log has `engine down: done` and `engine up: done`.
- [ ] Restart Windows with the tunnel up: the history shows it as _Service stopped_ (or _Interrupted_).
- [ ] Connect with Wi-Fi off, then turn it on: it connects by itself.

For each engine:

- [ ] `%ProgramFiles%\OxiWG\lib` holds the DLLs; only administrators can write there.
- [ ] An adapter named `OxiWG` appears (`Get-NetAdapter`), with the `.conf` address (`Get-NetIPAddress -InterfaceAlias OxiWG`).
- [ ] `Find-NetRoute -RemoteIPAddress 1.1.1.1` goes through `OxiWG` (full tunnel), and the WireGuard
      server's own route goes through the physical adapter (pinned route).
- [ ] `Get-DnsClientServerAddress -InterfaceAlias OxiWG` shows the `.conf` DNS servers.
- [ ] Traffic works (`Test-NetConnection 1.1.1.1 -Port 443`), and the server sees the handshake.
- [ ] Enter brings it down: the adapter, routes and DNS are gone and the normal network works.
- [ ] Throughput, userspace and TAP: with an `iperf3 -s` reachable through the tunnel, run
      `iperf3 -c <server> -t 20` and `iperf3 -c <server> -t 20 -R` and note both numbers.
- [ ] Bringing the tunnel down during an iperf3 run returns within a second, with no hang or
      error in the log.

## 2. Kill switch and DNS protection

```powershell
.\oxiwg-service.exe up my-tunnel.conf userspace --kill-switch --dns-protection
```

- [ ] With the tunnel up, the internet works through it.
- [ ] Stop the WireGuard server (or block its port): nothing leaks through the physical adapter
      (`Test-NetConnection 1.1.1.1 -Port 443` fails), and the LAN is blocked too.
- [ ] `Resolve-DnsName example.com -Server 8.8.8.8` fails; the tunnel's own DNS works.
- [ ] With the tray connected to this tunnel, the DNS leak test page lists every adapter's DNS
      servers; with DNS protection on, those outside the tunnel show "Blocked by firewall". "Run test"
      shows only resolvers on the tunnel's network (`oxiwg dnsleak` prints the same).
- [ ] Enter: everything works again. `netsh wfp show filters` has no OxiWG filters left.
- [ ] Kill `oxiwg-service.exe` from Task Manager while the kill switch is on: the network comes back
      by itself (the WFP session is dynamic).
- [ ] Repeat with `kernel`.

- [ ] With the kill switch on and "Allow local network" ticked, a device on the LAN (router page,
      printer, NAS) answers, while the internet still goes through the tunnel
      (`Find-NetRoute -RemoteIPAddress 1.1.1.1`). `Get-NetRoute` shows `192.168.0.0/16` (and the other
      private ranges not used by the tunnel) via the physical gateway. Unticked, the LAN is blocked again.

- [ ] IPv6, on a network that has it (`Test-NetConnection -ComputerName 2606:4700:4700::1111 -Port 443` works
      without the tunnel): with a tunnel whose `AllowedIPs` is only `0.0.0.0/0`, kill switch off, the same
      command fails at once, IPv4 works, and it works again after disconnecting.
- [ ] With a host name as the tunnel's `Endpoint`, turn the kill switch on and off while connected: traffic
      comes back within a few seconds each time.

- [ ] MTU, with no `MTU` line in the `.conf`: the window shows `1420 (measured)` on a normal network, or
      `(from the network adapter)` if the server ignores pings or a local firewall blocks them. With
      `MTU = 1300` added it shows `1300 (from the .conf)`. Each time, `netsh interface ipv4 show
      subinterfaces` has the same number for the OxiWG adapter, on every engine.
- [ ] MTU on a smaller network: `netsh interface ipv4 set subinterface "Wi-Fi" mtu=1400 store=active`, then
      connect: it shows 1328, and big downloads and uploads work. Set it back to 1500 afterwards.

## 3. Reconnect

- [ ] With the tunnel up, put the computer to sleep for a few minutes and wake it: the tunnel works
      again without touching anything (allow up to ~3 minutes).
- [ ] Switch Wi-Fi networks: same.

- [ ] With the window closed, stop the WireGuard server (or block its port): within about 4 minutes a
      notification says the tunnel lost its connection, and the tray icon shows the warning. Start the
      server again: another one says it is back.

## 4. Tray and on-demand helper (no service installed)

Make sure the service is not installed (`sc.exe query OxiWG` says it doesn't exist).

- [ ] Start `oxiwg-tray.exe` as a normal user: UAC asks once; then the tray icon turns from warning to idle.
- [ ] Start `oxiwg-tray.exe` again: no second tray icon; the running one's window opens (or comes to the front).
- [ ] Say **No** to UAC (quit and start the tray again): the window or menu shows "Start service…",
      and it works when used.
- [ ] Import a `.conf` (drag it onto the window), connect and disconnect from the menu and from the window.
- [ ] Tray icon: idle, connected and warning looks are right at your DPI (16 and 24 px).
- [ ] Latency card, connected on each engine: it shows a time in ms. With ICMP blocked by a local
      firewall (simplewall, or `New-NetFirewallRule -DisplayName oxiwg-icmp-test -Direction Outbound
      -Protocol ICMPv4 -Action Block`, removed afterwards with `Remove-NetFirewallRule -DisplayName
      oxiwg-icmp-test`), it still shows a time, with `· tcp 443` (or `· tcp 53` for a DNS target)
      after the target. `oxiwg status` prints the probe, and on "no reply" the reason for each probe.
- [ ] Packet loss card: the router and the server show their loss, or that they ignore probes; with the
      kill switch on, that it blocks them. Turning _Measure latency and packet loss_ off removes the card.
- [ ] The service log says `access=SYSTEM, administrators and one user`. From another Windows account
      logged on at the same time, `oxiwg status` says the service is running for another user.
- [ ] Quit the tray: the tunnel goes down and `oxiwg-service.exe` is no longer running.
- [ ] End `oxiwg-tray.exe` from Task Manager: about 60 s later the helper exits by itself.

## 5. Installed Windows service

- [ ] In the window's *Startup* section, tick "Install as a system service": UAC once, then
      `sc.exe query OxiWG` shows it `RUNNING`, start type automatic (`sc.exe qc OxiWG`).
- [ ] Quit and reopen the tray: no UAC prompt this time; quitting leaves the tunnel up.
- [ ] Tick "Connect when the service starts" on a tunnel and reboot: the tunnel is up before logging in.
- [ ] Untick the service option: UAC once; the service is gone and a helper took over (the tray stays usable).
- [ ] From an elevated prompt: `.\oxiwg-service.exe install`, then `uninstall`, work the same way.
- [ ] With the service running and the kill switch on, run `.\oxiwg-service.exe run` from an elevated
      prompt: it exits with "already running" and the tunnel and its kill switch stay as they were.

## 6. Start at login

- [ ] Tick "Open OxiWG in the tray when I log in": `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`
      has an `OxiWG` value; after logging out and in, the tray is there.
- [ ] Untick it: the value is gone.

## TAP engine and another VPN client

Start **without** TAP-Windows6 installed (uninstall "TAP-Windows" from installed apps if it is there,
unless OpenVPN or another program needs it). Then:

```powershell
.\oxiwg-service.exe up my-tunnel.conf tap
```

- [ ] Without TAP-Windows6 installed, `up … tap` logs "installing it", then "TAP-Windows6 installed",
      and connects; no installer window appears. "TAP-Windows" is now in installed apps and
      `%ProgramFiles%\OxiWG\lib\tap-windows-9.24.7.exe` exists.
- [ ] Disconnect and connect again: it doesn't install again (no "installing it" line).
- [ ] If an adapter fails, the error names it ("Ethernet 2" …) and the request that failed
      (e.g. `TAP_IOCTL_GET_MAC`). With only broken adapters, the log says "reinstalling TAP-Windows to
      update their driver" once, then connects (or explains what to do).
- [ ] After a failed connect, connecting successfully clears the red error banner in the window.
- [ ] After a TAP session, the TAP adapter keeps no tunnel address
      (`Get-NetIPAddress -InterfaceAlias <tap>` shows only link-local); then connect the same tunnel
      (or another with the same address) with the Kernel engine: traffic works.
- [ ] With it, the log says "TAP adapter ready"; `Get-NetAdapter` shows the TAP adapter **Up**, with
      the tunnel address (`/24` if the `.conf` has a `/32`) and MTU 1420
      (`Get-NetIPInterface -InterfaceAlias <tap> | ft AddressFamily,NlMtu`).
- [ ] No APIPA `169.254.x.x` address on it.
- [ ] `Get-NetRoute -InterfaceAlias <tap>`: `0.0.0.0/1` and `128.0.0.0/1` with the virtual gateway
      (e.g. `10.0.0.1`) as next hop; the WireGuard server's route stays on the physical adapter.
- [ ] `Get-NetNeighbor -InterfaceAlias <tap>`: the gateway has MAC `02-6F-78-69-77-67`, `Reachable`.
- [ ] Traffic works (`Test-NetConnection 1.1.1.1 -Port 443`); kill switch and DNS protection behave as in section 2.
- [ ] Enter brings it down; the TAP adapter goes back to "Network cable unplugged".

These checks need another VPN client, typically a corporate IPsec or SSL VPN, that you connect
while OxiWG is up. With the kill switch or DNS protection on, let its adapter through first: in the
window, "Let through" → the adapter marked "(VPN client)" (or `oxiwg interfaces` and
`oxiwg set <tunnel> --allow-if <index>`).

- [ ] The VPN client's adapter shows up marked "(VPN client)" (if it doesn't, note its description
      from `oxiwg interfaces` so it can be added to the list).
- [ ] With it allowed, the VPN's internal DNS names resolve while DNS protection is on.

With OxiWG in TAP mode and the other VPN client connected, run as administrator:

```powershell
powershell -ExecutionPolicy Bypass -File vpn-diag.ps1 -Label oxiwg-tap
```

It must show:

- [ ] `tests.txt`: TCP to a host behind the other VPN → `True`.
- [ ] `pktmon.txt`: for an IPsec VPN, `UDP-encap: ESP(spi=…)` lines towards its gateway.
- [ ] `neighbors.txt`: the VPN client adapter's next hop is `Reachable` and the virtual WireGuard
      gateway has a MAC.

And, without regressions, Kernel and Userspace still behave as in sections 1–3 (with VPN clients that
need an Ethernet adapter they keep failing, as expected).
