# OxiWG developer guide

Everything about building, testing and changing OxiWG. For what OxiWG is and how to use it, see the
[README](../README.md).

## Architecture

OxiWG is one Cargo workspace split into three programs:

```
 oxiwg-tray (user) ─┐                        ┌─ engine: Kernel / Userspace / TAP
                    ├─ IPC ─ oxiwg-service ──┼─ firewall (kill switch, DNS protection)
 oxiwg (CLI, user) ─┘   (root/administrator) └─ addresses, routes, DNS
```

- `oxiwg-service` is the only privileged program. It stores the tunnels, runs at most one active session,
  watches its health and reconnects.
- `oxiwg-tray` and `oxiwg` run unprivileged and talk to the service over a local endpoint:
  `/run/oxiwg.sock` (Linux), `/var/run/oxiwg.sock` (macOS) or `\\.\pipe\oxiwg` (Windows), overridable
  with `OXIWG_SOCKET`.
- The online DNS leak test runs in the unprivileged clients, not in the service.

### Crates

| Crate                                    | What it does                                                                                                                               |
| ---------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------ |
| `oxiwg-config`                           | Tunnel model and `.conf` reading/writing                                                                                                   |
| `oxiwg-platform`                         | Traits each OS implements: `TunnelBackend`, `Device`, `Routes`, `Dns`, `Firewall`, `Platform`                                              |
| `oxiwg-platform-win` / `-mac` / `-linux` | Per-OS implementation (each only builds on its own OS)                                                                                     |
| `oxiwg-engine`                           | Userspace WireGuard engine (`boringtun`), shared by Userspace and TAP                                                                      |
| `oxiwg-l2`                               | Ethernet layer for the TAP engine: framing, ARP and Neighbor Discovery for a virtual gateway                                               |
| `oxiwg-manager`                          | Brings a tunnel up and down: engine, firewall, addresses, routes, pinned server route and DNS, with rollback; health checks and reconnect  |
| `oxiwg-ipc`                              | Messages between the service and its clients over a named pipe or Unix socket                                                              |
| `oxiwg-daemon`                           | Service logic: stored tunnels, the active session, history, latency, health checks and request handling                                    |
| `oxiwg-service`                          | Privileged service/daemon binary (`oxiwg-service`)                                                                                         |
| `oxiwg-dnsleak`                          | DNS leak test: the online probe through bash.ws and the verdict the UI and CLI show                                                        |
| `oxiwg-reports`                          | Local crash reports (panic hook, every build) and, with the `usage-log` feature, the usage log, verbose mode, scrubbing and the zip export |
| `oxiwg-mobile`                           | A tunnel inside a phone app: the userspace engine over a TUN descriptor from the system, and whether the server answers                    |
| `oxiwg-android`                          | JNI layer between the Android app (`mobile/`) and `oxiwg-mobile`                                                                           |
| `oxiwg-cli`                              | `oxiwg` command                                                                                                                            |
| `oxiwg-tray`                             | Tray app with an on-demand iced window                                                                                                     |
| `oxiwg-server`                           | Managing the devices of a `wg-quick` server: edits its `.conf`, applies changes live, backups                                              |
| `oxiwg-server-cli`                       | `oxiwg-server` command, on top of `oxiwg-server`; not related to `oxiwg-service`                                                           |
| `oxiwg-server-panel`                     | Web panel of `oxiwg-server`: a small HTTP server on `127.0.0.1` and its page                                                               |

### IPC protocol

`oxiwg-ipc` sends length-prefixed [postcard](https://docs.rs/postcard) frames:

```
u32 LE length | u16 LE protocol version | postcard payload
```

`length` counts the version and the payload and is at most `MAX_FRAME` (16 MiB). Postcard is not
self-describing, so both ends must speak the same `PROTOCOL_VERSION`; a mismatch fails with a clear
error. **Bump `PROTOCOL_VERSION` (its `BASE_VERSION`) whenever a `Request`/`Response` type changes
shape.** Debug logging of messages is redacted (no keys). Builds with the `usage-log` feature have extra
variants at the end of `Request`/`Response` and set the version's high bit (`0x8000`), so a usage-log
tray and a normal service (or the other way round) refuse each other instead of misreading frames.

Endpoint security: on Unix the socket is owned by root with the `oxiwg` group (or `sudo`/`wheel`, or
`admin` on macOS); the on-demand helper's socket belongs to the user who started it. On Windows the pipe
rejects remote clients and lets in SYSTEM, administrators and one user, whose SID the tray passes with
`--owner-sid`: for a helper on its command line, for the installed service in its registration, which a
later `install` without the option (the setup program's upgrade) keeps. A service registered without a
SID lets in every interactive user. `GetConfig` returns private keys, so this is what guards them.

### How the service starts

- **Helper (default).** When the tray finds no service, it runs `oxiwg-service run --helper` elevated
  (UAC on Windows, `pkexec` on Linux, `osascript` on macOS). Quitting the tray stops it; a helper with no
  client for 60 s stops by itself.
- **Installed service.** `oxiwg-service install|uninstall` registers a Windows service "OxiWG", a launchd
  daemon `com.oxiwg.service` or a systemd unit `oxiwg.service`. The tray's _Startup_ settings call it,
  and also handle starting the tray at login (`Run` registry key, `~/.config/autostart` or a LaunchAgent).
- On start, the service removes what a crashed run may have left: the `inet oxiwg` nftables table and
  the `oxiwg0` interface on Linux, the pf anchor's rules and DNS settings on macOS, and on Windows the
  OxiWG WFP sublayer and its filters (our sessions are dynamic, so Windows normally drops them itself;
  this covers anything that outlived the process anyway). It does this only after it owns the IPC
  endpoint (the Windows pipe's first instance is created in `Listener::bind`), so a second service
  exits with "already running" without touching the kill switch of the one that is running. The
  helper and the Windows service log to
  `oxiwg-service.log` next to the tunnels folder; the last three runs' logs are kept as
  `oxiwg-service.1.log` (newest) to `.3.log`.
- An engine's `up` and `down` run on their own thread with a time limit (`manager/src/guarded.rs`), as
  they end in driver calls nothing can cancel. `Status` never waits for them: while the state is locked
  it answers with the tunnel being worked on as connecting.
- The tunnel that is up is noted in `active.json`, refreshed every minute. If the service finds it on
  start, the last run ended without closing the tunnel, and it goes into `history.json` as interrupted.

### Per-platform notes

**Linux.** Userspace uses `/dev/net/tun` with segmentation offload (TSO/GSO) and UDP GRO/GSO on by
default (`OXIWG_TUN_OFFLOAD=0` turns TUN offload off). Kernel uses the `wireguard` module over netlink.
The kill switch and DNS protection are an nftables table `inet oxiwg`.

**Windows.** One executable: `wintun.dll` (Userspace) and `wireguard.dll` (Kernel, WireGuardNT) are
embedded, and so is the TAP-Windows6 installer (`tap-windows-9.24.7-I601-Win10.exe`, signed by OpenVPN
Inc., drivers for amd64, arm64 and x86). When building for Windows, `crates/platform-win/build.rs`
downloads the official zips and the installer (pinned version and SHA-256) with `curl` and `tar`.
Offline, put both DLLs for your architecture and the installer renamed to `tap-windows.exe` in a folder
and build with `OXIWG_DLL_DIR=<folder>`. At runtime they are extracted to `%ProgramFiles%\OxiWG\lib` (only
administrators can write there), their SHA-256 is checked and they are loaded by full path. Adapters are
named `OxiWG`. DNS uses `SetInterfaceDnsSettings` (Windows 10 2004+). The kill switch uses WFP.
Tunnel files are encrypted with DPAPI for the computer, not for one account: the installed service
(SYSTEM) and the on-demand helper (the user, elevated) open the same ones. Other users are kept out by the
files' access list (SYSTEM and administrators only), and a file somebody else created is refused.
When it starts, the service gives `%ProgramData%\OxiWG` an access list of its own (others can only read)
and renames whatever another user had put there to `<name>.untrusted-<number>` (`crates/daemon/src/root.rs`;
not with `OXIWG_DATA_DIR`). Users can connect to the service's pipe but not create one of its instances, and
the programs check that the pipe belongs to SYSTEM, the administrators or the same user before sending
anything through it.

**macOS.** Creates a `utunN` interface. DNS is changed on every network service with `networksetup`
and restored on teardown. The kill switch and DNS protection load pf rules into the `com.apple/oxiwg`
anchor (the stock `/etc/pf.conf` already evaluates `com.apple/*`), enabling pf with a reference that is
released on teardown.

**TAP engine.** The adapter has a MAC and the tunnel looks like an Ethernet link with a router on it:
`oxiwg-l2` plays a virtual gateway (MAC `02:6f:78:69:77:67`) that answers ARP and IPv6 Neighbor
Discovery, and routes go through it instead of being on-link. The gateway is the first host of the
tunnel's subnet (`10.0.0.2/24` → `10.0.0.1`); a `/32` address is widened to `/24` so the gateway is
on-link. The IPv6 gateway is `fe80::1`. On Windows it takes the first free TAP-Windows6 (`tap0901`)
adapter, sets it connected, sets its MTU and makes the driver's DHCP answer with the tunnel's address.
If there is no `tap0901` adapter at all, it extracts the embedded installer to `%ProgramFiles%\OxiWG\lib`,
checks its SHA-256, runs it with `/S` (silent; the helper is already elevated) and waits for the new
adapter. An adapter that opens but refuses the TAP-Windows6 requests, or reports a driver older than
9.21 (NDIS 5 `tap0901`, often left by other programs), counts as broken: when no adapter works and
none is merely in use by another program, the installer runs once more per service run (finding
`tap0901` adapters, it updates their driver instead of adding one) and OxiWG tries again. Errors name
each adapter and the request that failed. TAP-Windows is GPLv2: it runs as a separate program, and its license and source pointer are in
`third-party/`.
On Linux it uses `/dev/net/tun` in TAP mode, which serves to test the Ethernet layer.

**Allow local network.** Private ranges are routed over the physical network's gateway and, with the
kill switch, let through together with link-local and multicast. The VPN keeps ranges covered by an
`AllowedIPs` entry (other than `0.0.0.0/0`), more specific `AllowedIPs` inside a range, and ranges holding
the tunnel's own address or DNS server. DNS protection still applies to the LAN's DNS.

**IPv6 around the tunnel.** When the `AllowedIPs` cover all of IPv4 but not of IPv6
(`TunnelConfig::leaves_ipv6_out`), the firewall blocks outbound IPv6 outside the tunnel even with the kill
switch off, except to the local network, the allowed adapters and an IPv6 endpoint. It refuses instead of
dropping, so programs fall back to IPv4 at once. If that is all the firewall has to do and it fails (no
`nft`), the tunnel still connects, with a warning in the log.

### The Android app

`mobile/` is a Flutter app: tunnels added from a QR code or a `.conf`, connecting, traffic and what to do
when something fails. It is still a **test build**, with a detailed log and a report to save. Packets
never leave Rust:

```
 Flutter (lib/)  ── MethodChannel ──  MainActivity.kt
                                      TunnelService.kt (VpnService)  ── JNI ──  oxiwg-android
                                                                                oxiwg-mobile ── oxiwg-engine
```

- `TunnelService` creates the TUN with Android's `VpnService.Builder` and hands its descriptor to Rust. It
  runs in the foreground without Flutter, so the tunnel stays up with the window closed. Android's
  _Always-on VPN_ and the restart after being killed go through the same start.
- **Window.** `Model` (`lib/model.dart`) asks for the status every second, only while the window is
  visible, and every page draws from it. Android's side answers what it knows; the words are in Dart.
- **Changing over** to another tunnel while connected keeps the old engine until the new TUN exists, so
  nothing goes around the VPN in between.
- **Outside the window.** The notification only changes with the state, never with counters, so it doesn't
  wake the phone up. `ConnectTile` is the quick settings button; it needs the phone unlocked to disconnect.
- **Kill switch.** It is Android's own _Block connections without VPN_, which no app can turn on; the app
  has a page that explains how. Android only says whether it is on while the VPN is up, so the app remembers
  the last answer and words it with care when disconnected.
- **Animations** has the desktop's three choices (`lib/motion.dart`). Android's own _Remove animations_
  counts as _None_.
- **QR codes.** `QrScanner.kt` shows the camera with CameraX and decodes with ZXing, on the phone. A
  tunnel's code has its private key: no picture is saved, and a code that isn't a tunnel is never shown.
- `oxiwg-mobile` has nothing of Android: what only the app can do (keep the socket out of the VPN, look a
  name up outside it) is its `Host` trait. An iOS app would implement it and handle the `utun` header.
- **Networks.** When the phone moves to another network, the engine is rebuilt on the same TUN: new
  socket, names looked up again, handshake at once. The app asks Android for the best network that isn't
  a VPN, because its own default network is the tunnel.
- **State.** As on the desktop (`oxiwg_manager::silence`): connected after a handshake, reconnecting when
  a handshake request goes 15 s without an answer. While the server is silent the engine is
  rebuilt with the usual backoff. No wait counts time asleep, so nothing wakes the phone up.
- **MTU** is 1280 unless the `.conf` says otherwise, as in WireGuard's own app: the network changes under
  the tunnel, so it can't be measured once on connect.
- **IPv6.** Android blocks an address family the VPN has nothing for. The app keeps that when the tunnel
  carries all of IPv4 or IPv6, and allows both families otherwise.
- **UDP GSO** is off on Android. Vendors backport it to old kernels, and on a phone tested every batch got
  lost without an error: normal downloads, uploads close to zero. So the kernel's answer
  (`batch::gso_supported`) can't be trusted there; the log says what it answered.
- **Log.** `oxiwg_mobile::log` writes the engine's log, every handshake message included, to a file in the
  same private folder (up to two of 4 MB). `TestLog.kt` adds what the phone was doing: a sample every 10 s
  while connected and awake (counters, CPU per engine thread, signal, current), screen, sleep, battery saver
  and network changes, and which version of the app was asked to connect or disconnect, and from where (the
  app, the tile, the notification or Android). After connecting it also pings the tunnel's DNS server (or
  1.1.1.1) with small and full packets, alone and three at once. _Save report_ writes all of it where the
  user chooses; the log is never sent anywhere. This much detail is for the test builds.
- Each tunnel is a `name.conf` in the app's private `no_backup` folder, not encrypted further yet.

Building needs [Flutter](https://docs.flutter.dev/get-started/install), the Android SDK (Gradle downloads the
NDK), Java 17 or newer (Android Studio brings one), and the Rust target:

```sh
rustup target add aarch64-linux-android
cargo xtask dist-android                 # dist/oxiwg-<commit>-android-arm64.apk
cd mobile && flutter analyze && flutter test
```

Flutter does the work: its Gradle build also runs Cargo for `crates/android`. `dist-android` runs
`flutter build apk --release --target-platform android-arm64` in `mobile/`, after checking the Rust target
and the signing key, and says when the APK is signed with the debug key. Running Flutter directly works
too, but give it the platform: without it, it builds for the emulator as well.

Only 64-bit ARM is supported. For the emulator on a PC, add the `x86_64-linux-android` target and use
`cargo xtask dist-android --emulator`.

**Signing.** Android only installs an update signed with the same key as the installed app. The key is not
in the repository: give the build its path in `OXIWG_KEYSTORE` (key alias `oxiwg`) and its password in
`OXIWG_KEYSTORE_PASSWORD`. Without them it is signed with your computer's debug key. The test build's
application id ends in `.test`, so it installs next to the future app instead of being replaced by it.

### The server tool

`oxiwg-server` (library) and `oxiwg-server-cli` (the `oxiwg-server` command) run on a WireGuard server,
apart from the three programs above. The library has all the logic so that another front end can use it.

- **The `.conf` is the only source of truth.** `document.rs` keeps the file as lines and changes only
  those of one device; comments, `PostUp` and unknown settings stay byte for byte. Names and key dates
  are comments inside `[Peer]` (`# Name = …`, `# KeysSince = …`); a paused device has its lines commented
  with `#paused# `. It refuses files it can't read without guessing.
- **Plan, then commit.** Each change is a `Plan` with the new text and the `Step`s for the running
  interface. `Admin::commit` takes a lock, checks that the file is still the one it planned on, saves a
  backup, replaces the file atomically and applies the steps. If a step fails, everything goes back.
- **`wg set`, not `wg syncconf`.** Steps come from comparing the old and the new file, so peers that only
  the running interface has are never dropped. Routes follow `wg-quick`'s rules, `Table` included.
- **Rotating without a cut.** WireGuard gives an address to a single peer, so the new keys are a second
  `[Peer]` with `# NewKeysFor = <current key>` and no `AllowedIPs`: it can complete a handshake but gets no
  traffic, also after `wg-quick` restarts. `Admin::plan_due` looks for that handshake and then
  puts the new keys in the device's own `[Peer]`.
- **What happens on its own.** `plan_due` also pauses devices whose `# Expires = …` has passed.
  `oxiwg-server watch` calls it every 2 seconds, in a systemd service (`watcher.rs`) that `commit` starts
  when something can become due and that disables itself when nothing can. Undoing one of these changes
  writes it in `held.json`, so that it doesn't happen again at once.
- **Last seen.** `history.rs` keeps in `history.json` when each device was seen, since WireGuard forgets it
  when the interface starts. Each look at the devices updates it. A device only counts as unused for the
  time in which its connections couldn't have been missed.
- **Isolation.** `firewall.rs` writes an nftables table that drops what comes from the interface and goes
  back into it. A `drop` there is final and an `accept` isn't, so it never opens what other rules close. An
  empty chain named after the hash of the rules tells whether they are up to date. The service puts them in
  before `wg-quick` starts (`oxiwg-server isolate`) and checks them every 15 seconds.
- **`SaveConfig = true` is refused**, since `wg-quick` would overwrite the names and paused devices.
- Private keys of devices only exist in memory (`ClientConfig`) and never reach a file, a log or `Debug`.

**The web panel** (`crates/server-panel`) runs as root, so it does little: HTTP/1.1 parsed with `httparse`,
one request per connection, size and time limits, and no files served except the four built in.

- It listens on `127.0.0.1` only. As any local user can reach that, `/api` needs a random key made for
  each run. The link has it after `#`; the page moves it to `sessionStorage` and sends it as an
  `Authorization` header, so there is no cookie another site could make use of. Requests whose `Host`
  isn't local are refused (DNS rebinding).
- The page is plain HTML, CSS and JavaScript in `assets/`, with no build step and nothing from outside
  (`Content-Security-Policy`). Text from the server is only added as text, never as HTML.
- It has no logic of its own: each request calls the same `Admin` functions as the commands. A new
  device's configuration goes out in that one answer and is not kept.

There is no WireGuard module in many containers; to try it for real there, install `wireguard-tools` and
`wireguard-go` (`wg-quick` falls back to it) and use network namespaces. `--config-dir` works on a copy
without touching any interface.

_Release server tool_ also uses the program it builds on a GitHub runner, which has the kernel's WireGuard
and systemd: [tests/server/e2e.sh](../tests/server/e2e.sh). It can run on any branch without making a
release. The script changes the machine's network and `/etc/wireguard`: run it only on a throwaway one.

### The window

The tray window uses [iced](https://iced.rs). It renders with wgpu by default; the status card is a WGSL
shader (`crates/tray/src/ui/glow.wgsl`). Without a GPU, or with _Light mode_ in Settings, it uses the
tiny-skia software renderer without the shader. On Linux the tray icon uses StatusNotifierItem (`ksni`).

Animation frames (`Message::Frame`) only run while `App::animating()` is true: window focused, Tunnels
page, and the _Animations_ level allows it (`crates/tray/src/motion.rs`). At the default _Reduced_ level a
state change starts a `Transition` (about 1.6 s of frames) and the window is otherwise redrawn only on IPC
updates. The speed graph is drawn into a `canvas::Cache` that is cleared only when a new sample arrives.

## Building

Needs the stable Rust toolchain (`rust-toolchain.toml` pins `stable` with `rustfmt` and `clippy`).

```sh
cargo build --workspace                 # debug
cargo build --release -p oxiwg-tray -p oxiwg-service -p oxiwg-cli
```

The release profile uses fat LTO with one codegen unit, and optimizes some large UI/GPU dependencies for
size. The dev profile keeps only line tables (`debug = "line-tables-only"`): backtraces still have file
and line, and `target/debug` stays much smaller.

### Release package (`cargo xtask dist`)

`cargo xtask dist` builds the release binaries for your machine and collects everything a tester needs
in `dist/oxiwg-<commit>-<platform>/` (`-dirty` is added to the commit with uncommitted changes). The
_Release build_ workflow runs the same command, so a local package matches the CI one:

```text
oxiwg-tray, oxiwg-service, oxiwg     .exe on Windows (wintun.dll and wireguard.dll are embedded)
README.md, LICENSE-MIT, LICENSE-APACHE
windows-testing.md                   Windows only
THIRD-PARTY/
  rust-dependencies.txt              license texts of every Rust crate in the build (cargo-about)
  Inter-LICENSE.txt, JetBrainsMono-LICENSE.txt
  every file in third-party/windows/ Windows only: Wintun, WireGuardNT...
```

```sh
cargo install cargo-about --locked --features cli   # once (prerequisite); needed for rust-dependencies.txt
cargo xtask dist                                    # host target
cargo xtask dist --target x86_64-pc-windows-msvc    # another target (rustup target add it first)
cargo xtask dist --no-build                         # repackage what is already built
cargo xtask dist --no-notices                       # quick local test without cargo-about
cargo xtask help                                    # every command; `cargo xtask dist --help` for one
```

Without cargo-about, `cargo xtask dist` offers to install it when run in a terminal (and fails with the
command to run in scripts and CI). On `*-windows-msvc` targets it adds `-C target-feature=+crt-static` to your `RUSTFLAGS`, so the `.exe`
files need no Visual C++ redistributable. The Windows build downloads the pinned Wintun and WireGuardNT
zips (see `crates/platform-win/build.rs`); offline, point `OXIWG_DLL_DIR` at a folder with both DLLs.
The xtask itself is `xtask/` (its only dependency is clap, for the options and the help), run through the
alias in `.cargo/config.toml`.

**Third-party licenses.** Licenses of non-Rust components embedded in the binaries live in
[`third-party/`](../third-party/README.md), copied verbatim from the pinned downloads; update them together
with `build.rs`. A new Windows component only needs its license file in `third-party/windows/` and a row
in `third-party/README.md`. The Rust crates' notices come from `cargo about` with
[`about.toml`](../about.toml) (keep its `accepted` list in sync with `deny.toml`) and the
[`about.hbs`](../about.hbs) template.

### Server tool (`cargo xtask dist-server`)

Builds only `oxiwg-server` into `dist/oxiwg-server-linux-<arch>/`, with its guide and licenses. By
default it is a static program (musl) that runs on any distribution, for your computer's architecture;
`--target` chooses another:

```sh
rustup target add x86_64-unknown-linux-musl
cargo xtask dist-server
```

It builds on Windows and macOS too, with the linker that comes with Rust (`rust-lld`).

**Releases.** Each program has its own versions, tags and releases, so one can come out without the
others:

| Program      | Tag                 | Version in                    | Changelog                                                            | Workflow              |
| ------------ | ------------------- | ----------------------------- | -------------------------------------------------------------------- | --------------------- |
| Client       | `v<version>`        | `Cargo.toml` (workspace)      | [CHANGELOG.md](../CHANGELOG.md)                                      | _Release build_       |
| Server tool  | `server-v<version>` | `crates/server-cli/Cargo.toml` | [crates/server-cli/CHANGELOG.md](../crates/server-cli/CHANGELOG.md) | _Release server tool_ |

To release the server tool, bump the version there and in `crates/server` and `crates/server-panel`, add its section to
the changelog, update the version in [server.md](server.md), and run _Release server tool_ with
**draft_release** ticked. Only the client is marked as GitHub's _latest_ release: leave that box unticked
when publishing the others.

### Windows installer (`cargo xtask dist --installer`)

With `--installer`, a Windows `dist`/`dist-log` also turns the folder into a setup program with
[NSIS](https://nsis.sourceforge.io) 3.08 or newer (preinstalled on GitHub's `windows-2022` runner, not on `windows-latest`; `apt install
nsis` or `brew install makensis` builds the same installer on Linux or macOS):
`dist/oxiwg-<version>-windows-x64[-usagelog]-setup.exe`. The script is
[`installer/windows/oxiwg.nsi`](../installer/windows/oxiwg.nsi). The xtask passes it the version and a
generated list of the packaged files (`target/<package>-files.nsh`), so the uninstaller deletes exactly
what was installed. It looks for the compiler in `MAKENSIS`, then `Program Files\NSIS`, then `PATH`.

```sh
cargo xtask dist --installer                  # build, package and make the setup program
cargo xtask dist --no-build --installer       # only repackage what is already built
```

How it behaves:

- Per machine, in `Program Files\OxiWG` (administrator rights): the elevated helper and the service run
  these files, so users can't change them. It is also where the service extracts its DLLs (`lib\`).
  Registered in _Settings → Apps_ under `HKLM\…\Uninstall\OxiWG`; never rename that key.
- **Version.** `VERSION` is `[workspace.package] version` in `Cargo.toml`. A setup program refuses to run
  over a newer installed version (Cargo-style comparison: `1.0.0` > `1.0.0-beta.2`; exit code 3 when
  silent), upgrades an older one in place and repairs the same one.
- **Upgrade order.** Before copying, it runs the *installed* `oxiwg-tray --quit` (asks the running tray
  to quit through its single-instance event, which also stops its helper; exit code 0 quit, 2 none was
  running, 1 still running) and `oxiwg-service stop` (stops the Windows service, keeping its
  registration, and any helper left). The old programs do it, so they speak the IPC version of what is
  running. A program whose file is still locked after that is ended with `taskkill`. Afterwards, if the
  service was installed (or the _Background service_ component / `/SERVICE` is chosen), it runs
  `oxiwg-service install`, which re-registers and starts it. The tray is started unelevated through
  Explorer: from the finish page, or after a silent upgrade if it was running before.
- **Uninstall** quits the tray, runs `oxiwg-service stop` and `uninstall`, deletes the listed files,
  `lib\` and the tray's _Start at login_ entry when it points to the install folder, and asks (default:
  no; silent: no) before deleting `%ProgramData%\OxiWG` and `%APPDATA%\OxiWG`.
- The installer is not code-signed, so SmartScreen warns about an unknown publisher.

**Releasing a version.** Bump `version` in `[workspace.package]` (`Cargo.toml`), turn _Unreleased_ in
[`CHANGELOG.md`](../CHANGELOG.md) into that version with its date (and update the links at the end of the
file), and merge it; then run
the _Release build_ workflow with **release_tag** `v<version>`. The workflow refuses a tag that doesn't
match the version, because the installer decides between upgrade and downgrade by that version.

### Usage-log build (`cargo xtask dist-log`)

`cargo xtask dist-log` takes the same options as `dist` and builds the same release binaries with the
`usage-log` feature of `oxiwg-service`, `oxiwg-tray` and `oxiwg-cli`, into
`dist/oxiwg-<commit>-<platform>-usagelog/`. The _Release build_ workflow's **usage_log** box runs it. What
the build does for users is in the [README](../README.md#usage-log-build); how it is put together:

- The feature is off by default in every crate (`oxiwg-reports`, `oxiwg-ipc`, `oxiwg-daemon`,
  `oxiwg-service`, `oxiwg-tray`, `oxiwg-cli`). Normal builds compile none of the code: modules, IPC
  variants and match arms are behind `#[cfg(feature = "usage-log")]`.
- Events are recorded with `oxiwg_reports::usage!("event", { "key": value, ... })`. Without the
  feature the macro expands to dead code (`if false`) that only borrows the values, so call sites need
  no `cfg` and no unused-variable warnings appear; nothing is evaluated or kept.
- `oxiwg_reports::usage` writes `usage-<day>.jsonl` (events, one JSON object per line with `t` and
  `ev`) and `service-<day>.log` (a second `tracing` layer copying the service log) into
  `<data folder>/usage`, rotating per UTC day and every 8 MB, and deleting the oldest files beyond 50 MB.
  Every line goes through `scrub` (public IPs cut to their first half, key-shaped strings replaced,
  MAC addresses cut to their maker's half (also when written with spaces, as in `route print`;
  longer byte strings such as a DHCPv6 DUID keep only their first two bytes), network masks kept, the host name and `Users\<name>` / `/home/<name>` folders
  replaced). Warnings and errors from `tracing` are also recorded as `log` events (without the `log.*`
  fields, which name source files on the build machine).
- Events: `service_start`/`service_stop`, `connect` (engine, options as set and as applied:
  `dns_protected`, `kill_switch_on`, `took_ms`), `settings_applied` (settings changed while connected),
  `engine_unavailable`, `connect_failed`, `disconnect` (reason, duration, bytes, reconnects),
  `handshake_stale`, `reconnect` and `reconnect_failed` (cause, attempt), `network_change` (adapters
  added/removed), `sleep` (minutes without a summary: the machine slept), `minute` (bytes,
  `rx_kbit_s`/`tx_kbit_s`, latency probe/samples/lost/loss_pct/min/avg/max, `lan_latency`,
  `server_latency`, handshake age), `server_silent` and `server_back` (see Reconnecting), `state` (written when recording is turned on: the active tunnel, its engine and options, how
  long it has been up; `tunnel: null` with none), `verbose`, `usage_log`, `export`, `log`.
- Turning recording on starts the next `minute` from that moment (traffic and probes while it was off
  are not lumped into it), and latency samples are only kept while recording.
- `lan_latency` probes the LAN's router (the IPv4 default route's gateway outside the tunnel) with
  ICMP, TCP 53 or TCP 80, and `server_latency` the VPN server's public address with ICMP or TCP 443, 22
  or 80, to tell Wi-Fi loss from loss on the way to the server and past it. They hold the same fields
  as `latency` plus `gateway` or `server`, or `{"skipped": why}` when the kill switch blocks the probes,
  the address isn't known or it never answers.
- A TCP latency probe that takes ≥ 900 ms on a path that normally answers in under 450 ms lost its
  first SYN (TCP resends it after about 1 s): it counts as lost, not as a slow round trip.
- The trace log leaves out the tray's `Status`/`WaitChange` polling; it logs a `status changed` line
  when a tunnel's state, settings or error change.
  In this build latency is probed whenever a tunnel is up, not only while the window watches it.
- Verbose mode swaps the service's `EnvFilter` through a `reload` layer to `<OXIWG_LOG or info>,oxiwg=trace`;
  its end time lives in `usage/verbose-until`, checked every 20 s. `usage/disabled` marks recording off.
- The export (`Request::ExportUsageLog`) is a zip built in memory by a small deflate writer
  (`oxiwg_reports::zip`, on `flate2` and `crc32fast`), newest usage files first, kept under 14 MB to
  fit an IPC frame; files left out are counted in its README.

### Crash reports

Every build installs `oxiwg_reports::crash::install` first thing in `oxiwg-service` and `oxiwg-tray`: a
panic hook that writes the message, location, thread and a backtrace to
`crash-<YYYYMMDD-HHMMSS>-<program>.txt` (newest 20 kept), then runs the default hook. The service's go
to `<data folder>/crashes` (`Request::CrashReports`, also in the diagnostics report), the tray's to the
user's config folder. The tray shows the newest one not dismissed yet as a banner; dismissing stores
its time in the config folder's `crash-seen`. Release binaries are stripped, so their backtraces are
mostly addresses: the message and location are the useful part.

## Running from source

```sh
sudo ./target/debug/oxiwg-service run            # in another terminal; Ctrl+C brings the tunnel down
./target/debug/oxiwg import my-tunnel.conf
./target/debug/oxiwg connect my-tunnel
./target/debug/oxiwg-tray
```

Without the service, for quick tests:

```sh
cargo run -p oxiwg-service -- check my-tunnel.conf          # validate a .conf
sudo ./target/debug/oxiwg-service up my-tunnel.conf         # Userspace
sudo ./target/debug/oxiwg-service up my-tunnel.conf kernel  # Kernel
sudo ./target/debug/oxiwg-service up my-tunnel.conf tap     # TAP
```

`up` options:

```
--kill-switch         block everything that doesn't go through the tunnel
--dns-protection      DNS only goes to the tunnel's servers (on automatically in full tunnel)
--allow-if <index>    adapter the kill switch lets through (on Windows, its LUID)
--no-reconnect        don't reconnect when there's no handshake for 180 s
```

### Environment variables

| Variable                                    | Effect                                                                                                 |
| ------------------------------------------- | ------------------------------------------------------------------------------------------------------ |
| `OXIWG_LOG`                                 | Log level, e.g. `debug`                                                                                |
| `OXIWG_SOCKET`                              | Service endpoint (socket path or pipe name)                                                            |
| `OXIWG_DATA_DIR`                            | Tunnels folder (history and the service log go next to it)                                             |
| `OXIWG_DLL_DIR`                             | Windows build: folder with `wintun.dll`, `wireguard.dll` and `tap-windows.exe`, instead of downloading |
| `OXIWG_TUN_OFFLOAD`                         | Linux: `0` turns TUN segmentation offload off                                                          |
| `OXIWG_DNSLEAK_URL`, `OXIWG_DNSLEAK_DOMAIN` | Point the online DNS leak test at a local stand-in for bash.ws                                         |

## Checks and tests

There is **no automatic CI**: nothing runs on push or on pull requests. Run these locally before every
push:

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo deny check            # licenses, advisories, duplicates and sources
```

With the usage-log feature too:

```sh
FEATURES=oxiwg-service/usage-log,oxiwg-tray/usage-log,oxiwg-cli/usage-log
cargo clippy --workspace --all-targets --features $FEATURES -- -D warnings
cargo test --workspace --features $FEATURES,oxiwg-reports/usage-log,oxiwg-daemon/usage-log
```

Tests with a real TUN interface, nftables and the kernel module on Linux (need root, `iproute2` and
`nftables`):

```sh
sudo -E cargo test -p oxiwg-platform-linux -- --ignored --test-threads=1
```

Benchmarks for the engine are in `crates/engine/examples` (`loopback_bench`, `udp_flood`).

Cross-checks without the other OS:

- **Windows:** `cargo clippy --workspace --target x86_64-pc-windows-gnu` (needs `gcc-mingw-w64-x86-64`;
  use `OXIWG_DLL_DIR` if the DLL download isn't reachable).
- **macOS:** `ring` needs the Apple SDK, so a full macOS build only works on a Mac (or the manual CI).

### Fuzzing and Miri

[`fuzz/`](../fuzz) is a workspace of its own, for `cargo-fuzz`, with a target for each piece that reads data
from outside: tunnel files (`config`), IPC messages (`ipc`), the TAP engine's frames (`ethernet`),
segmentation offload (`offload`), the server's file (`server_conf`), the panel's requests (`panel_http`)
and what a report hides (`reports`). They need nightly. Run the matching one after changing one of those,
and add a normal test for whatever it finds:

```sh
export RUSTFLAGS='--cfg=curve25519_dalek_backend="fiat"'   # cargo-fuzz drops .cargo/config.toml's
cargo +nightly fuzz run config -- -max_total_time=60
```

Miri checks the `unsafe` code that needs no system calls:

```sh
MIRIFLAGS=-Zmiri-disable-isolation cargo +nightly miri test -p oxiwg-l2 -p oxiwg-config -p oxiwg-platform
```

A checklist for testing on a real Windows machine, including the TAP engine, is in
[windows-testing.md](windows-testing.md).

## GitHub workflows

All workflows are **manual only** (`workflow_dispatch`): Actions tab → pick the workflow → _Run
workflow_ on the branch you want. Only people with write access can start them. Each one starts with
read-only `GITHUB_TOKEN` permissions, and third-party actions are pinned to a commit SHA, with the
version in a comment next to it; update both together.

| Workflow                      | File                                            | What it does                                                                                                                                                                                                                                                                                              |
| ----------------------------- | ----------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| CI                            | [ci.yml](../.github/workflows/ci.yml)           | fmt, clippy and tests on Windows, macOS and Linux                                                                                                                                                                                                                                                         |
| Release build                 | [release.yml](../.github/workflows/release.yml) | `cargo xtask dist` (or `dist-log` with **usage_log** ticked) for Windows (default) or all platforms, plus the Windows setup program (`--installer`); the packages are run artifacts for 30 days. With **release_tag** (`v` + the `Cargo.toml` version, e.g. `v0.1.0`) it also creates a _draft_ GitHub Release with one zip per platform and the setup program; review it and publish it from the Releases page |
| Release server tool | [release-server.yml](../.github/workflows/release-server.yml) | `cargo xtask dist-server` for x64 Linux, and tries it on a real server; with **draft_release** ticked, also a _draft_ GitHub Release `server-v<version>` |
| Windows test                  | [windows-test.yml](../.github/workflows/windows-test.yml) | Installs OxiWG on Windows runners and tries it for real: see [below](#windows-test) |
| Dependencies (cargo-deny)     | [deny.yml](../.github/workflows/deny.yml)       | `cargo deny check`                                                                                                                                                                                                                                                                                        |
| Vulnerabilities (OSV-Scanner) | [osv.yml](../.github/workflows/osv.yml)         | Looks `Cargo.lock` up in the [OSV database](https://osv.dev); the report is in the run's summary and, on the public repository, in _Security → Code scanning_                                                                                                                                             |
| Downloads page | [pages.yml](../.github/workflows/pages.yml) | Builds [site/](../site) and publishes it on GitHub Pages: see [below](#downloads-page) |

### Downloads page

[site/](../site) is the [downloads page](https://fsadannn.github.io/OxiWG/): one static page made with
[Astro](https://astro.build), which lists the releases of each program. It tells them apart by the start of
the tag (`v`, `server-v`), since only the client is marked as "latest" on GitHub.

The releases are written into the page when it is built, and the visitor's browser then asks GitHub for the
current ones. So a release shows up as soon as it is published, and the _Downloads page_ workflow is only
needed after changing the page. Running it after a release is still worthwhile: GitHub limits
anonymous requests per address, and a visitor over that limit sees the releases from the last build.

The Android app is left out until it can be released. Adding it takes an entry in `PRODUCTS`
([releases.ts](../site/src/releases.ts)) with the tag prefix `android-v`.

```sh
cd site
npm ci
npm run dev     # http://localhost:4321/OxiWG/
npm test
npm run build   # also checks the types; the result is in dist/
```

The build asks GitHub too; set `GITHUB_TOKEN` if it answers 403.

### Windows test

The _Windows test_ workflow installs OxiWG on GitHub's Windows runners and uses it: engine changes
over and over (every other round with traffic), the kill switch, the IPv6 block, the MTU, connecting
with no network, the on-demand helper, upgrading a published version that has tunnels saved (**from**,
`v0.1.5` unless you change it) and uninstalling. It tests the branch it is started on, or a
published release (**release**, e.g. `v0.1.5`), which is quicker because only the test server is built.
The results are in the run's summary; the full list and OxiWG's logs are in its artifacts.

[tests/windows/e2e.ps1](../tests/windows/e2e.ps1) does the work. The other end is
[test_server](../crates/engine/examples/test_server.rs), on the same runner at 127.0.0.2: it answers
pings, UDP and DNS from memory, so traffic crosses the tunnel without a second machine. The script
changes network settings and uninstalls OxiWG at the end: run it only on a throwaway machine.

What a runner can't tell, and still needs [a real computer](windows-testing.md):

- Wi-Fi, sleep, network changes, restarts, and sessions that last hours.
- The window, the tray and the administrator prompt.
- Other VPN clients and third-party firewalls.
- The kill switch's exception for the server's address (the test server is on loopback, which is
  always let through), and a server or path with a smaller MTU than the adapter's.
- Windows 10 and 11: runners have Windows Server.

## Dependencies and licenses

OxiWG is licensed under MIT OR Apache-2.0. Dependency licenses are checked with
[cargo-deny](https://github.com/EmbarkStudios/cargo-deny) using [deny.toml](../deny.toml), which only
allows open, permissive licenses:

```sh
cargo install cargo-deny --locked
cargo deny check licenses   # licenses only
cargo deny check            # also known vulnerabilities, duplicates and sources
```

If a new dependency brings another license, `cargo deny` fails and names it; add it to `deny.toml` with a
comment naming the crate that needs it.

### Reconnecting

**Endpoint names.** A rebuild (a reconnect, or a live settings change) keeps the firewall on while the
engine is down, and DNS protection then lets no lookup out. The session keeps the addresses of the last
successful lookup (`manager/src/endpoints.rs`): a settings change uses them directly, and a reconnect
looks the name up again for up to 4 s and falls back to them. So with DNS blocked, a server that moved to
another address is only found after a manual disconnect and connect.

**Dead or idle.** A rebuilt tunnel is up as soon as its engine is, whether or not the server answers.
After a stale handshake the daemon watches for a new one (`manager/src/silence.rs`): if none comes in 15 s
although the tunnel sent something or has keepalives, its state is `Reconnecting` until the server
answers (or, with automatic reconnect off, an error). The tray's notifications come from those changes.

**Loss probes.** Every 5 s, while a client watches, the router, the server and the latency target are
probed at the same time (`daemon/src/latency.rs`). A host is first tried with every kind of probe; from
then on only with the kind that answered, because falling back to another one would hide the loss. On
Windows the TCP probes send their SYN only once (`SIO_TCP_INITIAL_RTO`).

**MTU.** Without `MTU =` in the `.conf`, `manager/src/mtu.rs` chooses one before the engine starts. It
pings the server outside the tunnel with packets that can't be fragmented (`PathProbe`): first the size a
1420 tunnel needs together with a small one, so the usual case costs one round trip, and only if the big
one is lost, every candidate at once, twice each. With a server that doesn't answer it waits 1 s and uses
the adapter's MTU. The candidates are 1420 and the multiples of 16 from 1280 below it, because the server
pads its packets to 16 bytes up to its own MTU: with 1320 here, its full packets leave with 1328 and are
lost on a path that fits exactly 1320. The result is kept per server and route for rebuilds, which skip the
measurement (settings changes) or can't do it (the kill switch blocks pings). On Windows the size of IPv6
pings can't be controlled, so a server reached over IPv6 always uses the adapter's MTU.

### Parallel encryption (`parallel-crypto`)

Optional and **off by default**, releases included: `cargo build --release -p oxiwg-service --features
parallel-crypto`. It affects Userspace and TAP, which share `oxiwg-engine`; the Kernel engine encrypts in
the driver. With it, up to three helper threads per direction encrypt and decrypt whole batches
(`crates/engine/src/parallel.rs`), and the thread that sends or writes them takes the results in the order
they were read, so packets are never reordered. It is adaptive: the helpers start when one thread spends
over half its time on packets, and stop when traffic falls to half of what it handled alone. The rest of
the time they sleep. Decryption is parallel only on Linux: elsewhere a receive returns one datagram, too
little to share.

It is off because encryption is rarely what limits a tunnel. Measured on 4 virtual CPUs, 1420-byte packets:

| Case                                               | Off         | On          |
| -------------------------------------------------- | ----------- | ----------- |
| Linux, whole tunnel over real TUN adapters, TCP    | 5.5 Gbit/s  | 4.9 Gbit/s  |
| Linux, encrypt and send only, nothing else running | 11 Gbit/s   | 22 Gbit/s   |
| Windows, two engines without adapters, batches     | 2.6 Gbit/s  | 3.0 Gbit/s  |
| Windows, the same, one packet at a time            | 2.3 Gbit/s  | 2.2 Gbit/s  |
| Windows, encrypt and send only                     | 3.3 Gbit/s  | 4.4 Gbit/s  |

Idle, at 100 Mbit/s and at 1 Gbit/s the CPU use is about the same. Two engines and their load
share the CPUs in the whole-tunnel cases, so a computer with more cores could gain more there.

### The boringtun fork

The userspace engine uses [boringtun-oxiwg](https://github.com/fsadannn/boringtun-oxiwg), our fork of
[cloudflare/boringtun](https://github.com/cloudflare/boringtun) with only the protocol core (`noise`) and
security fixes upstream never merged. Its `FORK.md` lists what was removed and which upstream pull requests
it carries. The crate is still called `boringtun`, so the code imports it as before. OxiWG pins it by tag
in the workspace `Cargo.toml`; to upgrade, release a new tag in the fork, change the tag there and run
`cargo update -p boringtun`. `deny.toml` allows that git source and no other.

**Identifiers.** Handshakes and sessions have random identifiers, so they don't say which peer they belong
to. All the peers of an engine share an `IndexTable`, which does.

**X25519 backend.** curve25519-dalek (X25519 in boringtun and in the key editor) is built with its
`fiat` backend: field arithmetic generated and formally verified by
[fiat-crypto](https://github.com/mit-plv/fiat-crypto). It costs about 12% per X25519 operation (≈48 µs
instead of ≈42 µs on x86-64), a few tens of microseconds per handshake. It is a compiler flag, not a
Cargo feature: `.cargo/config.toml` sets `--cfg=curve25519_dalek_backend="fiat"` in both `rustflags` and
`rustdocflags` (doctests and `cargo doc` go through rustdoc). Cargo ignores those whenever `RUSTFLAGS` or
`RUSTDOCFLAGS` is set, so if you set either, add the flag to it yourself (the CI workflow and `cargo xtask`
on Windows do for `RUSTFLAGS`); `oxiwg-config` refuses to build without it.

**Padding.** The engine gives each peer's `Tunn` the device MTU (`Tunn::set_mtu`), so outgoing packets
are padded with zeros to a multiple of 16 bytes, as the WireGuard whitepaper (5.4.6) and the other
implementations do, which hides their exact length. Padding never goes past the MTU: a packet within 16
bytes of it is padded up to the MTU and no further. The receiver drops the
padding using the IP header's length. The device is created with the effective MTU (the tunnel's `MTU`, or
the detected one), and a different MTU means a new device and a new engine, so the value never goes
stale while the engine runs.

Known vulnerabilities can also be checked with [OSV-Scanner](https://google.github.io/osv-scanner/):

```sh
docker run --rm -v "$PWD:/src:ro" ghcr.io/google/osv-scanner:v2.8.0 scan source --config /src/osv-scanner.toml --lockfile /src/Cargo.lock
```

Or, with the `osv-scanner` binary from its [releases](https://github.com/google/osv-scanner/releases):
`osv-scanner scan source --config osv-scanner.toml --lockfile Cargo.lock`.

Advisories that were reviewed and don't affect OxiWG are listed in [`osv-scanner.toml`](../osv-scanner.toml), each with
the reason and what would remove it. Add new ones there only after checking how the crate is used.

## Assets

**Icons.** The sources are the SVGs in [assets/icons](../assets/icons): `oxiwg.svg` (app) and
`tray-*.svg` (tray states; the `-16` ones drop the wave so "Ox" stays readable at 16 px;
`tray-template.svg` for the macOS menu bar). After editing one, run `assets/icons/render.sh` (needs
`rsvg-convert` and ImageMagick) to regenerate the PNGs, `oxiwg.ico` and the raw RGBA files the tray
embeds.

**Fonts.** The window embeds Inter and JetBrains Mono ([assets/fonts](../assets/fonts)), both under the
SIL Open Font License 1.1 (license files next to them). They are subsets (Latin, punctuation, arrows
and a few symbols) made with [assets/fonts/subset.sh](../assets/fonts/subset.sh); other characters fall
back to the system's fonts.

**Screenshots** for the README live in [docs/images](images).

## Contributing

See [CONTRIBUTING.md](../CONTRIBUTING.md). Security problems go through [SECURITY.md](../SECURITY.md).
