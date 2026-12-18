# Third-party components

License texts of the third-party binaries that OxiWG embeds or ships (not Rust crates). Files in
`windows/` apply to Windows builds only: `cargo xtask dist` copies every file there into the Windows
package's `THIRD-PARTY/` folder, so a new component only needs its license file and a row here.

| Component | Version | License | Source | License file |
|---|---|---|---|---|
| `wintun.dll` (Userspace engine), by WireGuard LLC | 0.14.1 (`wintun-0.14.1.zip`) | Prebuilt Binaries License | <https://www.wintun.net/builds/> | [windows/wintun-LICENSE.txt](windows/wintun-LICENSE.txt) |
| `wireguard.dll` (Kernel engine, WireGuardNT), by WireGuard LLC | 1.1 (`wireguard-nt-1.1.zip`) | Prebuilt Binaries License | <https://download.wireguard.com/wireguard-nt/> | [windows/wireguard-nt-LICENSE.txt](windows/wireguard-nt-LICENSE.txt) |
| TAP-Windows6 installer (driver `tap0901`, `tapinstall.exe`), by OpenVPN Inc. | 9.24.7 (`tap-windows-9.24.7-I601-Win10.exe`) | GPL-2.0 (header `tap-windows.h` also MIT) | <https://github.com/OpenVPN/tap-windows6>, tag `9.24.7` | [windows/tap-windows-COPYING.txt](windows/tap-windows-COPYING.txt) |

Both DLLs are the official prebuilt binaries, downloaded with a pinned SHA-256 by
[`crates/platform-win/build.rs`](../crates/platform-win/build.rs) and redistributed unmodified under
WireGuard LLC's *Prebuilt Binaries License* (not the GPL of their source code). Their license files are
the `LICENSE.txt` inside those exact zips. OxiWG only calls them through their public API (`wintun.h`,
`wireguard.h`), which that license allows. When build.rs moves to a new version, replace these files
with the `LICENSE.txt` from the new zips.

The TAP-Windows6 installer is embedded unmodified, as downloaded from
<https://build.openvpn.net/downloads/releases/> with a pinned SHA-256 (see
`crates/platform-win/build.rs`). It runs as a separate program only when the TAP engine needs
the driver; OxiWG does not link to it. Its complete source code is available at the repository
and tag above.

The fonts' licenses (SIL OFL 1.1) live next to them in [`assets/fonts`](../assets/fonts), and the Rust
crates' notices are generated with `cargo about` (see [`about.toml`](../about.toml)).
