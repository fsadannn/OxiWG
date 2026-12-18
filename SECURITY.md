# Security policy

OxiWG handles VPN keys and changes firewall, routing and DNS settings with administrator rights, so
security reports are taken seriously.

## Reporting a vulnerability

**Please don't open a public issue.** Report it privately through GitHub:
[Security → Report a vulnerability](https://github.com/fsadannn/OxiWG/security/advisories/new).

Include what you found, how to reproduce it, the OxiWG commit or release, your OS and the engine
(Kernel, Userspace or TAP). A diagnostics report helps, but remove anything you don't want to share.

This is a personal project maintained in spare time: expect a first reply within about a week. Once a
fix is ready, it is released and the advisory is published, crediting you if you want.

## Scope

In scope: the OxiWG programs (tray, service, CLI) and their IPC, the kill switch and DNS protection,
key handling, the on-demand helper and the system service, and the files they write.

Out of scope, please report upstream instead:
- the WireGuard protocol implementation in [boringtun](https://github.com/cloudflare/boringtun) (OxiWG
  uses it as a library, through our fork [boringtun-oxiwg](https://github.com/fsadannn/boringtun-oxiwg);
  a flaw that only the fork has can be reported here);
- WireGuardNT and Wintun ([WireGuard](https://www.wireguard.com/)), and TAP-Windows6
  ([OpenVPN](https://github.com/OpenVPN/tap-windows6));
- vulnerabilities in other Rust crates, unless OxiWG uses them in an unsafe way.

## Supported versions

Only the latest release and `main` receive fixes.
