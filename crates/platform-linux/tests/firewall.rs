//! Kill switch and DNS protection with real nftables. Needs root and `nft`:
//!     sudo -E cargo test -p oxiwg-platform-linux -- --ignored --test-threads=1
#![cfg(target_os = "linux")]

use std::net::UdpSocket;

use oxiwg_platform::{Firewall, FirewallPolicy};
use oxiwg_platform_linux::NftFirewall;

/// `true` if the system lets the datagram be sent (nftables returns EPERM when dropping it on output).
fn can_send(to: &str) -> bool {
    let s = UdpSocket::bind("0.0.0.0:0").unwrap();
    match s.send_to(b"x", to) {
        Ok(_) => true,
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => false,
        Err(e) => panic!("unexpected error sending to {to}: {e}"),
    }
}

#[test]
#[ignore = "needs root and changes the firewall"]
fn kill_switch_blocks_everything_but_endpoint() {
    assert!(can_send("192.0.2.55:9"));
    let mut fw = NftFirewall::default();
    fw.enable(&FirewallPolicy {
        kill_switch: true,
        tunnel_interface: 999_999, // no real interface: only what is explicitly allowed passes
        allowed_endpoints: vec!["198.51.100.7:51820".parse().unwrap()],
        ..Default::default()
    })
    .expect("apply rules (root?)");
    assert!(!can_send("192.0.2.55:9"), "the kill switch should block");
    assert!(can_send("198.51.100.7:51820"), "the endpoint must pass");
    assert!(!can_send("198.51.100.7:51821"), "another endpoint port must not");
    assert!(can_send("127.0.0.1:9"), "loopback always passes");
    fw.disable().unwrap();
    assert!(can_send("192.0.2.55:9"), "disabling restores everything");
}

#[test]
#[ignore = "needs root and changes the firewall"]
fn dns_protection_only_allows_tunnel_servers() {
    let mut fw = NftFirewall::default();
    fw.enable(&FirewallPolicy {
        dns_servers: Some(vec!["192.0.2.53".parse().unwrap()]),
        ..Default::default()
    })
    .expect("apply rules (root?)");
    assert!(can_send("192.0.2.53:53"));
    assert!(
        !can_send("192.0.2.99:53"),
        "DNS to another server must be blocked"
    );
    assert!(can_send("192.0.2.99:443"), "other traffic is untouched");
    // Atomic replace: applying another policy leaves no stale rules.
    fw.enable(&FirewallPolicy {
        dns_servers: Some(vec!["192.0.2.99".parse().unwrap()]),
        ..Default::default()
    })
    .unwrap();
    assert!(can_send("192.0.2.99:53"));
    assert!(!can_send("192.0.2.53:53"));
    drop(fw);
    assert!(
        can_send("192.0.2.53:53") && can_send("192.0.2.99:53"),
        "dropping it deletes the table"
    );
}
