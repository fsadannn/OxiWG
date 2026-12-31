//! A `.conf` from anywhere: reading it never panics, and what is written reads back the same.
#![no_main]

use libfuzzer_sys::fuzz_target;
use oxiwg_config::TunnelConfig;

fuzz_target!(|text: &str| {
    let Ok(config) = text.parse::<TunnelConfig>() else {
        return;
    };
    let _ = (config.is_full_tunnel(), config.leaves_ipv6_out());
    let written = config.to_string();
    let again: TunnelConfig = written.parse().expect("it was written by OxiWG");
    assert!(again == config, "{written}");
    // The secrets never show up in a debug print. One written twice may also be there as something
    // public, such as a peer's key or a server's name.
    let debug = format!("{config:?}");
    let hidden = |secret: String| text.matches(&secret).count() > 1 || !debug.contains(&secret);
    assert!(hidden(config.interface.private_key.to_base64()));
    for psk in config.peers.iter().filter_map(|p| p.preshared_key) {
        assert!(hidden(psk.to_string()));
    }
    for domain in &config.interface.dns.search_domains {
        assert!(!domain.starts_with('-') && !domain.contains(|c: char| c.is_whitespace() || c == ','));
    }
});
