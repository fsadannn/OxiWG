use oxiwg_config::{ConfigError, Endpoint, TunnelConfig};

const FULL: &str = include_str!("data/full-tunnel.conf");

#[test]
fn parses_full_tunnel() {
    let cfg: TunnelConfig = FULL.parse().unwrap();
    let i = &cfg.interface;
    assert_eq!(i.addresses.len(), 2);
    assert_eq!(i.dns.servers.len(), 2);
    assert_eq!(i.dns.search_domains, ["corp.example"]);
    assert_eq!(i.mtu, Some(1420));
    assert_eq!(i.extra, [("PostUp".to_owned(), "echo up".to_owned())]);

    assert_eq!(cfg.peers.len(), 1);
    let p = &cfg.peers[0];
    assert!(p.preshared_key.is_some());
    assert_eq!(p.endpoint.as_ref().unwrap().to_string(), "203.0.113.10:51820");
    assert_eq!(p.persistent_keepalive, Some(25));
    assert!(cfg.is_full_tunnel());
}

#[test]
fn round_trips() {
    let cfg: TunnelConfig = FULL.parse().unwrap();
    let again: TunnelConfig = cfg.to_string().parse().unwrap();
    assert_eq!(cfg, again);
}

#[test]
fn private_key_is_hidden_in_debug() {
    let cfg: TunnelConfig = FULL.parse().unwrap();
    let dbg = format!("{cfg:?}");
    assert!(dbg.contains("<hidden>"));
    assert!(!dbg.contains(&cfg.interface.private_key.to_base64()));
}

#[test]
fn keys_are_case_insensitive_and_bare_ip_is_host_route() {
    let key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
    let text = format!(
        "[interface]\nprivatekey = {key}\naddress = 10.0.0.2\n[PEER]\npublickey={key}\nallowedips=10.1.0.0/16\n"
    );
    let cfg: TunnelConfig = text.parse().unwrap();
    assert_eq!(cfg.interface.addresses[0].to_string(), "10.0.0.2/32");
    assert!(!cfg.is_full_tunnel());
}

#[test]
fn reports_line_of_error() {
    let text = "[Interface]\nPrivateKey = not-base64!\n";
    let err = text.parse::<TunnelConfig>().unwrap_err();
    assert_eq!(err.line, 2);
    assert!(matches!(err.kind, ConfigError::InvalidKey { .. }));
}

#[test]
fn rejects_missing_interface_and_unknown_section() {
    let err = "[Peer]\n".parse::<TunnelConfig>().unwrap_err();
    assert!(matches!(err.kind, ConfigError::MissingField(_)));
    let err = "[Foo]\n".parse::<TunnelConfig>().unwrap_err();
    assert_eq!(err.kind, ConfigError::UnknownSection("foo".into()));
    let err = "# empty\n".parse::<TunnelConfig>().unwrap_err();
    assert_eq!(err.kind, ConfigError::MissingInterface);
}

#[test]
fn endpoints() {
    let v6: Endpoint = "[2001:db8::1]:51820".parse().unwrap();
    assert_eq!(v6.to_string(), "[2001:db8::1]:51820");
    assert!(v6.ip().is_some());
    let host: Endpoint = "vpn.example.com:443".parse().unwrap();
    assert!(host.ip().is_none());
    assert!("2001:db8::1:51820".parse::<Endpoint>().is_err());
    assert!(":51820".parse::<Endpoint>().is_err());
}
