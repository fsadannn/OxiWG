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
fn preshared_and_misspelled_keys_are_hidden_in_debug() {
    let key = "xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=";
    let psk = "TrMvSoP4jYQlY6RIzBgbssQqY3vxI2Pi+y71lOWWXX0=";
    let text = format!(
        "[Interface]\nPrivateKey = {key}\nPrivatKey = {psk}\nAddress = 10.0.0.2/32\n\
         [Peer]\nPublicKey = {key}\nPresharedKey = {psk}\nPresharedKy = {psk}\nAllowedIPs = 0.0.0.0/0\n"
    );
    let cfg: TunnelConfig = text.parse().unwrap();
    assert!(cfg.peers[0].preshared_key.is_some());
    let dbg = format!("{cfg:?}");
    assert!(dbg.contains("PrivatKey") && dbg.contains("PresharedKy"));
    assert!(!dbg.contains(psk), "{dbg}");
}

#[test]
fn dns_takes_servers_and_domains_but_not_mistakes() {
    let parse = |dns: &str| {
        let key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
        format!("[Interface]\nPrivateKey = {key}\nAddress = 10.0.0.2/32\nDNS = {dns}\n")
            .parse::<TunnelConfig>()
    };
    let good = "1.1.1.1, fd00::1, corp.example, example.com., ~lan, ~., my_host, 7.example, señal.example";
    let dns = parse(good).unwrap().interface.dns;
    assert_eq!(dns.servers.len(), 2);
    assert_eq!(dns.search_domains.len(), 7);
    for bad in [
        "1.1.1.300",
        "1.1.1",
        "-x",
        "--flag",
        "a b",
        "a..b",
        "1.1.1.1:53",
        "a;b",
        "a/b",
        "~",
    ] {
        assert!(parse(bad).is_err(), "{bad}");
    }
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

#[test]
fn ipv4_only_full_tunnels_leave_ipv6_out() {
    let leaves_out = |allowed: &str| {
        let k = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
        format!("[Interface]\nPrivateKey={k}\n[Peer]\nPublicKey={k}\nAllowedIPs={allowed}\n")
            .parse::<TunnelConfig>()
            .unwrap()
            .leaves_ipv6_out()
    };
    assert!(leaves_out("0.0.0.0/0"));
    assert!(leaves_out("0.0.0.0/1, 128.0.0.0/1"));
    assert!(leaves_out("0.0.0.0/0, fd00::/64"));
    assert!(!leaves_out("0.0.0.0/0, ::/0"));
    assert!(!leaves_out("0.0.0.0/0, ::/1, 8000::/1"));
    // Split tunnels: the rest is meant to stay outside.
    assert!(!leaves_out("10.0.0.0/8"));
    assert!(!leaves_out("0.0.0.0/1"));
    assert!(!leaves_out("::/0"));
}
