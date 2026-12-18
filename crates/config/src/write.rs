use std::fmt::{self, Write as _};

use crate::model::TunnelConfig;

fn join<T: fmt::Display>(items: &[T]) -> String {
    let mut out = String::new();
    for (i, item) in items.iter().enumerate() {
        if i > 0 {
            out.push_str(", ");
        }
        let _ = write!(out, "{item}");
    }
    out
}

/// Writes the tunnel in `.conf` format, including the private key.
impl fmt::Display for TunnelConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let i = &self.interface;
        writeln!(f, "[Interface]")?;
        writeln!(f, "PrivateKey = {}", i.private_key.to_base64())?;
        if !i.addresses.is_empty() {
            writeln!(f, "Address = {}", join(&i.addresses))?;
        }
        if !i.dns.is_empty() {
            let mut all: Vec<String> = i.dns.servers.iter().map(ToString::to_string).collect();
            all.extend(i.dns.search_domains.iter().cloned());
            writeln!(f, "DNS = {}", all.join(", "))?;
        }
        if let Some(port) = i.listen_port {
            writeln!(f, "ListenPort = {port}")?;
        }
        if let Some(mtu) = i.mtu {
            writeln!(f, "MTU = {mtu}")?;
        }
        for (k, v) in &i.extra {
            writeln!(f, "{k} = {v}")?;
        }

        for p in &self.peers {
            writeln!(f)?;
            writeln!(f, "[Peer]")?;
            writeln!(f, "PublicKey = {}", p.public_key)?;
            if let Some(psk) = &p.preshared_key {
                writeln!(f, "PresharedKey = {psk}")?;
            }
            if !p.allowed_ips.is_empty() {
                writeln!(f, "AllowedIPs = {}", join(&p.allowed_ips))?;
            }
            if let Some(ep) = &p.endpoint {
                writeln!(f, "Endpoint = {ep}")?;
            }
            if let Some(ka) = p.persistent_keepalive {
                writeln!(f, "PersistentKeepalive = {ka}")?;
            }
            for (k, v) in &p.extra {
                writeln!(f, "{k} = {v}")?;
            }
        }
        Ok(())
    }
}
