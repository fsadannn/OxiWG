//! Kill switch and DNS protection with pf.
//!
//! The rules go in the `com.apple/oxiwg` anchor: the stock `/etc/pf.conf` already evaluates
//! `anchor "com.apple/*"`, so the system ruleset is left untouched. pf is enabled with a
//! reference (`pfctl -E`) and the reference is released on disable (`pfctl -X`), so pf is only
//! turned off again if nothing else needs it. Loading the anchor replaces its rules atomically.

use oxiwg_platform::{Firewall, FirewallPolicy, PlatformError, Result};
use tracing::{info, warn};

use crate::cmd::{run, run_all, run_stdin};
use crate::net::if_name;
use crate::pf_rules::ruleset;

const ANCHOR: &str = "com.apple/oxiwg";

#[derive(Debug, Default)]
pub struct PfFirewall {
    /// Reference from `pfctl -E`, held while our rules are loaded.
    token: Option<String>,
}

fn enable_pf() -> Result<String> {
    // `pfctl -E` prints "Token : <n>" (on stderr), whether pf was already enabled or not.
    let out = run_all("pfctl", &["-E"])?;
    out.lines()
        .find_map(|l| l.strip_prefix("Token : ").map(|t| t.trim().to_owned()))
        .ok_or_else(|| PlatformError::Other(format!("pfctl -E returned no token: {}", out.trim())))
}

/// Flushes the anchor if a previous run left rules in it. The pf reference that run held
/// can't be released (its token is lost), so pf itself stays enabled until reboot, which is
/// harmless with an empty anchor.
pub(crate) fn remove_stale() {
    if run("pfctl", &["-a", ANCHOR, "-s", "rules"]).is_ok_and(|r| !r.trim().is_empty()) {
        info!("removing leftover pf rules");
        if let Err(e) = run("pfctl", &["-a", ANCHOR, "-F", "all"]) {
            warn!(error = %e, "could not flush the pf anchor");
        }
    }
}

impl Firewall for PfFirewall {
    fn enable(&mut self, policy: &FirewallPolicy) -> Result<()> {
        let tunnel = if_name(policy.tunnel_interface)?;
        let allowed = policy
            .allowed_interfaces
            .iter()
            .map(|&i| if_name(i))
            .collect::<Result<Vec<_>>>()?;
        run_stdin(
            "pfctl",
            &["-a", ANCHOR, "-f", "-"],
            &ruleset(policy, &tunnel, &allowed),
        )?;
        if self.token.is_none() {
            match enable_pf() {
                Ok(t) => self.token = Some(t),
                Err(e) => {
                    let _ = run("pfctl", &["-a", ANCHOR, "-F", "all"]);
                    return Err(e);
                }
            }
        }
        info!(
            kill_switch = policy.kill_switch,
            dns = policy.dns_servers.is_some(),
            ipv6_blocked = policy.block_ipv6,
            "pf rules applied"
        );
        Ok(())
    }

    fn disable(&mut self) -> Result<()> {
        if let Some(token) = self.token.take() {
            run("pfctl", &["-a", ANCHOR, "-F", "all"])?;
            if let Err(e) = run("pfctl", &["-X", &token]) {
                warn!(error = %e, "could not release the pf reference");
            }
        }
        Ok(())
    }

    fn is_enabled(&self) -> bool {
        self.token.is_some()
    }
}

impl Drop for PfFirewall {
    fn drop(&mut self) {
        let _ = self.disable();
    }
}
