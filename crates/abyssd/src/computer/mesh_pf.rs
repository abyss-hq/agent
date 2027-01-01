//! A separate filter anchor, active only for the lifetime of Mesh inside
//! another VPN. Never enable PF, reload pf.conf or touch routes or states.
mod policy;

use super::uplink::Tunnel;
use crate::exit::tool::run;
use abyss_protocol::DeviceMap;
use anyhow::{Result, ensure};
use pfctl::{AnchorChange, PfCtl, RulesetKind};
use policy::Policy;
use std::time::{Duration, Instant};

pub(super) use policy::MESH_TUN;

// Sort after the built-in numbered anchors, including the application firewall.
const ANCHOR: &str = "com.apple/io.abyssd.mesh";

async fn protected(vpn: &str) -> Result<bool> {
    if !PfCtl::new()?.is_enabled()? {
        return Ok(false);
    }
    let main = run("pfctl", &["-sr"], "").await?;
    let Some(anchor) = policy::vpn_anchor(&main) else {
        return Ok(false);
    };
    let rules = run("pfctl", &["-a", anchor, "-sr"], "").await?;
    Ok(policy::protects(&rules, vpn))
}

#[derive(Default)]
pub(super) struct MeshPf {
    checked: Option<(Policy, Instant)>,
    // Unknown until the first check, including after an interrupted shutdown.
    active: Option<bool>,
}

impl MeshPf {
    async fn installed(&mut self) -> Result<usize> {
        let live = run("pfctl", &["-a", ANCHOR, "-sr"], "").await?;
        let count = policy::owned(&live);
        // A foreign rule revokes our claim to this anchor, even during Drop.
        if count.is_err() {
            self.active = None;
        }
        count
    }

    pub(super) async fn clear(&mut self) {
        self.checked = None;
        if self.remove().await.is_err() {
            eprintln!("Cannot clear the Mesh firewall rules");
        }
    }

    async fn remove(&mut self) -> Result<()> {
        if self.active != Some(false) && nix::unistd::geteuid().is_root() && self.installed().await? != 0 {
            PfCtl::new()?.flush_rules(ANCHOR, RulesetKind::Filter)?;
        }
        self.active = Some(false);
        Ok(())
    }

    pub(super) async fn sync(&mut self, interface: &str, map: &DeviceMap, vpn: Option<&Tunnel>) {
        let vpn = vpn.map(|vpn| vpn.name.as_str());
        let Ok(policy) = Policy::new(interface, vpn, map, abyss_core::now()) else {
            self.clear().await;
            return;
        };
        let same = self.checked.as_ref().filter(|(previous, _)| previous == &policy);
        if same.is_some_and(|(_, at)| at.elapsed() < Duration::from_secs(5)) {
            return;
        }
        if self.apply(&policy, same.is_some()).await.is_err() {
            eprintln!("Cannot verify or install the Mesh firewall rules");
            self.clear().await;
            return;
        }
        self.checked = Some((policy, Instant::now()));
    }

    async fn apply(&mut self, policy: &Policy, same: bool) -> Result<()> {
        if !protected(&policy.vpn).await? {
            return self.remove().await;
        }
        let count = self.installed().await?;
        if same && self.active == Some(true) && count == policy.count() {
            return Ok(());
        }
        let mut change = AnchorChange::new();
        change.set_filter_rules(policy.rules()?);
        // Replace the whole set at once, including any peer revocations.
        PfCtl::new()?.set_rules(ANCHOR, change)?;
        self.active = Some(true);
        ensure!(
            self.installed().await? == policy.count(),
            "PF did not retain the Mesh rules"
        );
        Ok(())
    }
}

impl Drop for MeshPf {
    fn drop(&mut self) {
        // Cancellation may interrupt teardown before the normal clear call.
        if self.active == Some(true)
            && let Ok(mut pf) = PfCtl::new()
        {
            let _ = pf.flush_rules(ANCHOR, RulesetKind::Filter);
        }
    }
}
