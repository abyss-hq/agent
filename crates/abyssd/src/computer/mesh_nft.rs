//! A VPN can block whatever does not leave through it, also what stays inside
//! of the Mesh. A rule of ours cannot overrule that, but such a VPN has to let
//! its own encrypted packets pass, and knows them by a mark. Packets on the
//! Mesh interface get the same one here. Everything that reaches this
//! interface ends in the agent, which seals it for a signed peer and sends it
//! through the VPN.
use super::uplink::{Tunnel, system::Routes};
use crate::{exit::tool::nft, names::SERVER};
use abyss_protocol::DeviceMap;
use anyhow::Result;
use crabtables::{AsyncSocket, Family};
use std::time::{Duration, Instant};

const TABLE: &str = "abyss_mesh";
/// The client of Mullvad looks at two marks, as its documentation of
/// split tunneling for nftables says: this one on the packet, and another
/// one on the connection.
const MULLVAD: (u32, u32) = (0x6d6f_6c65, 0xf41);

#[derive(Default)]
pub(super) struct MeshNft {
    /// The name of the Mesh interface, the mark and the number of rules.
    active: Option<(String, u32, usize)>,
    checked: Option<Instant>,
}

/// DNS stays with the rules of the VPN, and so does any other interface. Only
/// the agent itself answers for the names of the Mesh.
fn rules(mesh: &str, mark: u32) -> Vec<String> {
    let connection = if mark == MULLVAD.0 { MULLVAD.1 } else { mark };
    let mut rules = Vec::new();
    for (chain, side) in [
        ("output", format!("oifname \"{mesh}\" ip daddr 100.64.0.0/10")),
        ("input", format!("iifname \"{mesh}\" ip saddr 100.64.0.0/10")),
    ] {
        for kind in [
            "meta l4proto icmp",
            "tcp sport != 53 tcp dport != 53",
            "udp sport != 53 udp dport != 53",
        ] {
            rules.push(format!(
                "add rule inet {TABLE} {chain} {side} {kind} ct mark set {connection} meta mark set {mark}"
            ));
        }
    }
    for (chain, side) in [
        ("output", format!("oifname \"{mesh}\" ip daddr {SERVER} udp dport 53")),
        ("input", format!("iifname \"{mesh}\" ip saddr {SERVER} udp sport 53")),
    ] {
        rules.push(format!(
            "add rule inet {TABLE} {chain} {side} ct mark set {connection} meta mark set {mark}"
        ));
    }
    rules
}

/// In place of an earlier table, if there is one.
fn remove() -> String {
    format!("add table inet {TABLE}\ndelete table inet {TABLE}\n")
}

async fn installed() -> Result<Option<usize>> {
    let mut nft = AsyncSocket::new()?;
    match nft.get_table(Family::Inet, TABLE).await {
        Err(err) if err.is_not_found() => return Ok(None),
        found => found?,
    };
    Ok(Some(nft.list_rules(Family::Inet, Some(TABLE), None).await?.len()))
}

impl MeshNft {
    pub(super) async fn clear(&mut self) {
        self.checked = None;
        // Without the right to look at them, the agent has never added any.
        let left = installed().await.unwrap_or(self.active.as_ref().map(|active| active.2));
        if left.is_some() && nft(&remove()).await.is_err() {
            eprintln!("Cannot clear the Mesh firewall rules");
            return;
        }
        self.active = None;
    }

    pub(super) async fn sync(&mut self, mesh: &str, _: &DeviceMap, vpn: Option<&Tunnel>) {
        if self.checked.is_some_and(|at| at.elapsed() < Duration::from_secs(5)) {
            return;
        }
        // Most VPNs without a mark block nothing, and nothing helps with the others.
        let mark = vpn.and_then(|vpn| Routes::read().ok()?.mark(vpn));
        let Some(mark) = mark else {
            if self.active.is_some() {
                self.clear().await;
            }
            self.checked = Some(Instant::now());
            return;
        };
        if self.install(mesh, mark).await.is_err() {
            eprintln!("Cannot install the Mesh firewall rules");
            self.clear().await;
        }
        self.checked = Some(Instant::now());
    }

    async fn install(&mut self, mesh: &str, mark: u32) -> Result<()> {
        let rules = rules(mesh, mark);
        let wanted = (mesh.to_owned(), mark, rules.len());
        if self.active.as_ref() == Some(&wanted) && installed().await? == Some(rules.len()) {
            return Ok(());
        }
        // Before the rules of a VPN, which filter at 0. A chain of this type
        // does not choose the route again for the new mark.
        let chains = ["output", "input"].map(|hook| {
            format!("add chain inet {TABLE} {hook} {{ type filter hook {hook} priority -150; policy accept; }}\n")
        });
        let script = format!(
            "{}add table inet {TABLE}\n{}{}\n",
            remove(),
            chains.concat(),
            rules.join("\n")
        );
        nft(&script).await?;
        self.active = Some(wanted);
        Ok(())
    }
}
