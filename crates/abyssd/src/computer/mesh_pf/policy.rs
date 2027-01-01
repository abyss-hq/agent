//! Only the inner IPv4 packets on the device opened by Mesh can match.
//! Leave DNS to the existing firewall and leave no PF state behind.
use abyss_protocol::DeviceMap;
use anyhow::{Result, ensure};
use pfctl::{
    Direction, Endpoint, FilterRule, FilterRuleAction, FilterRuleBuilder, IcmpType, Port, PortUnaryModifier, Proto,
    StatePolicy,
};
use std::net::Ipv4Addr;

// Don't leave an ordinary, readily recycled utun number in PF after a crash.
pub(crate) const MESH_TUN: &str = "utun519";
const LABEL: &str = "io.abyssd.mesh";

pub(super) fn owned(live: &str) -> Result<usize> {
    let label = format!(r#" label "{LABEL}""#);
    let mut count = 0;
    for line in live.lines().map(str::trim).filter(|line| !line.is_empty()) {
        ensure!(line.ends_with(&label), "another owner uses the Mesh firewall anchor");
        count += 1;
    }
    Ok(count)
}

/// Support the system wildcard followed by a single unqualified VPN policy.
/// Don't guess how another administrator's custom rules should interact.
pub(super) fn vpn_anchor(main: &str) -> Option<&str> {
    let mut lines = main
        .lines()
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.starts_with("scrub-anchor "));
    if lines.next()? != r#"anchor "com.apple/*" all"# {
        return None;
    }
    let name = lines.next()?.strip_prefix("anchor \"")?.strip_suffix("\" all")?;
    if name.is_empty()
        || name.starts_with("com.apple")
        || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
        || !lines.all(|s| s == r#"anchor "com.apple.internet-sharing" all"#)
    {
        return None;
    }
    Some(name)
}

/// The VPN must itself permit the selected external interface and deny
/// unmatched packets. A default route through utun alone is insufficient.
pub(super) fn protects(rules: &str, vpn: &str) -> bool {
    let mut lines = rules.lines().map(str::trim).filter(|s| !s.is_empty());
    if !matches!(
        lines.next_back(),
        Some("block drop quick all" | "block return quick all")
    ) {
        return false;
    }
    let pass = format!("pass quick on {vpn} all");
    lines.any(|s| {
        matches!(
            s.strip_prefix(&pass),
            Some(" flags S/SA keep state" | " keep state" | " no state")
        )
    })
}

fn utun(name: &str) -> bool {
    name.strip_prefix("utun")
        .is_some_and(|index| !index.is_empty() && index.len() <= 9 && index.bytes().all(|b| b.is_ascii_digit()))
}

fn mesh_ip(text: &str) -> Result<Ipv4Addr> {
    let ip: Ipv4Addr = text.parse()?;
    ensure!(
        matches!(ip.octets(), [100, 64..=127, _, _]),
        "invalid Mesh address for PF"
    );
    Ok(ip)
}

#[derive(PartialEq)]
pub(super) struct Policy {
    pub(super) vpn: String,
    local: Ipv4Addr,
    peers: Vec<Ipv4Addr>,
}

impl Policy {
    pub(super) fn new(interface: &str, vpn: Option<&str>, map: &DeviceMap, now: u64) -> Result<Self> {
        let vpn = vpn.ok_or_else(|| anyhow::anyhow!("missing VPN interface"))?;
        ensure!(map.expires_at > now && !map.peers.is_empty(), "no current Mesh peers");
        ensure!(
            interface == MESH_TUN && utun(vpn) && interface != vpn,
            "invalid Mesh or VPN interface"
        );
        let local = mesh_ip(&map.this.ipv4)?;
        let peers = map
            .peers
            .iter()
            .map(|peer| mesh_ip(&peer.ipv4))
            .collect::<Result<Vec<_>>>()?;
        ensure!(!peers.contains(&local), "duplicate Mesh address");
        Ok(Self {
            vpn: vpn.to_owned(),
            local,
            peers,
        })
    }

    pub(super) fn count(&self) -> usize {
        self.peers.len() * 8
    }

    pub(super) fn rules(&self) -> Result<Vec<FilterRule>> {
        let local = self.local;
        let mut rules = Vec::with_capacity(self.count());
        for &ip in &self.peers {
            for (direction, from, to) in [(Direction::Out, local, ip), (Direction::In, ip, local)] {
                let mut pass = FilterRuleBuilder::default();
                pass.action(FilterRuleAction::Pass)
                    .label(LABEL)
                    .interface(MESH_TUN)
                    .direction(direction)
                    .quick(true)
                    .keep_state(StatePolicy::None);
                for kind in [IcmpType::EchoReq, IcmpType::EchoRep] {
                    rules.push(
                        pass.clone()
                            .proto(Proto::Icmp)
                            .from(from)
                            .to(to)
                            .icmp_type(kind)
                            .build()?,
                    );
                }
                let non_dns = Port::One(53, PortUnaryModifier::NotEqual);
                pass.from(Endpoint::new(from, non_dns)).to(Endpoint::new(to, non_dns));
                for proto in [Proto::Tcp, Proto::Udp] {
                    rules.push(pass.proto(proto).build()?);
                }
            }
        }
        Ok(rules)
    }
}
