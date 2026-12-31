//! The kill switch on macOS. PF rules in an anchor of the stock ruleset
//! route all TCP and UDP into a TUN and block the rest. Rules without
//! state also cover connections opened before the switch.
//!
//! Never reload pf.conf, turn PF off for everybody, flush states or touch
//! another anchor.
use super::{
    Interface,
    tool::{output, run},
};
use abyss_core::StateDir;
use anyhow::{Context, Result, bail, ensure};
use nix::unistd::{Gid, getegid, setegid};
use pfctl::{
    AddrFamily, AnchorChange, Direction, DropAction, FilterRule, FilterRuleAction, FilterRuleBuilder, Icmp6Type,
    IcmpType, Ip, PfCtl, PoolAddr, Port, Proto, Route, RulesetKind,
};
use std::{future::pending, sync::Arc};
use tun_rs::{AsyncDevice, DeviceBuilder};

/// Outside of the range that the system assigns. After a crash, a rule
/// that still names this interface must not lead into another VPN.
const TUN: &str = "utun518";
const ANCHOR: &str = "com.apple/000.io.abyssd";
/// The effective group that sets the agent's sockets apart from those of
/// other root processes.
const GROUP: u32 = 51788;

pub struct Guard {
    tun: Arc<AsyncDevice>,
    mesh: Option<Interface>,
}

/// PF knows a socket by the group of the process that has opened it. Call
/// this before the first connection.
pub fn identify() {
    // `open` refuses to continue without it.
    let _ = setegid(Gid::from_raw(GROUP));
}

/// Without `open`, nothing but the network card's own needs gets out.
fn ruleset(open: Option<Option<&str>>) -> Result<Vec<FilterRule>> {
    let rule = |action| {
        let mut rule = FilterRuleBuilder::default();
        rule.action(action).direction(Direction::Out).quick(true);
        rule
    };
    let pass = || rule(FilterRuleAction::Pass);
    let dhcp = |family, from, to| {
        let mut rule = pass();
        rule.af(family)
            .proto(Proto::Udp)
            .from(Port::from(from))
            .to(Port::from(to));
        rule.build()
    };
    let mut rules = vec![
        pass().interface("lo0").build()?,
        dhcp(AddrFamily::Ipv4, 68, 67)?,
        dhcp(AddrFamily::Ipv6, 546, 547)?,
    ];
    for kind in [Icmp6Type::RouterSol, Icmp6Type::NeighbrSol, Icmp6Type::NeighbrAdv] {
        let mut neighbor = pass();
        neighbor.af(AddrFamily::Ipv6).proto(Proto::IcmpV6);
        rules.push(neighbor.icmp_type(IcmpType::Icmp6(kind)).build()?);
    }
    if let Some(mesh) = open {
        if let Some(mesh) = mesh {
            let range = Ip::from(pfctl::ipnetwork::IpNetwork::V4("100.64.0.0/10".parse()?));
            rules.push(pass().interface(mesh).to(range).build()?);
        }
        rules.push(pass().interface(TUN).build()?);
        for proto in [Proto::Tcp, Proto::Udp] {
            rules.push(pass().proto(proto).user(0).group(GROUP).build()?);
        }
        for proto in [Proto::Tcp, Proto::Udp] {
            let tun = Route::route_to(PoolAddr::from(pfctl::Interface::from(TUN)));
            rules.push(pass().proto(proto).route(tun).build()?);
        }
    }
    rules.push(rule(FilterRuleAction::Drop(DropAction::Drop)).build()?);
    Ok(rules)
}

/// The crate cannot list rules, so ask the utility.
async fn check_root() -> Result<()> {
    for line in output("pfctl", &["-sr"], "").await?.lines().map(str::trim) {
        if line == r#"anchor "com.apple/*" all"# {
            return Ok(());
        }
        ensure!(
            !line.starts_with("anchor ") && !(line.starts_with("pass ") && line.contains(" quick ")),
            "Another PF rule comes before the anchor com.apple"
        );
    }
    bail!("The PF rules of macOS have no anchor com.apple")
}

/// Replaces the rules at once, so that repeating it opens no gap.
async fn install(open: Option<Option<&str>>) -> Result<()> {
    check_root().await?;
    let mut change = AnchorChange::new();
    change.set_filter_rules(ruleset(open)?);
    let mut pf = PfCtl::new()?;
    pf.set_rules(ANCHOR, change).context("PF did not accept the rules")?;
    // PF stays on until the next boot. The system's own rules allow
    // everything, and another program may count on it by then.
    pf.try_enable().context("Cannot turn PF on")
}

/// A state lets its connection skip new rules. Our rules create none, so
/// these belong to somebody else. Do not drop them, and claim no protection.
fn no_states() -> Result<()> {
    ensure!(
        PfCtl::new()?.get_states()?.is_empty(),
        "Another firewall keeps PF states, which bypass the kill switch"
    );
    Ok(())
}

fn uninstall() -> Result<()> {
    Ok(PfCtl::new()?.flush_rules(ANCHOR, RulesetKind::Filter)?)
}

impl Guard {
    pub async fn open(_: &StateDir, uid: u32, _: u16, keep: bool) -> Result<Self> {
        ensure!(
            uid == 0 && getegid().as_raw() == GROUP,
            "The kill switch needs the installed service, which runs as root"
        );
        let tun = DeviceBuilder::new()
            .name(TUN)
            .mtu(super::MTU)
            .build_async()
            .context("Cannot create the network interface utun518")?;
        let mtu = super::MTU.to_string();
        for args in [
            &[TUN, "inet", "192.0.2.1", "192.0.2.1", "mtu", &mtu, "up"][..],
            &[TUN, "inet6", "fd00:ac::1", "prefixlen", "128", "alias"],
        ] {
            run("ifconfig", args, "").await?;
        }
        no_states()?;
        // A first activation that failed must not leave a block that nobody
        // knows about. An older block stays.
        if let Err(err) = install(Some(None)).await {
            if !keep {
                let _ = uninstall();
            }
            return Err(err);
        }
        Ok(Self {
            tun: Arc::new(tun),
            mesh: None,
        })
    }

    pub fn tun(&self) -> Arc<AsyncDevice> {
        self.tun.clone()
    }

    /// The Mesh interface comes and goes with the signed map.
    pub async fn set_mesh(&mut self, mesh: Option<Interface>) -> Result<()> {
        if self.mesh == mesh {
            return Ok(());
        }
        self.mesh = mesh;
        self.verify().await
    }

    /// PF reports no changes. The regular check has to find them.
    pub async fn changed(&self) {
        pending().await
    }

    /// Restore what another program may have replaced.
    pub async fn verify(&mut self) -> Result<()> {
        install(Some(self.mesh.as_ref().map(|(name, _)| &**name))).await
    }

    /// Stop serving, but keep blocking. The kernel removes the TUN.
    pub async fn leave(self) -> Result<()> {
        install(None).await
    }

    pub async fn close(&mut self) -> Result<()> {
        uninstall()
    }
}

/// Block everything before the network starts.
pub async fn protect(_: &StateDir, _: u32) -> Result<()> {
    install(None).await
}

/// Release a block left by a client that cannot start any more.
pub async fn recover(_: &StateDir, _: u32) -> Result<()> {
    uninstall()
}
