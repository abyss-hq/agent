//! The kill switch on Windows. Filters of the Windows Filtering Platform see
//! each connection, datagram and ping of this computer before it leaves, also
//! of sockets bound to a network card and of connections from before the
//! switch. The default routes lead into a TUN, and the agent's own sockets
//! name the network card instead (`abyss_core::uplink`).
//!
//! The block itself is persistent: it outlives the agent and a restart of the
//! computer, and has a copy for the time before the filtering service runs.
//! What is allowed next to it belongs to a session that ends with the process.
use super::{Device, Interface, dns::PUBLIC};
use abyss_core::{
    StateDir,
    uplink::{self, Card, Uplink},
};
use abyss_win::{acl, net};
use anyhow::{Context, Result, ensure};
use route_manager::{AsyncRouteListener, Route, RouteManager};
use std::{
    collections::HashSet,
    env, io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{sync::Notify, task::spawn_blocking, time::sleep};
use tokio_util::task::AbortOnDropHandle;
use tun_rs::DeviceBuilder;
use wfp::{
    ActionType, AppIdConditionBuilder, Condition, FilterBuilder, FilterEngine, FilterEngineBuilder, FilterEnumerator,
    FilterLifetime, Guid, IcmpConditionBuilder, InterfaceConditionBuilder, IpAddressConditionBuilder, Layer,
    LoopbackConditionBuilder, PortConditionBuilder, ProtocolConditionBuilder, ProviderBuilder, SubLayerBuilder,
    Transaction, WeightRange, delete_filter_by_guid, delete_provider, delete_sublayer,
};

const TUN: &str = "Abyss Exit";
/// Windows remembers a network by the identity of its interface.
const TUN_ID: u128 = 0x2f1f_4d5a_6a3e_4c0b_9f35_0ab7_55e5_1788;
const PROVIDER: Guid = Guid::from_u128(0x8c1d_7f5e_3b0a_4d61_a7c2_51e0_9d24_0000);
const SUBLAYER: Guid = Guid::from_u128(0x8c1d_7f5e_3b0a_4d61_a7c2_51e0_9d24_0001);
/// Each rule of the block has a number of its own after these.
const PERSISTENT: u128 = 0x8c1d_7f5e_3b0a_4d61_a7c2_51e0_9d24_1000;
const BOOT: u128 = 0x8c1d_7f5e_3b0a_4d61_a7c2_51e0_9d24_2000;
/// More than any earlier version had, to remove the rules of all of them.
const RULES: u128 = 64;
const BLOCK: u8 = 0;
const PERMIT: u8 = 8;

const V4: [Layer; 2] = [Layer::ConnectV4, Layer::AcceptV4];
const V6: [Layer; 2] = [Layer::ConnectV6, Layer::AcceptV6];

pub struct Guard {
    tun: Arc<Device>,
    index: u32,
    mesh: Option<Interface>,
    session: Option<Session>,
    changed: Arc<Notify>,
    _monitor: AbortOnDropHandle<()>,
}

type Rule = (Layer, ActionType, Vec<Condition>);

/// Nothing but what the network card itself needs.
fn block() -> Vec<Rule> {
    let mut rules = Vec::new();
    for layer in V4.into_iter().chain(V6) {
        rules.push((layer, ActionType::Block, vec![]));
        rules.push((layer, ActionType::Permit, vec![LoopbackConditionBuilder::new().build()]));
    }
    for (layers, local, remote) in [(V4, 68, 67), (V6, 546, 547)] {
        for layer in layers {
            rules.push((
                layer,
                ActionType::Permit,
                vec![
                    ProtocolConditionBuilder::udp().build(),
                    PortConditionBuilder::local().equal(local).build(),
                    PortConditionBuilder::remote().equal(remote).build(),
                ],
            ));
        }
    }
    // Solicitations and advertisements of routers and neighbors.
    for (layer, kinds) in [(Layer::ConnectV6, [133, 135, 136]), (Layer::AcceptV6, [134, 135, 136])] {
        for kind in kinds {
            rules.push((
                layer,
                ActionType::Permit,
                vec![
                    ProtocolConditionBuilder::icmpv6().build(),
                    IcmpConditionBuilder::r#type().equal(kind).build(),
                ],
            ));
        }
    }
    rules
}

fn add(rule: &Rule, guid: Option<Guid>, lifetime: FilterLifetime, change: &Transaction<'_>) -> io::Result<u64> {
    let (layer, action, conditions) = rule;
    let weight = if *action == ActionType::Block { BLOCK } else { PERMIT };
    let mut filter = FilterBuilder::default()
        .name("Abyss kill switch")
        .description("Lifted by: abyss exit off, or: abyss exit recover")
        .provider(PROVIDER)
        .sublayer(SUBLAYER)
        .layer(*layer)
        .weight(WeightRange::try_from(weight).expect("below 16"))
        .lifetime(lifetime)
        .action(*action);
    if let Some(guid) = guid {
        filter = filter.guid(guid);
    }
    for condition in conditions {
        filter = filter.condition(condition.clone());
    }
    filter.add(change)
}

/// The result of a change unless it has nothing to do.
fn done(result: io::Result<()>) -> io::Result<()> {
    // FWP_E_FILTER_NOT_FOUND, _PROVIDER_, _SUBLAYER_, FWP_E_NOT_FOUND and FWP_E_ALREADY_EXISTS
    const NOTHING: [u32; 5] = [0x8032_0003, 0x8032_0005, 0x8032_0007, 0x8032_0008, 0x8032_0009];
    match result {
        Err(err) if err.raw_os_error().is_some_and(|code| NOTHING.contains(&(code as u32))) => Ok(()),
        result => result,
    }
}

fn clear(change: &Transaction<'_>) -> io::Result<()> {
    for base in [PERSISTENT, BOOT] {
        for at in 0..RULES {
            done(delete_filter_by_guid(change, Guid::from_u128(base + at)))?;
        }
    }
    Ok(())
}

/// The persistent part. One transaction replaces it without a gap.
fn install() -> io::Result<()> {
    let mut engine = FilterEngineBuilder::default().open()?;
    let change = Transaction::new(&mut engine)?;
    clear(&change)?;
    done(
        ProviderBuilder::default()
            .name("Abyss")
            .guid(PROVIDER)
            .persistent()
            .add(&change),
    )?;
    done(
        SubLayerBuilder::default()
            .name("Abyss kill switch")
            .guid(SUBLAYER)
            .provider(PROVIDER)
            .weight(u16::MAX)
            .persistent()
            .add(&change),
    )?;
    for (at, rule) in (0..).zip(block()) {
        for (base, lifetime) in [
            (PERSISTENT, FilterLifetime::Persistent),
            (BOOT, FilterLifetime::Boottime),
        ] {
            add(&rule, Some(Guid::from_u128(base + at)), lifetime, &change)?;
        }
    }
    change.commit()
}

fn uninstall() -> Result<()> {
    let remove = || {
        let mut engine = FilterEngineBuilder::default().open()?;
        let change = Transaction::new(&mut engine)?;
        clear(&change)?;
        done(delete_sublayer(&change, SUBLAYER))?;
        done(delete_provider(&change, PROVIDER))?;
        change.commit()
    };
    remove().context("Cannot remove the rules of the Windows firewall engine")
}

/// Whether the system still has all rules, those of the session by their number.
fn whole(session: &[u64]) -> io::Result<bool> {
    let mut engine = FilterEngineBuilder::default().open()?;
    let look = Transaction::new(&mut engine)?;
    let mut filters: FilterEnumerator<'_> = FilterEnumerator::new(&look)?;
    let (mut guids, mut ids) = (HashSet::new(), HashSet::new());
    while let Some(filter) = filters.next() {
        let filter = filter?;
        if filter.provider() == Some(PROVIDER) {
            guids.insert(filter.guid());
            ids.insert(filter.id());
        }
    }
    let block = (0..block().len() as u128).all(|at| guids.contains(&Guid::from_u128(PERSISTENT + at)));
    Ok(block && session.iter().all(|id| ids.contains(id)))
}

/// What is allowed while the agent runs.
struct Session {
    /// The filters go when this closes.
    _engine: Mutex<FilterEngine>,
    filters: Vec<u64>,
}

impl Session {
    fn open(tun: u32, mesh: Option<u32>) -> io::Result<Self> {
        let mut allowed = Vec::new();
        let agent = AppIdConditionBuilder::new().equal(env::current_exe()?)?.build();
        let tun = InterfaceConditionBuilder::local().luid(net::luid(tun)?).build();
        for layer in V4.into_iter().chain(V6) {
            for condition in [&agent, &tun] {
                allowed.push((layer, ActionType::Permit, vec![condition.clone()]));
            }
        }
        if let Some(mesh) = mesh {
            let mesh = InterfaceConditionBuilder::local().luid(net::luid(mesh)?).build();
            let range = IpAddressConditionBuilder::remote()
                .subnet_v4(Ipv4Addr::new(100, 64, 0, 0), 10)
                .build();
            for layer in V4 {
                allowed.push((layer, ActionType::Permit, vec![mesh.clone(), range.clone()]));
            }
        }
        let mut engine = FilterEngineBuilder::default().dynamic().open()?;
        let change = Transaction::new(&mut engine)?;
        let filters = allowed
            .iter()
            .map(|rule| add(rule, None, FilterLifetime::Default, &change))
            .collect::<io::Result<_>>()?;
        change.commit()?;
        Ok(Self {
            _engine: engine.into(),
            filters,
        })
    }
}

/// The cards with the cheapest default routes besides that into the TUN.
fn find_uplink(tun: u32) -> Result<Uplink> {
    let routes = RouteManager::new()?.list()?;
    let best = |ipv6: bool| {
        routes
            .iter()
            .filter(|route| route.prefix() == 0 && route.destination().is_ipv6() == ipv6)
            .filter_map(|route| {
                let index = route.if_index().filter(|index| *index != tun)?;
                Some((net::metric(index, ipv6)? + route.metric().unwrap_or(0), index))
            })
            .min()
            .map(|(_, index)| index)
    };
    let (v4, v6) = (best(false), best(true));
    let cards = netdev::get_interfaces();
    let find = |index: Option<u32>| cards.iter().find(|card| Some(card.index) == index);
    Ok(Uplink {
        v4: find(v4).and_then(|card| {
            let mut addresses = card.ipv4.iter().map(|net| net.addr());
            Some(Card {
                index: card.index,
                address: addresses.find(|ip| !ip.is_link_local())?,
            })
        }),
        v6: find(v6).and_then(|card| {
            let addresses = card.ipv6.iter().zip(&card.ipv6_addr_flags);
            let mut usable = addresses.filter(|(net, flags)| {
                !net.addr().is_unicast_link_local() && !flags.deprecated && !flags.tentative && !flags.duplicated
            });
            Some(Card {
                index: card.index,
                address: usable.next()?.0.addr(),
            })
        }),
    })
}

/// The agent's sockets leave the default route first, then the TUN takes it.
fn route(tun: u32) -> Result<()> {
    uplink::set(Some(find_uplink(tun).context("Cannot read the routes")?));
    let mut manager = RouteManager::new()?;
    let present = manager.list()?;
    for any in [IpAddr::from(Ipv4Addr::UNSPECIFIED), Ipv6Addr::UNSPECIFIED.into()] {
        let ours = |route: &Route| route.prefix() == 0 && route.destination() == any && route.if_index() == Some(tun);
        if !present.iter().any(ours)
            && let Err(err) = manager.add(&Route::new(any, 0).with_if_index(tun).with_metric(0))
        {
            // Without IPv6 on this computer there is nothing to route, and
            // the filters cover it in any case.
            ensure!(any.is_ipv6(), "Cannot install the default route: {err}");
        }
    }
    Ok(())
}

fn open_tun() -> Result<Device> {
    let tun = DeviceBuilder::new()
        .name(TUN)
        .description(TUN)
        .device_guid(TUN_ID)
        .mtu(super::MTU)
        .ipv4("192.0.2.1", 32, None)
        .metric(1)
        .enable(true);
    let tun = crate::wintun::open(tun).context("Cannot create the network interface Abyss Exit")?;
    // The system can have IPv6 switched off.
    let _ = tun.add_address_v6("fd00:ac::1", 128);
    // Queries to these arrive in the tunnel, which answers them itself. The
    // filters stop those to the resolvers of other interfaces.
    tun.set_dns_servers(&PUBLIC.map(IpAddr::from))
        .context("Cannot set the resolver of Abyss Exit")?;
    Ok(tun)
}

/// A network card that comes, goes or gets another address changes routes.
async fn monitor(changed: Arc<Notify>) {
    loop {
        if let Ok(mut routes) = AsyncRouteListener::new() {
            while routes.listen().await.is_ok() {
                changed.notify_one();
            }
        }
        sleep(Duration::from_secs(5)).await;
    }
}

impl Guard {
    pub async fn open(_: &StateDir, _: u32, _: u16, keep: bool) -> Result<Self> {
        ensure!(
            acl::elevated(),
            "The kill switch needs the installed service, which runs as the system"
        );
        let open = move || {
            let tun = open_tun()?;
            let index = tun.if_index()?;
            let start = || {
                if !whole(&[]).unwrap_or(false) {
                    install().context("The Windows firewall engine did not accept the rules")?;
                }
                let session = Session::open(index, None).context("Cannot open a session of the firewall engine")?;
                route(index)?;
                Ok(session)
            };
            let session = start().inspect_err(|_: &anyhow::Error| {
                uplink::set(None);
                // A first activation that failed must not leave a block that
                // nobody knows about. An older block stays.
                if !keep {
                    let _ = uninstall();
                }
            })?;
            Ok::<_, anyhow::Error>((tun, index, session))
        };
        // To create an interface takes a second or more.
        let (tun, index, session) = spawn_blocking(open).await??;
        let changed = Arc::<Notify>::default();
        Ok(Self {
            tun: Arc::new(tun),
            index,
            mesh: None,
            session: Some(session),
            _monitor: AbortOnDropHandle::new(tokio::spawn(monitor(changed.clone()))),
            changed,
        })
    }

    pub fn tun(&self) -> Arc<Device> {
        self.tun.clone()
    }

    /// The Mesh interface comes and goes with the signed map.
    pub async fn set_mesh(&mut self, mesh: Option<Interface>) -> Result<()> {
        if self.mesh != mesh {
            self.mesh = mesh;
            self.allow()?;
        }
        Ok(())
    }

    /// The new session starts before the old one ends.
    fn allow(&mut self) -> Result<()> {
        let mesh = self.mesh.as_ref().map(|mesh| mesh.1);
        let session = Session::open(self.index, mesh).context("Cannot open a session of the firewall engine")?;
        self.session = Some(session);
        Ok(())
    }

    /// Resolves after a change of any route. Those of one event come together.
    pub async fn changed(&self) {
        self.changed.notified().await;
        sleep(Duration::from_millis(200)).await;
    }

    /// Restore what another program has removed, and follow the network.
    pub async fn verify(&mut self) -> Result<()> {
        let filters = self.session.as_ref().map(|session| session.filters.clone());
        let index = self.index;
        let intact = spawn_blocking(move || {
            route(index)?;
            Ok::<_, anyhow::Error>(match filters {
                Some(filters) => whole(&filters)?,
                None => false,
            })
        });
        if !intact.await?? {
            install().context("The Windows firewall engine did not accept the rules")?;
            self.allow()?;
        }
        Ok(())
    }

    /// Stop serving, but keep blocking. The TUN goes with the last user of it.
    pub async fn leave(self) -> Result<()> {
        Ok(())
    }

    pub async fn close(&mut self) -> Result<()> {
        // Its filters belong to the same sublayer, which could not go before them.
        self.session = None;
        uninstall()
    }
}

impl Drop for Guard {
    fn drop(&mut self) {
        uplink::set(None);
    }
}

/// The block is persistent. This only repairs it.
pub async fn protect(_: &StateDir, _: u32) -> Result<()> {
    if !whole(&[])? {
        install()?;
    }
    Ok(())
}

/// Release a block left by a client that cannot start any more.
pub async fn recover(_: &StateDir, _: u32) -> Result<()> {
    uninstall()
}
