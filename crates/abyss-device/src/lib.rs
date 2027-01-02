//! A Mesh device, independent of TUN and VLESS implementations. The caller
//! verifies the signed map before passing its contents to new() or apply().
#![forbid(unsafe_code)]
mod discovery;
mod lane;
mod network;
mod rendezvous;

use abyss_mesh::{AwgConfig, Output, Peer, REKEY_TIMEOUT, acl::Rule, paths::Path};
pub use abyss_mesh::{MTU, acl::FilterStats};
use abyss_protocol::{DeviceMap, DeviceMapAWG, bytes32 as key};
pub use abyss_wire::public_key;
use abyss_wire::{
    Frame, Key, MAX_PAYLOAD, PRIMARY,
    probe::{Keys, Message},
};
use anyhow::{Context, Result, anyhow, ensure};
use std::{
    collections::{HashMap, VecDeque},
    fmt::Write as _,
    net::{Ipv4Addr, SocketAddr},
    sync::Arc,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tokio::{
    net::UdpSocket,
    sync::{Notify, mpsc, oneshot, watch},
    time::MissedTickBehavior,
};
use zeroize::Zeroizing;

type Datagram = (SocketAddr, Vec<u8>);

/// Packets for each peer that wait for a direct path to open.
const HELD: usize = 16;

fn monotonic() -> Instant {
    tokio::time::Instant::now().into_std()
}

fn unix() -> Duration {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default()
}

fn awg(a: &DeviceMapAWG) -> Result<AwgConfig> {
    let mut settings = Zeroizing::new(format!(
        "jc={}\njmin={}\njmax={}\ns1={}\ns2={}\ns3={}\ns4={}\n",
        a.jc, a.jmin, a.jmax, a.s1, a.s2, a.s3, a.s4
    ));
    for (name, value) in [
        ("h1", &a.h1),
        ("h2", &a.h2),
        ("h3", &a.h3),
        ("h4", &a.h4),
        ("i1", &a.i1),
        ("i2", &a.i2),
        ("i3", &a.i3),
        ("i4", &a.i4),
        ("i5", &a.i5),
        ("header_protection_key", &a.header_protection_key),
    ] {
        ensure!(!value.contains(['\r', '\n']), "invalid AWG setting");
        if !value.is_empty() {
            writeln!(settings, "{name}={value}")?;
        }
    }
    AwgConfig::parse(&settings)
}

enum Command {
    Apply(Box<DeviceMap>, oneshot::Sender<Result<()>>),
    Connect {
        slot: Box<lane::Slot>,
        id: u64,
        tx: abyss_wire::queue::Sender,
        state: watch::Receiver<lane::Live>,
    },
    Inbound {
        path: u8,
        id: u64,
        key: Key,
        lane: u8,
        payload: Vec<u8>,
    },
    Offline {
        path: u8,
        id: u64,
        key: Key,
    },
    ProbeMap,
    Status(oneshot::Sender<Status>),
    Details(oneshot::Sender<Details>),
    Mapped(Option<SocketAddr>),
    Panel(bool),
    Call(Call),
    NetworkChanged(oneshot::Sender<()>),
}

/// A sealed CALL that the panel takes to a device, or has brought from one.
/// Only the key of that peer opens it.
pub struct Call {
    /// The id of the other device in the signed map.
    pub peer: String,
    pub sealed: Vec<u8>,
}

#[derive(Clone)]
pub struct DeviceHandle {
    tx: mpsc::Sender<Command>,
    relays: watch::Receiver<Vec<lane::Slot>>,
    ready: Arc<Notify>,
    private: Arc<Zeroizing<Key>>,
}

#[derive(Clone, Copy, Default, Debug)]
pub struct Status {
    pub peers: usize,
    pub relays: usize,
    pub direct: usize,
    pub tun_rx: u64,
    pub tun_tx: u64,
    pub dropped: u64,
}

/// The local status API carries only names, overlay addresses and metrics.
/// Neither endpoint addresses nor Noise credentials cross this boundary.
#[derive(Clone, Debug, Default)]
pub struct Details {
    pub peers: Vec<PeerInfo>,
    pub events: Vec<(u64, String, abyss_mesh::paths::Event)>,
    pub relays: Vec<RelayInfo>,
    pub router: RouterInfo,
    pub bind: BindStats,
    pub filter: FilterStats,
    pub age: Duration,
}

#[derive(Clone, Copy, Debug, Default)]
pub struct BindStats {
    pub unknown_src: u64,
    pub lane_unknown: u64,
    pub inbound_drops: u64,
    pub lane_drops: u64,
    pub probes_in: u64,
    pub probes_bad: u64,
    pub stripped_obf: u64,
    pub affinity_dup: u64,
}

#[derive(Clone, Debug, Default)]
pub struct RouterInfo {
    pub udp: &'static str,
    pub kind: &'static str,
    pub mapped: bool,
    pub rtt_ms: f64,
    pub age: Option<Duration>,
}

#[derive(Clone, Copy, Debug, Default)]
pub struct DirectInfo {
    pub state: &'static str,
    pub reason: Option<&'static str>,
    /// Age of the last loss and time remaining before a retry.
    pub lost: Option<Duration>,
    pub next_try: Option<Duration>,
}

#[derive(Clone, Debug)]
pub struct PeerInfo {
    pub switches: u64,
    pub direct: DirectInfo,
    pub name: String,
    pub address: Ipv4Addr,
    pub path: &'static str,
    pub relay: Option<String>,
    pub delay: Duration,
    pub age: Option<Duration>,
    pub degraded: bool,
    pub traffic: abyss_mesh::Traffic,
    pub peer_rx: Option<Duration>,
    pub paths: Vec<abyss_mesh::paths::PathInfo>,
}

#[derive(Clone, Debug)]
pub struct RelayInfo {
    pub id: u8,
    pub state: &'static str,
    pub since: Option<SystemTime>,
    pub extra: std::collections::BTreeMap<&'static str, u64>,
    pub connects: u64,
    pub failures: u64,
    pub last_error: Option<&'static str>,
    pub tx_frames: u64,
    pub rx_frames: u64,
    pub tx_bytes: u64,
    pub rx_bytes: u64,
    pub drops: u64,
    pub name: String,
    pub entrance: Option<usize>,
    pub delay: Duration,
    pub age: Option<Duration>,
}

impl DeviceHandle {
    /// A Relay has registered us, or the panel carries our CALLs. This can
    /// follow a router restart even when the local addresses did not change.
    /// The mapper consumes at most one pending notification while a gateway
    /// request is in progress.
    pub async fn ready(&self) {
        self.ready.notified().await;
    }

    /// Whether the panel takes CALLs right now. Without this a device that
    /// has no Relay does not look for its peers.
    pub async fn set_panel(&self, carries: bool) -> Result<()> {
        self.send(Command::Panel(carries)).await
    }

    /// Hand over what another device sent through the panel.
    pub async fn call(&self, call: Call) -> Result<()> {
        self.send(Command::Call(call)).await
    }

    async fn send(&self, command: Command) -> Result<()> {
        self.tx.send(command).await.map_err(|_| anyhow!("device stopped"))
    }
    async fn ask<T>(&self, command: impl FnOnce(oneshot::Sender<T>) -> Command) -> Result<T> {
        let (tx, rx) = oneshot::channel();
        self.send(command(tx)).await?;
        rx.await.context("device stopped")
    }
    /// One rate-limited check of idle peers. No subscription survives the request.
    pub fn probe_map(&self) {
        // The next view refresh can retry if the packet loop is busy.
        let _ = self.tx.try_send(Command::ProbeMap);
    }

    pub async fn details(&self) -> Result<Details> {
        self.ask(Command::Details).await
    }
    /// Submit a verified replacement map and wait for atomic installation.
    pub async fn apply(&self, map: DeviceMap) -> Result<()> {
        self.ask(|tx| Command::Apply(Box::new(map), tx)).await?
    }
    /// Supply a live UDP lease from the local gateway. Clearing a lease
    /// removes the advertised candidate from subsequent rendezvous messages.
    pub async fn set_mapped_endpoint(&self, addr: Option<SocketAddr>) -> Result<()> {
        ensure!(
            addr.is_none_or(|a| a.is_ipv4() && network::reachable(a)),
            "invalid gateway UDP mapping"
        );
        self.send(Command::Mapped(addr)).await
    }

    /// A system interface or route change invalidates UDP addresses and
    /// leases. Keep established relay lanes and the AWG sessions alive.
    pub async fn network_changed(&self) -> Result<()> {
        self.ask(Command::NetworkChanged).await
    }
    pub async fn status(&self) -> Result<Status> {
        self.ask(Command::Status).await
    }
}

struct Lane {
    id: u64,
    tx: lane::Sender,
    state: watch::Receiver<lane::Live>,
    key: Key,
    probes: Keys,
}
struct Remote {
    peer: Peer,
    discovery: discovery::Discovery,
    last_kick: Option<Instant>,
    // Only the latest encrypted initiation. Removing the peer, replacing
    // its AWG session or expiring the map drops it with the session.
    pending_init: Option<PendingInit>,
    // Encrypted packets without a way to the peer, while the panel can still
    // open one. There is no other queue for them once a session exists.
    held: VecDeque<(Instant, Vec<u8>)>,
}

// Only a handshake is retained. Application data remains in WireGuard's
// own queue. One attempt per signed path, even on repeated PEER_GONE or
// replacement of a stream on the same path.
struct PendingInit {
    at: Instant,
    // Goes before the payload on UDP. Relays do not get it.
    preamble: Vec<Vec<u8>>,
    payload: Vec<u8>,
    tried: Vec<u8>,
    waiting: Option<(u8, u64)>,
}

impl Remote {
    /// What a direct path that has just opened takes along.
    fn release(&mut self, now: Instant) -> Vec<Vec<u8>> {
        let path = self.peer.paths.selected(now).map(|s| s.path);
        let fresh = |at: Instant| now.saturating_duration_since(at) < REKEY_TIMEOUT;
        let mut out = Vec::new();
        if self.peer.awaiting_handshake()
            && let Some(init) = self.pending_init.take_if(|init| init.waiting.is_none())
            && fresh(init.at)
        {
            out.extend(init.preamble);
            out.push(init.payload);
            if let Some(path) = path {
                self.peer.paths.initiation(path, now);
            }
        }
        out.extend(self.held.drain(..).filter(|&(at, _)| fresh(at)).map(|(_, b)| b));
        if let Some(path) = path {
            for _ in &out {
                self.peer.paths.transmitted(path);
            }
        }
        out
    }

    /// A restarted peer can use its Relay or the panel before it has learned
    /// our UDP address again. Retire the old direct route even when the last
    /// CALL was too recent to accept a new one.
    fn notice_restart(&mut self, previous: Option<u64>, now: Instant) {
        if previous.is_some()
            && self.peer.replay.epoch() > previous
            && self.peer.paths.learned().is_some()
            && self.peer.paths.direct_up()
        {
            self.peer.paths.peer_lost(now);
            self.discovery.restarted(now);
        }
    }

    fn retry_init(&mut self, key: Key, lanes: &HashMap<u8, Lane>, now: Instant, bind: &mut BindStats) {
        let Some(init) = &mut self.pending_init else { return };
        if !self.peer.awaiting_handshake() || now.saturating_duration_since(init.at) >= REKEY_TIMEOUT {
            self.pending_init = None;
            return;
        }
        // A replacement can arrive before tick sees the old queue close.
        // A handover on the same queue keeps its id and pending frames.
        if let Some((path, id)) = init.waiting
            && lanes
                .get(&path)
                .is_some_and(|lane| lane.id == id && !lane.tx.is_closed())
        {
            return;
        }
        init.waiting = None;
        let Some(id) = self.peer.paths.handshake_relay(now, |id| {
            !init.tried.contains(&id) && lanes.get(&id).is_some_and(|l| !l.tx.is_closed())
        }) else {
            return;
        };
        let lane = &lanes[&id];
        init.tried.push(id);
        if lane.tx.send(Frame::Send {
            flags: PRIMARY,
            lane: 0,
            key,
            payload: init.payload.clone(),
        }) {
            init.waiting = Some((id, lane.id));
            self.peer.paths.transmitted(Path::Relay(id));
            self.peer.paths.initiation(Path::Relay(id), now);
        } else {
            bind.lane_drops += 1;
        }
    }
}

struct Endpoint {
    owner: Key,
    source: Option<network::Source>,
}

pub struct Device {
    local: Ipv4Addr,
    map: DeviceMap,
    config: AwgConfig,
    pools: abyss_mesh::acl::Pools,
    peers: HashMap<Key, Remote>,
    addresses: HashMap<Ipv4Addr, Key>,
    direct: HashMap<SocketAddr, Endpoint>,
    // The local address is valid for immediate replies only. A successful
    // pair of authenticated punches can pin it to a Direct endpoint.
    reply_from: Option<(SocketAddr, network::Source)>,
    // An authenticated punch can precede confirmation in the other direction.
    // These peers can send to us, but only "direct" owns outbound routes.
    accepted: HashMap<SocketAddr, Key>,
    lanes: HashMap<u8, Lane>,
    watches: HashMap<u8, rendezvous::Watch>,
    handle: DeviceHandle,
    commands: mpsc::Receiver<Command>,
    outbox: Option<mpsc::Sender<Call>>,
    // The panel takes what goes into the outbox.
    panel: bool,
    // Since when no Relay has been connected.
    alone: Option<Instant>,
    relays: watch::Sender<Vec<lane::Slot>>,
    network: network::Local,
    local_addresses: Option<Vec<ipnet::IpNet>>,
    probe_budget: abyss_wire::probe::ProbeBudget,
    punch_budget: gcra::GcraState,
    started: Instant,
    status: Status,
    bind: BindStats,
    ended: bool,
    seq: u64,
    events: std::collections::VecDeque<(u64, Key, abyss_mesh::paths::Event)>,
    udp: Vec<Datagram>,
}

impl Device {
    pub fn new(private: Key, map: &DeviceMap) -> Result<Self> {
        ensure!(private != [0; 32], "missing Mesh private key");
        let (tx, commands) = mpsc::channel(1024);
        let (relays, current) = watch::channel(vec![]);
        let handle = DeviceHandle {
            tx,
            relays: current,
            ready: Arc::new(Notify::new()),
            private: Arc::new(Zeroizing::new(private)),
        };
        let now = monotonic();
        let mut device = Self {
            local: map.this.ipv4.parse()?,
            map: map.clone(),
            config: awg(&map.awg)?,
            pools: Default::default(),
            peers: HashMap::new(),
            addresses: HashMap::new(),
            direct: HashMap::new(),
            reply_from: None,
            accepted: HashMap::new(),
            lanes: HashMap::new(),
            watches: HashMap::new(),
            handle,
            commands,
            outbox: None,
            panel: false,
            alone: Some(now),
            relays,
            network: network::Local::default(),
            local_addresses: None,
            probe_budget: abyss_wire::probe::ProbeBudget::default(),
            punch_budget: gcra::GcraState::default(),
            started: now,
            status: Status::default(),
            bind: BindStats::default(),
            ended: false,
            seq: 0,
            events: Default::default(),
            udp: vec![],
        };
        device.replace(map.clone())?;
        Ok(device)
    }
    pub fn handle(&self) -> DeviceHandle {
        self.handle.clone()
    }
    /// Where the CALLs for peers go that no Relay can reach.
    pub fn call_through(&mut self, outbox: mpsc::Sender<Call>) {
        self.outbox = Some(outbox);
    }
    pub fn ipv4(&self) -> Ipv4Addr {
        self.local
    }

    /// The host binds the transport to one underlying network for the
    /// lifetime of this device. Even an empty list replaces OS enumeration.
    pub fn set_local_addresses(&mut self, addresses: &[String]) {
        self.local_addresses = Some(addresses.iter().filter_map(|s| s.parse().ok()).collect());
    }

    /// The caller supplies a VPN-bound IPv4 socket and transports for this
    /// device's lifetime. Never publish physical addresses or router leases
    /// and never open an unbound companion socket for IPv6.
    pub fn restrict_to_vpn(&mut self) {
        self.refresh_network(network::Local {
            vpn_only: true,
            ..Default::default()
        });
    }

    /// Seed a peer with an explicitly trusted UDP address. All traffic is
    /// still authenticated against the key in the signed map.
    pub fn set_endpoint(&mut self, peer: Ipv4Addr, addr: SocketAddr) -> Result<()> {
        let peer_key = *self.addresses.get(&peer).context("unknown Mesh peer")?;
        ensure!(
            addr.port() != 0
                && self.network.allows(addr.ip())
                && self.direct.get(&addr).is_none_or(|ep| ep.owner == peer_key),
            "invalid or conflicting direct endpoint"
        );
        self.direct.insert(
            addr,
            Endpoint {
                owner: peer_key,
                source: None,
            },
        );
        self.peers
            .get_mut(&peer_key)
            .unwrap()
            .peer
            .paths
            .enable(Path::Direct(addr));
        Ok(())
    }

    fn replace(&mut self, map: DeviceMap) -> Result<()> {
        let private = **self.handle.private;
        ensure!(
            map.v == 1
                && map.network.id == self.map.network.id
                && map.this.id == self.map.this.id
                && key(&map.this.key)? == public_key(private),
            "map identity mismatch"
        );
        let local = map.this.ipv4.parse::<Ipv4Addr>()?;
        ensure!(
            matches!(local.octets(), [100, 64..=127, _, _]),
            "address is outside of Mesh"
        );
        ensure!(
            map.issued_at >= self.map.issued_at && map.expires_at > unix().as_secs(),
            "expired or stale device map"
        );
        ensure!(map.peers.len() <= 999 && map.relays.len() <= 8, "oversized Mesh map");
        let config = awg(&map.awg)?;
        let mut addresses = HashMap::new();
        let mut prepared = HashMap::new();
        for p in &map.peers {
            let ip = p.ipv4.parse::<Ipv4Addr>()?;
            ensure!(ip != local, "Mesh peer has local address");
            let peer_key = key(&p.key)?;
            ensure!(
                addresses.insert(ip, peer_key).is_none() && !prepared.contains_key(&peer_key),
                "duplicate Mesh peer"
            );
            let rules = p
                .accepts
                .iter()
                .filter_map(|rule| Rule::parse(rule))
                .collect::<Vec<_>>();
            let new_peer = if config == self.config && self.peers.contains_key(&peer_key) {
                None
            } else {
                Some(Peer::with_pools(
                    private,
                    local,
                    peer_key,
                    ip,
                    &config,
                    Vec::new(),
                    self.pools.clone(),
                )?)
            };
            prepared.insert(peer_key, (ip, rules, new_peer));
        }
        let mut watches = HashMap::new();
        for relay in &map.relays {
            if !self.watches.contains_key(&relay.path)
                || !self.map.relays.iter().any(|old| {
                    old.path == relay.path
                        && old.key == relay.key
                        && old.reality.as_ref().map(|r| &r.address) == relay.reality.as_ref().map(|r| &r.address)
                        && old.watch == relay.watch
                })
            {
                watches.insert(relay.path, rendezvous::Watch::new(relay)?);
            }
        }
        // A relay reconnect replaces the lane. The router remembers the UDP
        // ports it has seen across that reconnect, even on a new entrance.
        self.watches
            .retain(|path, _| map.relays.iter().any(|r| r.path == *path));
        self.watches.extend(watches);
        self.lanes.retain(|path, _| {
            map.relays
                .iter()
                .any(|r| r.path == *path && self.map.relays.iter().any(|old| lane::equivalent(old, r)))
        });
        self.direct
            .retain(|_, ep| prepared.get(&ep.owner).is_some_and(|(_, _, new)| new.is_none()));
        self.accepted
            .retain(|_, key| prepared.get(key).is_some_and(|(_, _, new)| new.is_none()));
        // A reply grant belongs to both overlay addresses as well as the
        // peer key. None of it can move to a new address or a new owner.
        self.pools.retain_peers(|ip| {
            local == self.local
                && self
                    .addresses
                    .get(&ip)
                    .is_some_and(|key| addresses.get(&ip) == Some(key))
        });
        let lanes_changed = self.map.relays.len() != map.relays.len()
            || self
                .map
                .relays
                .iter()
                .any(|old| !map.relays.iter().any(|r| lane::equivalent(old, r)));
        self.peers.retain(|key, _| prepared.contains_key(key));
        for (key, (ip, rules, new)) in prepared {
            if let Some(mut peer) = new {
                peer.paths.sleep(monotonic());
                self.peers.insert(
                    key,
                    Remote {
                        peer,
                        discovery: discovery::Discovery::default(),
                        last_kick: None,
                        pending_init: None,
                        held: VecDeque::new(),
                    },
                );
            }
            let remote = self.peers.get_mut(&key).unwrap();
            if lanes_changed || local != self.local || ip != remote.peer.ipv4() {
                remote.pending_init = None;
            }
            if local != self.local || ip != remote.peer.ipv4() {
                remote.peer.set_addresses(local, ip);
            }
            remote.held.clear();
            remote.peer.set_rules(rules);
            for old in &self.map.relays {
                if !map.relays.iter().any(|r| lane::equivalent(old, r)) {
                    remote.peer.paths.disable(Path::Relay(old.path));
                }
            }
            for r in &map.relays {
                if self.lanes.contains_key(&r.path) {
                    remote.peer.paths.enable(Path::Relay(r.path));
                } else {
                    remote.peer.paths.lane_down(r.path, monotonic());
                }
            }
            remote.peer.paths.select(monotonic());
        }
        self.local = local;
        self.addresses = addresses;
        self.config = config;
        let slots = {
            let previous = self.relays.borrow();
            map.relays
                .iter()
                .cloned()
                .map(|r| lane::Slot::new(r, &previous))
                .collect()
        };
        self.relays.send_replace(slots);
        self.map = map;
        self.ended = false;
        Ok(())
    }

    /// Keep the interface and the issue-time floor. No packet arriving after
    /// expiry may use stale grants, even when it wins the race with a timer.
    fn expired(&mut self) -> bool {
        if !self.ended && unix().as_secs() >= self.map.expires_at {
            self.ended = true;
            self.relays.send_replace(Vec::new());
            self.map.relays.clear();
            self.map.peers.clear();
            self.peers.clear();
            self.addresses.clear();
            self.pools = Default::default();
            self.lanes.clear();
            self.watches.clear();
            self.direct.clear();
            self.accepted.clear();
            self.events.clear();
            self.network.mapped = None;
            self.status = Status::default();
            self.bind = BindStats::default();
        }
        self.ended
    }

    fn refresh_network(&mut self, local: network::Local) {
        self.network = local;
        let now = monotonic();
        for watch in self.watches.values_mut() {
            watch.reset();
        }
        self.accepted.clear();
        for (addr, ep) in self.direct.drain() {
            if let Some(p) = self.peers.get_mut(&ep.owner) {
                p.peer.paths.disable(Path::Direct(addr));
                p.discovery.lost(now);
            }
        }
        for remote in self.peers.values_mut() {
            remote.discovery.reset();
        }
    }

    fn check_network(&mut self, mut current: network::Local) {
        if self.network.own != current.own {
            // The lease worker owns this value and clears it through NetworkChanged.
            current.mapped = self.network.mapped;
            self.refresh_network(current);
        }
    }

    fn details(&self) -> Details {
        let now = monotonic();
        let mut bind = self.bind;
        let filter = self.pools.stats();
        let relays = self
            .relays
            .borrow()
            .iter()
            .map(|slot| {
                let r = &slot.relay;
                let lane = self.lanes.get(&r.path).filter(|l| !l.tx.is_closed());
                let live = lane.map(|l| l.state.borrow().clone());
                let (frames, bytes) = lane.map(|l| l.tx.tx.usage()).unwrap_or_default();
                let mut extra = live.as_ref().map(|l| l.tcp.metrics()).unwrap_or_default();
                if let Some(l) = &live {
                    extra.insert("entrance_index", l.entrance as u64);
                    extra.insert("rtt_us", l.delay.as_micros() as u64);
                }
                let c = slot.counters();
                bind.inbound_drops += c.inbound_drops;
                extra.insert("entrance_tries", c.entrance_tries);
                extra.insert("entrance_changes", c.entrance_changes);
                extra.insert("queue_frames", frames as u64);
                extra.insert("queue_bytes", bytes as u64);
                extra.insert("writes", c.writes);
                extra.insert("write_bytes", c.write_bytes);
                extra.insert("write_wait_us", c.write_wait_us);
                RelayInfo {
                    id: r.path,
                    state: if live.is_some() {
                        "ready"
                    } else if c.state == "ready" {
                        // The previous worker has left and its stream is gone.
                        "down"
                    } else {
                        c.state
                    },
                    since: c.since,
                    extra,
                    connects: c.connects,
                    failures: c.failures,
                    last_error: c.last_error,
                    tx_frames: c.tx_frames,
                    rx_frames: c.rx_frames,
                    tx_bytes: c.tx_bytes,
                    rx_bytes: c.rx_bytes,
                    drops: c.drops,
                    name: r.name.clone(),
                    entrance: live.as_ref().map(|l| l.entrance),
                    delay: live.as_ref().map_or(Duration::ZERO, |l| l.delay),
                    age: live.map(|l| l.since.elapsed()),
                }
            })
            .collect();
        let peers = self
            .map
            .peers
            .iter()
            .filter_map(|p| {
                let remote = self.peers.get(&key(&p.key).ok()?)?;
                let peer = &remote.peer;
                let selected = peer.paths.selected(now);
                let (path, relay) = match selected.map(|s| s.path) {
                    Some(Path::Direct(_)) => ("direct", None),
                    Some(Path::Relay(id)) => (
                        "relay",
                        self.map.relays.iter().find(|r| r.path == id).map(|r| r.name.clone()),
                    ),
                    None => ("", None),
                };
                Some(PeerInfo {
                    switches: peer.paths.switches(),
                    direct: remote.discovery.status(now, peer),
                    name: p.name.clone(),
                    address: peer.ipv4(),
                    path,
                    relay,
                    delay: selected.map_or(Duration::ZERO, |s| s.rtt),
                    age: selected.map(|s| s.age),
                    degraded: selected.is_none_or(|s| s.degraded),
                    traffic: peer.traffic(now),
                    peer_rx: peer.paths.peer_age(now),
                    paths: peer.paths.describe(now),
                })
            })
            .collect();
        let router = self
            .watches
            .values()
            .filter_map(|w| w.status(now, &self.network))
            .min_by_key(|r| r.age)
            .unwrap_or_default();
        let names: HashMap<_, _> = self
            .map
            .peers
            .iter()
            .filter_map(|p| Some((key(&p.key).ok()?, &p.name)))
            .collect();
        let events = self
            .events
            .iter()
            .filter_map(|&(seq, k, e)| Some((seq, (*names.get(&k)?).clone(), e)))
            .collect();
        Details {
            bind,
            filter,
            events,
            peers,
            relays,
            router,
            age: now.saturating_duration_since(self.started),
        }
    }

    fn status(&self) -> Status {
        let direct = self
            .direct
            .values()
            .map(|ep| &ep.owner)
            .collect::<std::collections::HashSet<_>>()
            .len();
        Status {
            peers: self.peers.len(),
            relays: self.lanes.len(),
            direct,
            ..self.status
        }
    }

    fn command(&mut self, cmd: Command, tun: &mpsc::Sender<Vec<u8>>, sockets: &mut network::Sockets) -> Result<()> {
        match cmd {
            Command::Apply(map, reply) => {
                let _ = reply.send(self.replace(*map));
            }
            Command::Mapped(addr) => {
                if !self.ended && !self.network.vpn_only && self.network.mapped != addr {
                    self.network.mapped = addr;
                    if addr.is_some() {
                        for remote in self.peers.values_mut() {
                            remote.discovery.mapping_changed();
                        }
                    }
                }
            }
            Command::Panel(carries) => {
                let carries = carries && self.outbox.is_some();
                if carries && !self.panel {
                    self.handle.ready.notify_one();
                }
                self.panel = carries;
            }
            Command::Call(call) => {
                if !self.ended && self.panel {
                    self.panel_call(&call);
                }
            }
            Command::NetworkChanged(done) => {
                self.refresh_network(sockets.local(self.local_addresses.as_deref()));
                let _ = done.send(());
            }
            Command::ProbeMap => self.probe_map(monotonic()),
            Command::Status(tx) => {
                let _ = tx.send(self.status());
            }
            Command::Details(tx) => {
                let _ = tx.send(self.details());
            }
            Command::Connect { slot, id, tx, state } => {
                if slot.current(&self.relays.borrow()) {
                    let relay = &slot.relay;
                    let key = key(&relay.key)?;
                    let lane = Lane {
                        id,
                        tx: lane::Sender {
                            tx,
                            slot: (*slot).clone(),
                        },
                        state,
                        key,
                        probes: Keys::new(**self.handle.private, key)?,
                    };
                    if let Some(watch) = self.watches.get_mut(&relay.path) {
                        watch.reset();
                    }
                    // The first connection of an additional relay must not
                    // invalidate a CALL that crossed another live lane.
                    let returned =
                        slot.counters().connects > 1 && self.lanes.get(&relay.path).is_none_or(|l| l.tx.is_closed());
                    self.lanes.insert(relay.path, lane);
                    let now = monotonic();
                    for (&key, p) in &mut self.peers {
                        if returned {
                            p.discovery.reconnected(now);
                        } else {
                            p.discovery.observed();
                        }
                        p.peer.paths.enable(Path::Relay(relay.path));
                        // A provisional route for the first packet. Only a
                        // peer reply can confirm it for the status report.
                        p.peer.paths.select(now);
                        p.retry_init(key, &self.lanes, now, &mut self.bind);
                    }
                    self.handle.ready.notify_one();
                }
            }
            Command::Inbound {
                path,
                id,
                key,
                lane,
                payload,
            } => {
                let Some(source) = self.lanes.get_mut(&path).filter(|l| l.id == id) else {
                    return Ok(());
                };
                if source.key == key {
                    if let Some(watch) = self.watches.get_mut(&path) {
                        watch.record(&payload, monotonic(), self.started, &self.network);
                    }
                } else if self.peers.contains_key(&key) {
                    self.input(key, Path::Relay(path), lane, &payload, tun);
                } else {
                    self.bind.lane_unknown += 1;
                }
            }
            Command::Offline { path, id, key } => {
                if self.lanes.get(&path).is_some_and(|lane| lane.id == id)
                    && let Some(p) = self.peers.get_mut(&key)
                {
                    p.peer.paths.offline(Path::Relay(path));
                    if let Some(init) = &mut p.pending_init
                        && init.waiting == Some((path, id))
                    {
                        init.waiting = None;
                        p.retry_init(key, &self.lanes, monotonic(), &mut self.bind);
                    }
                }
            }
        }
        Ok(())
    }

    /// Each Vec is one complete IP datagram, with no platform header.
    /// Closing the TUN input or dropping this future tears down every lane.
    fn outgoing(&mut self, packet: &[u8], tun: &mpsc::Sender<Vec<u8>>) {
        let Some(address) = packet.get(16..20) else { return };
        let dst = Ipv4Addr::from(<[u8; 4]>::try_from(address).unwrap());
        let Some(&key) = self.addresses.get(&dst) else { return };
        let output = self.peers.get_mut(&key).unwrap().peer.send(packet, monotonic());
        self.status.tun_rx += packet.len() as u64;
        self.route(key, None, output, tun);
    }

    pub async fn run(
        mut self,
        socket: UdpSocket,
        mut tun_rx: mpsc::Receiver<Vec<u8>>,
        tun_tx: mpsc::Sender<Vec<u8>>,
    ) -> Result<()> {
        ensure!(
            !self.network.vpn_only || socket.local_addr()?.is_ipv4(),
            "expected IPv4 VPN socket"
        );
        let mut buf = vec![0; 65535];
        let mut sockets = network::Sockets::new(socket, self.network.vpn_only)?;
        self.network = sockets.local(self.local_addresses.as_deref());
        let mut refresh = monotonic() + Duration::from_secs(30);
        let mut clock = tokio::time::interval(Duration::from_millis(50));
        clock.set_missed_tick_behavior(MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                packet = tun_rx.recv() => {
                    let Some(packet) = packet else { return Ok(()) };
                    if self.expired() { continue }
                    self.outgoing(&packet, &tun_tx);
                    // What has queued up meanwhile leaves together.
                    for _ in 1..network::BATCH {
                        let Ok(packet) = tun_rx.try_recv() else { break };
                        self.outgoing(&packet, &tun_tx);
                    }
                }
                result = sockets.recv(&mut buf) => {
                    // Drain expired datagrams without decoding or answering
                    // them. None must carry over to the next map.
                    if self.expired() { continue }
                    let network::Received { len, size, addr, source } = result?;
                    self.reply_from = source.map(|src| (addr, src));
                    for b in buf[..len].chunks(size.max(1)).filter(|b| b.len() <= MAX_PAYLOAD) {
                        if let Some(ep) = self.direct.get(&addr) {
                            self.input(ep.owner, Path::Direct(addr), 0, b, &tun_tx);
                        } else {
                            self.punch_input(addr, b, &tun_tx);
                        }
                    }
                }
                Some(cmd) = self.commands.recv() => {
                    self.expired();
                    self.command(cmd, &tun_tx, &mut sockets)?;
                },
                _ = tun_tx.closed() => return Ok(()),
                _ = clock.tick() => {
                    if self.expired() { continue }
                    if monotonic() >= refresh {
                        self.check_network(sockets.local(self.local_addresses.as_deref()));
                        refresh = monotonic() + Duration::from_secs(30);
                    }
                    self.tick(&tun_tx)
                },
            }
            let reply = self.reply_from.take();
            let mut udp = std::mem::take(&mut self.udp);
            let mut rest = &udp[..];
            while let Some(&(addr, _)) = rest.first() {
                if self.expired() {
                    break;
                }
                let source = reply
                    .filter(|(from, _)| *from == addr)
                    .map(|(_, src)| src)
                    .or_else(|| self.direct.get(&addr).and_then(|ep| ep.source));
                let (now, later) = rest.split_at(network::batch(rest));
                self.status.dropped += sockets.send(now, source).await;
                rest = later;
            }
            udp.clear();
            self.udp = udp;
        }
    }

    fn tick(&mut self, tun: &mpsc::Sender<Vec<u8>>) {
        let now = monotonic();
        self.lanes.retain(|&path, lane| {
            if !lane.tx.is_closed() {
                return true;
            }
            for remote in self.peers.values_mut() {
                remote.peer.paths.lane_down(path, now);
                remote.peer.paths.select(now);
            }
            false
        });
        self.alone = if self.lanes.is_empty() {
            self.alone.or(Some(now))
        } else {
            None
        };
        let mut pending = vec![];
        for (&key, p) in &mut self.peers {
            if !p.peer.paths.sleeping() && p.peer.paths.poll_due(now) {
                let traffic = p.peer.traffic(now);
                p.peer.paths.observe_wg(now, traffic.sent, traffic.last_handshake);
            }
            p.retry_init(key, &self.lanes, now, &mut self.bind);
            while p
                .held
                .pop_front_if(|(at, _)| now.saturating_duration_since(*at) >= REKEY_TIMEOUT)
                .is_some()
            {
                self.status.dropped += 1;
            }
            let output = p.peer.tick(now);
            if !output.is_empty() {
                pending.push((key, output));
            }
        }
        for (key, output) in pending {
            self.route(key, None, output, tun);
        }
        self.discover(now);
        let mut reconnect = false;
        for (&key, p) in &mut self.peers {
            // A peer with a usable path does not hurry inactive backups.
            // When every route has failed, interrupt the current retry delay
            // once, then at most once per ten seconds until recovery.
            if p.peer.paths.sleeping() || p.peer.paths.selected(now).is_some_and(|s| !s.degraded) {
                p.last_kick = None;
            } else if p
                .last_kick
                .is_none_or(|t| now.saturating_duration_since(t) >= Duration::from_secs(10))
            {
                p.last_kick = Some(now);
                reconnect = true;
            }
            for event in p.peer.paths.events() {
                self.seq += 1;
                if self.events.len() == 256 {
                    self.events.pop_front();
                }
                self.events.push_back((self.seq, key, event));
            }
        }
        if reconnect {
            for slot in self.relays.borrow().iter() {
                if !self.lanes.contains_key(&slot.relay.path) {
                    slot.kick();
                }
            }
        }
    }

    fn input(&mut self, key: Key, path: Path, lane: u8, b: &[u8], tun: &mpsc::Sender<Vec<u8>>) {
        let remote = self.peers.get_mut(&key).unwrap();
        let now = monotonic();
        let previous = remote.peer.replay.epoch();
        match remote
            .peer
            .probes
            .open(self.config.s4(), b, &mut remote.peer.replay, now)
        {
            Err(_) => {
                self.bind.probes_bad += 1;
                return;
            }
            Ok(Some(message)) => {
                self.bind.probes_in += 1;
                if matches!(path, Path::Relay(_)) {
                    remote.notice_restart(previous, now);
                }
                self.message(key, path, lane, message);
                return;
            }
            Ok(None) => {}
        }
        let src = if let Path::Direct(addr) = path {
            Some(addr.ip())
        } else {
            None
        };
        let proven = match path {
            Path::Relay(_) => true,
            Path::Direct(addr) => self.direct.get(&addr).is_some_and(|ep| ep.owner == key),
        };
        remote.peer.paths.received(path);
        let keepalive = self.config.s4() + 32;
        if proven && b.len() > keepalive && (b.len() - keepalive).is_multiple_of(16) {
            remote.peer.session_hint(path, now);
        }
        let output = remote.peer.receive(src, b, now);
        if !remote.peer.awaiting_handshake() {
            remote.pending_init = None;
        }
        self.route(key, proven.then_some((path, lane)), output, tun);
    }

    fn route(&mut self, key: Key, reply: Option<(Path, u8)>, output: Vec<Output>, tun: &mpsc::Sender<Vec<u8>>) {
        if output.is_empty() {
            return;
        }
        // Keep a preamble and its handshake on the same path. Pure receive
        // batches don't need to choose an outbound path at all.
        let preferred = if output.iter().any(|item| !matches!(item, Output::Tunnel(_))) {
            let paths = &mut self.peers.get_mut(&key).unwrap().peer.paths;
            // A Relay without the peer only throws the packets away. Keep
            // them while the panel can still open a direct path.
            paths
                .select(monotonic())
                .filter(|p| !(self.panel && matches!(p, Path::Relay(id) if paths.gone(*id))))
        } else {
            None
        };
        let mut preamble = Vec::new();
        for item in output {
            match item {
                Output::Tunnel(b) => {
                    let bytes = b.len();
                    if tun.try_send(b).is_ok() {
                        self.status.tun_tx += bytes as u64;
                    } else {
                        self.status.dropped += 1;
                    }
                }
                Output::Preamble(b) => match preferred {
                    Some(path @ Path::Direct(addr)) => {
                        self.peers.get_mut(&key).unwrap().peer.paths.transmitted(path);
                        self.udp.push((addr, b));
                    }
                    Some(Path::Relay(_)) => self.bind.stripped_obf += 1,
                    None if self.panel => preamble.push(b),
                    None => self.bind.lane_drops += 1,
                },
                Output::Network(b) => {
                    let initiation = b.len() == 148 + self.map.awg.s1;
                    if initiation {
                        let unavailable = match preferred {
                            None => true,
                            Some(Path::Relay(id)) => self.lanes.get(&id).is_none_or(|l| l.tx.is_closed()),
                            Some(Path::Direct(_)) => false,
                        };
                        let p = self.peers.get_mut(&key).unwrap();
                        if unavailable {
                            p.pending_init = Some(PendingInit {
                                at: monotonic(),
                                preamble: std::mem::take(&mut preamble),
                                payload: b,
                                tried: Vec::new(),
                                waiting: None,
                            });
                            self.bind.lane_drops += 1;
                            self.status.dropped += 1;
                            continue;
                        }
                        p.pending_init = match preferred {
                            Some(Path::Relay(id)) if self.map.relays.len() > 1 || self.panel => Some(PendingInit {
                                at: monotonic(),
                                preamble: Vec::new(),
                                payload: b.clone(),
                                tried: vec![id],
                                waiting: Some((id, self.lanes[&id].id)),
                            }),
                            _ => None,
                        };
                    }
                    if let Some((path, lane)) = preferred.map(|p| (p, 0)).or(reply) {
                        self.peers.get_mut(&key).unwrap().peer.paths.transmitted(path);
                        // Cookie and response packets also travel back along
                        // the path of the initiation for asymmetric links.
                        if (b.len() == 92 + self.map.awg.s2 || b.len() == 64 + self.map.awg.s3)
                            && let Some((via, source_lane)) = reply
                            && via != path
                        {
                            self.bind.affinity_dup += 1;
                            self.send(key, via, source_lane, b.clone());
                        }
                        let sent = self.send(key, path, lane, b);
                        if !sent {
                            self.bind.lane_drops += 1;
                        }
                        if initiation {
                            let p = self.peers.get_mut(&key).unwrap();
                            if sent {
                                p.peer.paths.initiation(path, monotonic());
                            } else if let Some(init) = &mut p.pending_init {
                                // No frame entered the queue, so waiting for PEER_GONE
                                // or penalising WireGuard for a lost reply would be wrong.
                                init.waiting = None;
                                p.retry_init(key, &self.lanes, monotonic(), &mut self.bind);
                            }
                        }
                    } else if self.panel {
                        let held = &mut self.peers.get_mut(&key).unwrap().held;
                        if held.len() == HELD {
                            held.pop_front();
                            self.status.dropped += 1;
                        }
                        held.push_back((monotonic(), b));
                    } else {
                        self.status.dropped += 1;
                        self.bind.lane_drops += 1;
                    }
                }
            }
        }
    }

    fn send(&mut self, key: Key, path: Path, lane: u8, b: Vec<u8>) -> bool {
        match path {
            Path::Direct(addr) => self.udp.push((addr, b)),
            Path::Relay(id) => {
                let packet = Frame::Send {
                    flags: PRIMARY,
                    lane,
                    key,
                    payload: b,
                };
                if self.lanes.get(&id).is_none_or(|tx| !tx.tx.send(packet)) {
                    self.status.dropped += 1;
                    return false;
                }
            }
        }
        true
    }
}
