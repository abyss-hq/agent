//! Per-peer port rules and device-wide connection tracking. Only IPv4 addresses occur
//! in a v1 map. The authenticated peer and local address are checked before
//! a packet can change any flow state.
use std::{
    collections::{HashMap, HashSet},
    net::Ipv4Addr,
    sync::{Arc, Mutex, MutexGuard},
    time::{Duration, Instant},
};

const ICMP: u8 = 1;
const TCP: u8 = 6;
const UDP: u8 = 17;
const SYN: u8 = 0x02;
const RST: u8 = 0x04;
const ACK: u8 = 0x10;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Protocol {
    All,
    PortsAndPing,
    One(u8),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rule {
    protocol: Protocol,
    low: u16,
    high: u16,
}
impl Rule {
    pub fn parse(s: &str) -> Option<Self> {
        let (protocol, ports) = match s.split_once(':') {
            None if s == "*" => (Protocol::All, "*"),
            None => (Protocol::PortsAndPing, s),
            Some(("tcp", p)) => (Protocol::One(TCP), p),
            Some(("udp", p)) => (Protocol::One(UDP), p),
            Some(("icmp", "*")) => (Protocol::One(ICMP), "*"),
            _ => return None,
        };
        fn number(s: &str) -> Option<u16> {
            if s.len() > 5 || !s.bytes().all(|c| c.is_ascii_digit()) {
                return None;
            }
            s.parse().ok()
        }
        let (low, high) = match ports.split_once('-') {
            Some((a, b)) => (number(a)?, number(b)?),
            None if ports == "*" => (0, u16::MAX),
            None => {
                let n = number(ports)?;
                (n, n)
            }
        };
        (low <= high).then_some(Self { protocol, low, high })
    }
    pub fn allows(&self, protocol: u8, port: u16) -> bool {
        let accepts = match self.protocol {
            Protocol::All => protocol != 0,
            Protocol::PortsAndPing => matches!(protocol, TCP | UDP | ICMP),
            Protocol::One(p) => p == protocol,
        };
        accepts && (!matches!(protocol, TCP | UDP) || (self.low..=self.high).contains(&port))
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct Flow {
    host: Ipv4Addr,
    peer: Ipv4Addr,
    proto: u8,
    local: u16,
    remote: u16,
    remote_echo: bool,
}
struct Packet<'a> {
    src: Ipv4Addr,
    dst: Ipv4Addr,
    proto: u8,
    body: &'a [u8],
    fragment: bool,
}
impl<'a> Packet<'a> {
    fn parse(b: &'a [u8], quoted: bool) -> Option<Self> {
        if b.len() < 20 || b[0] >> 4 != 4 {
            return None;
        }
        let header = usize::from(b[0] & 15) * 4;
        let total = usize::from(u16::from_be_bytes([b[2], b[3]]));
        if header < 20 || header > total || header > b.len() || !quoted && total != b.len() {
            return None;
        }
        let proto = b[9];
        let flags = u16::from_be_bytes([b[6], b[7]]);
        let body = &b[header..total.min(b.len())];
        if quoted && body.len() < 8 {
            return None;
        }
        let min = match proto {
            TCP if !quoted => 20,
            TCP | UDP | ICMP => 8,
            _ => 0,
        };
        let fragment = flags & 0x1fff != 0 || (body.len() < min && flags & 0x2000 != 0);
        if body.len() < min && !fragment {
            return None;
        }
        Some(Self {
            src: <[u8; 4]>::try_from(&b[12..16]).ok()?.into(),
            dst: <[u8; 4]>::try_from(&b[16..20]).ok()?.into(),
            proto,
            body,
            fragment,
        })
    }
    fn flow(&self, incoming: bool) -> Option<Flow> {
        if self.fragment {
            return None;
        }
        let mut flow = Flow {
            host: if incoming { self.dst } else { self.src },
            peer: if incoming { self.src } else { self.dst },
            proto: self.proto,
            local: 0,
            remote: 0,
            remote_echo: false,
        };
        match self.proto {
            UDP | TCP => {
                let src = u16::from_be_bytes([self.body[0], self.body[1]]);
                let dst = u16::from_be_bytes([self.body[2], self.body[3]]);
                (flow.local, flow.remote) = if incoming { (dst, src) } else { (src, dst) };
            }
            ICMP => {
                if !matches!(self.body[0], 0 | 8) {
                    return None;
                }
                flow.remote = u16::from_be_bytes([self.body[4], self.body[5]]);
                flow.remote_echo = incoming == (self.body[0] == 8);
            }
            _ => {}
        };
        Some(flow)
    }
    fn may_create(&self) -> bool {
        match self.proto {
            TCP => self.body[13] & RST == 0,
            ICMP => self.body[0] == 8,
            _ => true,
        }
    }
}

const IDLE: [Duration; 3] = [
    Duration::from_secs(600), // TCP
    Duration::from_secs(120), // UDP and other IP protocols
    Duration::from_secs(30),  // ICMP echo
];
const PURGE_BATCH: usize = 8;
const MAX_FLOWS: usize = 32_768;
const MAX_PER_SOURCE: usize = 4096;

impl Flow {
    fn class(self) -> usize {
        match self.proto {
            TCP => 0,
            ICMP => 2,
            _ => 1,
        }
    }
}

#[derive(Clone, Copy, Default, Debug)]
pub struct FilterStats {
    pub rules: usize,
    pub accepted: u64,
    pub replies: u64,
    pub dropped: u64,
    pub conntrack: usize,
}

#[derive(Clone, Copy)]
enum Verdict {
    Rule,
    Reply,
    Drop,
}

impl FilterStats {
    fn record(&mut self, verdict: Verdict) {
        match verdict {
            Verdict::Rule => self.accepted += 1,
            Verdict::Reply => self.replies += 1,
            Verdict::Drop => self.dropped += 1,
        }
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Origin {
    Host,
    Peer,
}

struct Entry {
    flow: Flow,
    origin: Origin,
    last: Instant,
    // Keep revoked inbound flows until idle. Otherwise our next response
    // would look like a new connection initiated by this host.
    dead: bool,
    links: [Links; 2],
}

impl Entry {
    fn expired(&self, now: Instant) -> bool {
        now.saturating_duration_since(self.last) > IDLE[self.flow.class()]
    }
}

// Entries have stable indices in Table::slots. Index 0 of links orders a
// class in a pool and index 1 orders all inbound flows of one peer. Moving
// a hot flow to the back of both queues takes constant time and no allocation.
#[derive(Clone, Copy, Default)]
struct Links {
    prev: Option<usize>,
    next: Option<usize>,
}

#[derive(Default)]
struct Queue<const I: usize> {
    first: Option<usize>,
    last: Option<usize>,
    len: usize,
}

impl<const I: usize> Queue<I> {
    fn append(&mut self, slots: &mut [Entry], i: usize) {
        slots[i].links[I] = Links {
            prev: self.last,
            next: None,
        };
        if let Some(last) = self.last {
            slots[last].links[I].next = Some(i);
        } else {
            self.first = Some(i);
        }
        self.last = Some(i);
        self.len += 1;
    }

    fn remove(&mut self, slots: &mut [Entry], i: usize) {
        let Links { prev, next } = slots[i].links[I];
        if let Some(prev) = prev {
            slots[prev].links[I].next = next;
        } else {
            self.first = next;
        }
        if let Some(next) = next {
            slots[next].links[I].prev = prev;
        } else {
            self.last = prev;
        }
        self.len -= 1;
    }
}

#[derive(Default)]
struct Source {
    generation: u64,
    inbound: Queue<1>,
    stats: FilterStats,
}

#[derive(Default)]
struct Table {
    generation: u64,
    entries: HashMap<Flow, usize>,
    slots: Vec<Entry>,
    free: Vec<usize>,
    pools: [[Queue<0>; 3]; 2],
    sources: HashMap<Ipv4Addr, Source>,
    totals: FilterStats,
    max: usize,
    per_source: usize,
}

impl Table {
    fn link(&mut self, i: usize) {
        let entry = &self.slots[i];
        let peer = entry.flow.peer;
        let origin = entry.origin;
        self.pools[origin as usize][entry.flow.class()].append(&mut self.slots, i);
        if origin == Origin::Peer {
            self.sources.get_mut(&peer).unwrap().inbound.append(&mut self.slots, i);
        }
    }

    fn unlink(&mut self, i: usize) {
        let entry = &self.slots[i];
        let peer = entry.flow.peer;
        let origin = entry.origin;
        self.pools[origin as usize][entry.flow.class()].remove(&mut self.slots, i);
        if origin == Origin::Peer {
            self.sources.get_mut(&peer).unwrap().inbound.remove(&mut self.slots, i);
        }
    }

    fn remove(&mut self, i: usize) {
        self.unlink(i);
        let entry = &self.slots[i];
        self.entries.remove(&entry.flow);
        if !entry.dead {
            self.sources.get_mut(&entry.flow.peer).unwrap().stats.conntrack -= 1;
        }
        self.free.push(i);
    }

    fn touch(&mut self, i: usize, now: Instant) {
        self.slots[i].last = self.slots[i].last.max(now);
        self.unlink(i);
        self.link(i);
    }

    fn get(&mut self, flow: Flow, now: Instant) -> Option<usize> {
        let &i = self.entries.get(&flow)?;
        if self.slots[i].expired(now) {
            self.remove(i);
            return None;
        }
        Some(i)
    }

    fn purge(&mut self, now: Instant) {
        for pool in 0..self.pools.len() {
            for class in 0..IDLE.len() {
                for _ in 0..PURGE_BATCH {
                    let Some(i) = self.pools[pool][class].first else { break };
                    if !self.slots[i].expired(now) {
                        break;
                    }
                    self.remove(i);
                }
            }
        }
    }

    fn insert(&mut self, flow: Flow, origin: Origin, now: Instant) {
        let source = &self.sources[&flow.peer].inbound;
        if origin == Origin::Peer && source.len >= self.per_source {
            self.remove(source.first.unwrap());
        }
        let pool = &self.pools[origin as usize];
        if pool.iter().map(|q| q.len).sum::<usize>() >= self.max {
            // Compare the oldest flow of each class. Prefer an expired
            // flow even when a different class has been idle for longer.
            let heads = pool.iter().filter_map(|q| q.first);
            let victim = heads
                .clone()
                .find(|&i| self.slots[i].expired(now))
                .or_else(|| heads.min_by_key(|&i| self.slots[i].last));
            self.remove(victim.unwrap());
        }
        let entry = Entry {
            flow,
            origin,
            last: now,
            dead: false,
            links: Default::default(),
        };
        let i = if let Some(i) = self.free.pop() {
            self.slots[i] = entry;
            i
        } else {
            self.slots.push(entry);
            self.slots.len() - 1
        };
        self.entries.insert(flow, i);
        self.link(i);
        self.sources.get_mut(&flow.peer).unwrap().stats.conntrack += 1;
    }

    fn install(&mut self, ip: Ipv4Addr, rules: &[Rule]) -> u64 {
        self.generation += 1;
        let source = self.sources.entry(ip).or_default();
        source.generation = self.generation;
        source.stats.rules = rules.len();
        let mut cursor = source.inbound.first;
        while let Some(i) = cursor {
            let entry = &mut self.slots[i];
            if !entry.dead && !rules.iter().any(|r| r.allows(entry.flow.proto, entry.flow.local)) {
                entry.dead = true;
                source.stats.conntrack -= 1;
            }
            cursor = entry.links[1].next;
        }
        self.generation
    }

    // Discarded peers cannot use their old rules after an address is reassigned.
    fn active(&mut self, ip: Ipv4Addr, rules: &[Rule], generation: &mut Option<u64>) -> bool {
        if let Some(current) = *generation {
            return self.sources.get(&ip).is_some_and(|s| s.generation == current);
        }
        *generation = Some(self.install(ip, rules));
        true
    }
}

/// One instance per Mesh device. Traffic initiated locally and traffic
/// admitted by an ACL compete for space only within their own pools.
#[derive(Clone)]
pub struct Pools(Arc<Mutex<Table>>);

impl Default for Pools {
    fn default() -> Self {
        Self::with_limits(MAX_FLOWS, MAX_PER_SOURCE)
    }
}

impl Pools {
    /// Zero selects the default for that limit.
    pub fn with_limits(max: usize, per_source: usize) -> Self {
        Self(Arc::new(Mutex::new(Table {
            max: if max == 0 { MAX_FLOWS } else { max },
            per_source: if per_source == 0 { MAX_PER_SOURCE } else { per_source },
            ..Table::default()
        })))
    }

    fn lock(&self) -> MutexGuard<'_, Table> {
        self.0.lock().expect("Mesh connection tracker poisoned")
    }

    /// Keep only peers with the same address and authenticated identity.
    /// Reassigning an IP must never transfer reply permissions to its new owner.
    pub fn retain_peers(&self, mut keep: impl FnMut(Ipv4Addr) -> bool) {
        let mut table = self.lock();
        let removed: HashSet<_> = table.sources.keys().copied().filter(|&ip| !keep(ip)).collect();
        if removed.is_empty() {
            return;
        }
        let discard: Vec<_> = table
            .entries
            .iter()
            .filter_map(|(flow, &i)| removed.contains(&flow.peer).then_some(i))
            .collect();
        for i in discard {
            table.remove(i);
        }
        for ip in removed {
            table.sources.remove(&ip);
        }
    }

    pub fn stats(&self) -> FilterStats {
        let table = self.lock();
        let mut stats = table.totals;
        for source in table.sources.values() {
            stats.rules += source.stats.rules;
            stats.conntrack += source.stats.conntrack;
        }
        stats
    }
}

/// The packet addresses must agree with the authenticated peer. Rules
/// apply only to new inbound flows and previously revoked inbound flows.
pub struct Filter {
    local: Ipv4Addr,
    remote: Ipv4Addr,
    rules: Vec<Rule>,
    pools: Pools,
    generation: Option<u64>,
}

impl Filter {
    pub fn new(local: Ipv4Addr, remote: Ipv4Addr, rules: Vec<Rule>) -> Self {
        Self::with_pools(local, remote, rules, Pools::default())
    }

    /// A map may still fail validation after its peers have been prepared.
    /// Install rules only on set() or the first use of a standalone filter.
    pub fn with_pools(local: Ipv4Addr, remote: Ipv4Addr, rules: Vec<Rule>, pools: Pools) -> Self {
        Self {
            local,
            remote,
            rules,
            pools,
            generation: None,
        }
    }

    pub(super) fn set_addresses(&mut self, local: Ipv4Addr, remote: Ipv4Addr) {
        self.local = local;
        self.remote = remote;
    }

    pub fn set(&mut self, rules: Vec<Rule>) {
        self.generation = Some(self.pools.lock().install(self.remote, &rules));
        self.rules = rules;
    }

    pub fn accepts_any(&self) -> bool {
        !self.rules.is_empty()
    }

    pub fn stats(&self) -> FilterStats {
        if let Some(source) = self.pools.lock().sources.get(&self.remote)
            && self.generation == Some(source.generation)
        {
            return source.stats;
        }
        FilterStats {
            rules: self.rules.len(),
            ..FilterStats::default()
        }
    }

    fn allowed(&self, proto: u8, port: u16) -> bool {
        self.rules.iter().any(|rule| rule.allows(proto, port))
    }

    fn allows_fragment(&self, proto: u8) -> bool {
        if !matches!(proto, TCP | UDP) {
            return self.allowed(proto, 0);
        }
        let mut next = 0;
        loop {
            let Some(high) = self
                .rules
                .iter()
                .filter(|r| r.allows(proto, next))
                .map(|r| r.high)
                .max()
            else {
                return false;
            };
            if high == u16::MAX {
                return true;
            }
            next = high + 1;
        }
    }

    pub fn outgoing(&mut self, b: &[u8], now: Instant) -> bool {
        let Some(p) = Packet::parse(b, false) else { return false };
        if p.src != self.local || p.dst != self.remote {
            return false;
        }
        let mut table = self.pools.lock();
        if !table.active(self.remote, &self.rules, &mut self.generation) {
            return false;
        }
        let Some(flow) = p.flow(false) else { return true };
        table.purge(now);
        match table.get(flow, now) {
            Some(i) if table.slots[i].dead && p.proto == TCP && p.body[13] & (SYN | ACK | RST) == SYN => {
                // A new SYN, without ACK or RST, starts a local connection.
                table.remove(i);
                table.insert(flow, Origin::Host, now);
            }
            Some(i) => table.touch(i, now),
            None if p.may_create() => table.insert(flow, Origin::Host, now),
            None => {}
        }
        true
    }

    pub fn incoming(&mut self, b: &[u8], now: Instant) -> bool {
        let mut table = self.pools.lock();
        if !table.active(self.remote, &self.rules, &mut self.generation) {
            return false;
        }
        let verdict = self.decide(b, now, &mut table);
        table.sources.get_mut(&self.remote).unwrap().stats.record(verdict);
        table.totals.record(verdict);
        !matches!(verdict, Verdict::Drop)
    }

    fn decide(&self, b: &[u8], now: Instant, table: &mut Table) -> Verdict {
        let Some(p) = Packet::parse(b, false) else {
            return Verdict::Drop;
        };
        if p.src != self.remote || p.dst != self.local {
            return Verdict::Drop;
        }
        table.purge(now);
        if p.fragment {
            return if self.allows_fragment(p.proto) {
                Verdict::Rule
            } else {
                Verdict::Drop
            };
        }
        if p.proto == ICMP && matches!(p.body[0], 3 | 11 | 12) {
            let Some(inner) = Packet::parse(&p.body[8..], true) else {
                return Verdict::Drop;
            };
            if inner.src != self.local || inner.dst != self.remote {
                return Verdict::Drop;
            }
            let Some(flow) = inner.flow(false) else {
                return Verdict::Drop;
            };
            // Errors cannot extend a flow's lifetime or revive a revoked one.
            return if table.get(flow, now).is_some_and(|i| !table.slots[i].dead) {
                Verdict::Reply
            } else {
                Verdict::Drop
            };
        }
        let Some(flow) = p.flow(true) else {
            return if self.allowed(p.proto, 0) {
                Verdict::Rule
            } else {
                Verdict::Drop
            };
        };
        if let Some(i) = table.get(flow, now) {
            table.touch(i, now);
            if !table.slots[i].dead {
                return Verdict::Reply;
            }
            if !self.allowed(p.proto, flow.local) {
                return Verdict::Drop;
            }
            table.slots[i].dead = false;
            table.sources.get_mut(&self.remote).unwrap().stats.conntrack += 1;
        } else {
            if !self.allowed(p.proto, flow.local) {
                return Verdict::Drop;
            }
            if p.proto != ICMP || p.body[0] != 0 {
                table.insert(flow, Origin::Peer, now);
            }
        }
        Verdict::Rule
    }
}
