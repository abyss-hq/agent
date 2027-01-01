//! Relay-assisted discovery. A relay listens for five seconds after WATCH.
//! A measurement uses three ports and takes at most 1.5 seconds. Reuse the
//! registration for three seconds, with half a second to spare.
use super::{
    Datagram, Lane,
    network::{Local, global_ipv6, reachable},
    unix,
};
use abyss_protocol::DeviceMapRelay;
use abyss_wire::{
    Control, Frame, PRIMARY,
    probe::{Kind, Message, Offer},
};
use anyhow::{Result, ensure};
use rand::{Rng, TryRngCore, rngs::OsRng, seq::SliceRandom};
use std::{
    net::{IpAddr, SocketAddr},
    time::{Duration, Instant},
};

const LOOK_END: Duration = Duration::from_millis(1500);
const HOLD: Duration = Duration::from_secs(3);
const FRESH: Duration = Duration::from_secs(20);
const REST: Duration = Duration::from_secs(65);
const RETRIES: [u64; 4] = [0, 100, 300, 700];
pub(super) const SEEN: u8 = 1;
const MAPPED: u8 = 2;
const LOCAL: u8 = 4;
const OWN_PORT: u8 = 5;
const PUBLIC: u8 = 1;
const STABLE: u8 = 2;
const STEP: u8 = 3;
const RANDOM: u8 = 4;

pub(super) struct Watch {
    /// None if the relay sees no UDP. There is nothing to measure then.
    addr: Option<IpAddr>,
    ports: Vec<(u8, Option<Instant>)>,
    first: u16,
    registration: Option<(u32, Instant)>,
    look: Option<Look>,
    view: Option<(View, Instant)>,
    used: bool,
    old: Vec<SocketAddr>,
}

struct Look {
    request: u32,
    started: Instant,
    sequence: u32,
    round: usize,
    probes: [Probe; 3],
    first: bool,
}
struct Probe {
    port: u8,
    sent: Vec<(u32, Instant)>,
    seen: Option<(SocketAddr, u32, Duration)>,
}

impl Watch {
    pub fn new(relay: &DeviceMapRelay) -> Result<Self> {
        let mut addr = None;
        let mut ports = Vec::new();
        let mut first = 0;
        if let Some((reality, watch)) = relay.reality.as_ref().zip(relay.watch.as_ref()) {
            first = watch.from;
            let delta = watch.to.checked_sub(first);
            ensure!(matches!(delta, Some(2..=63)) && first > 0, "invalid watch ports");
            ports.extend((0..=delta.unwrap() as u8).map(|p| (p, None)));
            ports.shuffle(&mut OsRng.unwrap_err());
            addr = Some(reality.address.parse()?);
        }
        Ok(Self {
            addr,
            ports,
            first,
            registration: None,
            look: None,
            view: None,
            used: false,
            old: Vec::new(),
        })
    }

    pub fn sees_udp(&self) -> bool {
        self.addr.is_some()
    }

    pub fn reset(&mut self) {
        // A new lane or a new route can still be behind the same router.
        // It remembers which ports were asked even after a reconnect.
        self.registration = None;
        self.look = None;
        self.view = None;
        self.used = false;
        self.old.clear();
    }

    fn may_look(&self, now: Instant) -> Instant {
        self.ports[..3]
            .iter()
            .filter_map(|p| p.1)
            .max()
            .map_or(now, |last| now.max(last + REST))
    }

    pub fn begin(&mut self, now: Instant, lane: &Lane) {
        if self.addr.is_none() || self.look.is_some() || self.may_look(now) > now {
            return;
        }
        let request = if let Some((req, _)) = self
            .registration
            .filter(|&(_, at)| now.saturating_duration_since(at) < HOLD)
        {
            req
        } else {
            let req = OsRng.unwrap_err().random_range(1..=u32::MAX);
            if !lane.tx.send(Frame::Send {
                flags: PRIMARY,
                lane: 0,
                key: lane.key,
                payload: Control::Watch { req }.encode(),
            }) {
                return;
            }
            self.registration = Some((req, now));
            req
        };
        let first = self.ports[..3].iter().any(|p| p.1.is_none());
        let probes = std::array::from_fn(|i| Probe {
            port: self.ports[i].0,
            sent: Vec::with_capacity(4),
            seen: None,
        });
        self.ports.rotate_left(3);
        self.look = Some(Look {
            request,
            started: now,
            sequence: rand::random(),
            round: 0,
            probes,
            first,
        });
    }

    pub fn step(
        &mut self,
        now: Instant,
        start: Instant,
        s4: usize,
        lane: &mut Lane,
        local: &Local,
        udp: &mut Vec<Datagram>,
    ) {
        let (Some(look), Some(relay)) = (&mut self.look, self.addr) else {
            return;
        };
        let age = now.saturating_duration_since(look.started);
        if !local.allows(relay) || age >= LOOK_END || look.probes.iter().all(|p| p.seen.is_some()) {
            self.finish(now, start, local);
            return;
        }
        let stamp = now.saturating_duration_since(start).as_nanos() as i64;
        let last = self.ports.len() - 3;
        while RETRIES
            .get(look.round)
            .is_some_and(|&ms| age >= Duration::from_millis(ms))
        {
            look.round += 1;
            for (i, probe) in look.probes.iter_mut().enumerate() {
                if probe.seen.is_some() {
                    continue;
                }
                let seq = look.sequence;
                look.sequence = seq.wrapping_add(1);
                if let Ok(b) = lane.probes.seal(s4, &Message::ping(0, seq, stamp)) {
                    probe.sent.push((seq, now));
                    self.ports[last + i].1 = Some(now);
                    udp.push((SocketAddr::new(relay, self.first + u16::from(probe.port)), b));
                }
            }
        }
    }

    pub fn record(&mut self, b: &[u8], now: Instant, start: Instant, local: &Local) {
        let Ok(Control::Seen { req, port, addr, seq }) = Control::decode(b) else {
            return;
        };
        let (Some(look), Some(relay)) = (&mut self.look, self.addr) else {
            return;
        };
        if req != look.request
            || now.saturating_duration_since(look.started) >= LOOK_END
            || addr.port() == 0
            || !local.allows(addr.ip())
            || addr.is_ipv4() != relay.is_ipv4()
            || addr.ip().is_loopback() != relay.is_loopback()
        {
            return;
        }
        if let Some(probe) = look.probes.iter_mut().find(|p| p.port == port && p.seen.is_none())
            && let Some(&(_, sent)) = probe.sent.iter().find(|p| p.0 == seq)
        {
            probe.seen = Some((addr, seq, now.saturating_duration_since(sent)));
            if look.probes.iter().all(|p| p.seen.is_some()) {
                self.finish(now, start, local);
            }
        }
    }

    fn finish(&mut self, now: Instant, start: Instant, local: &Local) {
        let look = self.look.take().unwrap();
        let seen: Vec<_> = look.probes.iter().filter_map(|p| p.seen).collect();
        let mut view = View::measured(&seen, local);
        self.view = None;
        self.used = false;
        if view.kind == RANDOM && look.first && look.started.saturating_duration_since(start) < REST {
            self.old.extend(seen.iter().map(|s| s.0));
            if let Some((step, addr)) = old_step(&self.old) {
                view.kind = STEP;
                view.step = step;
                view.observed = Some(addr);
            } else if unclear(&self.old) && self.may_look(now).duration_since(now) <= Duration::from_secs(2) {
                return;
            }
        }
        self.view = Some((view, look.started));
        self.old.clear();
    }

    pub fn status(&self, now: Instant, local: &Local) -> Option<super::RouterInfo> {
        let (view, at) = self.view?;
        let kind = match view.kind {
            PUBLIC => "public",
            STABLE => "easy",
            STEP => "step",
            RANDOM => "random",
            _ => "",
        };
        Some(super::RouterInfo {
            udp: if view.observed.is_some() { "open" } else { "closed" },
            kind,
            mapped: view.mapping(local).is_some(),
            rtt_ms: view.rtt.as_secs_f64() * 1000.0,
            age: Some(now.saturating_duration_since(at)),
        })
    }

    /// Sequential allocation advances once a single peer starts punching.
    pub fn take_view(&mut self, now: Instant) -> Option<View> {
        if self.addr.is_none() {
            return Some(View::blind());
        }
        let (view, at) = self.view?;
        if self.used || now.saturating_duration_since(at) >= FRESH {
            return None;
        }
        self.used = view.counts();
        Some(view)
    }
}

// A recently restarted agent can inherit translations from the previous
// process. Four ports following a single step identify the new allocations
// even when the old translations are interspersed in the observations.
fn old_step(old: &[SocketAddr]) -> Option<(i8, SocketAddr)> {
    for step in (-4..=4).filter(|&d| d != 0) {
        let mut lengths = vec![1; old.len()];
        let mut last = None;
        for (i, addr) in old.iter().enumerate() {
            for (j, before) in old[..i].iter().enumerate() {
                if addr.ip() == before.ip() && i32::from(addr.port()) - i32::from(before.port()) == step {
                    lengths[i] = lengths[i].max(lengths[j] + 1);
                }
            }
            if lengths[i] >= 4 {
                last = Some(*addr);
            }
        }
        if let Some(addr) = last {
            return Some((step as i8, addr));
        }
    }
    None
}

fn unclear(old: &[SocketAddr]) -> bool {
    old.len() < 6
        || old.len() < 15
            && old.iter().enumerate().any(|(i, addr)| {
                old[..i]
                    .iter()
                    .any(|before| addr.ip() == before.ip() && (1..=4).contains(&addr.port().abs_diff(before.port())))
            })
}

#[derive(Default, Clone, Copy)]
pub(super) struct View {
    observed: Option<SocketAddr>,
    /// Nobody has looked, which says nothing about UDP here.
    blind: bool,
    kind: u8,
    step: i8,
    rtt: Duration,
}

#[derive(Clone, Copy)]
pub(super) struct Target {
    pub addr: SocketAddr,
    pub predicted: bool,
}

impl View {
    /// No Relay that could look.
    pub fn blind() -> Self {
        Self {
            blind: true,
            ..Self::default()
        }
    }
    fn measured(seen: &[(SocketAddr, u32, Duration)], local: &Local) -> Self {
        let Some(&(last, _, _)) = seen.last() else {
            return Self::default();
        };
        let mut view = Self {
            observed: Some(last),
            rtt: seen.iter().map(|s| s.2).min().unwrap(),
            ..Self::default()
        };
        if local.contains(last.ip()) {
            view.kind = PUBLIC;
            return view;
        }
        if seen.len() < 2 {
            return view;
        }
        // NAT allocates ports in request order. A packet lost before reaching
        // the router may acquire its port only on a later retransmission.
        let mut seen = seen.to_vec();
        for _ in 0..2 {
            let step = i32::from(seen[1].0.port()) - i32::from(seen[0].0.port());
            if (-4..=4).contains(&step)
                && seen
                    .windows(2)
                    .all(|w| w[0].0.ip() == w[1].0.ip() && i32::from(w[1].0.port()) - i32::from(w[0].0.port()) == step)
            {
                view.kind = if step == 0 { STABLE } else { STEP };
                view.step = step as i8;
                view.observed = seen.last().map(|s| s.0);
                return view;
            }
            seen.sort_by(|a, b| (a.1.wrapping_sub(b.1) as i32).cmp(&0));
        }
        view.kind = RANDOM;
        view
    }

    // A gateway behind another translator may report only its internal
    // WAN address. Share a lease only for the IP the relay actually sees, or
    // for a public one if it sees none.
    pub fn mapping(&self, local: &Local) -> Option<SocketAddr> {
        if self.blind {
            let public = |a: &SocketAddr| matches!(a.ip(), IpAddr::V4(ip) if !ip.is_private());
            let mut own = local.own.iter().map(|n| SocketAddr::new(n.addr(), local.port));
            return local.mapped.filter(public).or_else(|| own.find(public));
        }
        let observed = self.observed?;
        local.mapped.filter(|lease| lease.ip() == observed.ip())
    }
    pub fn call(&self, path: u8, attempt: u64, answers: u64, local: &Local) -> Message {
        let mut addresses = Vec::new();
        let mut add = |kind, addr: SocketAddr| {
            // Only the address and port measured through the VPN belong
            // in a CALL, even if a new candidate source is added later.
            if local.vpn_only && kind != SEEN {
                return;
            }
            let loopback =
                self.observed.is_some_and(|a| a.ip().is_loopback()) && addr.ip().is_loopback() && addr.port() >= 1024;
            if (reachable(addr) || loopback) && !addresses.iter().any(|&(_, a)| a == addr) {
                addresses.push((kind, addr));
            }
        };
        if let Some(seen) = self.observed {
            add(SEEN, seen);
        }
        if let Some(mapped) = self.mapping(local) {
            add(MAPPED, mapped);
        }
        if let Some(seen) = self.observed {
            add(OWN_PORT, SocketAddr::new(seen.ip(), local.port));
        }
        let mut ipv6 = local.own.iter().map(|n| n.addr()).filter(|&ip| global_ipv6(ip));
        if let Some(six) = ipv6.next() {
            add(LOCAL, SocketAddr::new(six, local.port));
        }
        if self.observed.is_some() || self.blind {
            for ip in local
                .own
                .iter()
                .map(|n| n.addr())
                .filter(|&ip| !global_ipv6(ip))
                .take(3)
            {
                add(LOCAL, SocketAddr::new(ip, local.port));
            }
        }
        if let Some(six) = ipv6.next() {
            add(LOCAL, SocketAddr::new(six, local.port));
        }
        let offer = Offer {
            attempt,
            answers,
            addresses,
            at: unix().as_secs() as u32,
            // Only the wire field is in whole milliseconds.
            rtt_ms: self.rtt.as_millis().min(1000) as u16,
            nat: self.kind,
            step: self.step,
        };
        Message {
            kind: Kind::Call(offer),
            path,
            seq: 0,
            sent_ns: 0,
            hold_us: 0,
            silence_ms: 0,
            k: 7,
        }
    }

    pub fn turn_delay(&self, offer: &Offer) -> Duration {
        (self.rtt.min(Duration::from_secs(1)) + Duration::from_millis(offer.rtt_ms.min(1000).into())) / 2
    }
    // A PUNCH may arrive before the relay delivers the answer to our CALL.
    // The peer still needs our fresh attempt ID, authenticated with its key.
    pub fn permits_source(&self, addr: SocketAddr, local: &Local) -> bool {
        let ip = addr.ip();
        if !local.allows(ip) {
            return false;
        }
        if ip.is_loopback() {
            return addr.port() >= 1024 && self.observed.is_some_and(|seen| seen.ip().is_loopback());
        }
        reachable(addr)
            && match ip {
                IpAddr::V4(v) if v.is_private() => local.neighbor(ip),
                IpAddr::V6(v) if v.is_unique_local() => local.neighbor(ip),
                IpAddr::V6(_) => local.has_ipv6(),
                IpAddr::V4(_) => self.blind || self.observed.is_some_and(|seen| seen.is_ipv4()),
            }
    }

    pub fn closed(&self, local: &Local) -> bool {
        !self.blind && self.observed.is_none() && !local.has_ipv6()
    }
    pub fn counts(&self) -> bool {
        self.kind == STEP
    }
    pub fn listens_first(&self, local: &Local) -> bool {
        self.kind == RANDOM && self.mapping(local).is_some()
    }
    pub fn spacers(&self, offer: &Offer, lower: bool, targets: &[Target]) -> Vec<SocketAddr> {
        if lower || !self.counts() || offer.nat != STEP || !targets.iter().any(|t| t.predicted) {
            return Vec::new();
        }
        let Some(&(_, seen)) = offer.addresses.iter().find(|a| a.0 == SEEN) else {
            return Vec::new();
        };
        if !reachable(seen)
            && !(self.observed.is_some_and(|s| s.ip().is_loopback()) && seen.ip().is_loopback() && seen.port() >= 1024)
        {
            return Vec::new();
        }
        // One side tries ports 1,3,...,31. On the other side three WATCH
        // flows, sixteen guesses and twelve separate flows advance the
        // allocator by the same 31 ports before the next attempt.
        let from = if seen.port() > 65535 - 1012 {
            seen.port() - 1000
        } else {
            seen.port() + 1000
        };
        (from..from + 12).map(|port| SocketAddr::new(seen.ip(), port)).collect()
    }
    pub fn step(&self, offer: &Offer) -> bool {
        self.kind == STEP || offer.nat == STEP
    }
    pub fn accepts_inbound(offer: &Offer) -> bool {
        offer.nat == PUBLIC || offer.addresses.iter().any(|a| a.0 == MAPPED)
    }
    pub fn unlikely(&self, offer: &Offer, local: &Local) -> bool {
        (self.kind == RANDOM || offer.nat == RANDOM)
            && self.kind != PUBLIC
            && self.mapping(local).is_none()
            && !Self::accepts_inbound(offer)
    }
    pub fn targets(&self, offer: &Offer, local: &Local, lower: bool) -> Vec<Target> {
        let mut targets = Vec::new();
        let mut add = |addr: SocketAddr, predicted| {
            if self.observed == Some(addr)
                || (local.contains(addr.ip()) && addr.port() == local.port)
                || targets.len() >= 24
            {
                return;
            }
            let loopback =
                self.observed.is_some_and(|a| a.ip().is_loopback()) && addr.ip().is_loopback() && addr.port() >= 1024;
            if (reachable(addr) || loopback) && !targets.iter().any(|a: &Target| a.addr == addr) {
                targets.push(Target { addr, predicted });
            }
        };
        let outside = |a: SocketAddr| match a.ip() {
            IpAddr::V4(ip) if ip.is_private() => {
                self.observed
                    .is_some_and(|s| matches!(s.ip(),IpAddr::V4(v) if v.is_private()))
                    && local.neighbor(ip.into())
            }
            IpAddr::V4(_) => self.blind || self.observed.is_some_and(|s| s.is_ipv4()),
            IpAddr::V6(ip) if ip.is_loopback() => self.observed.is_some_and(|s| s.ip().is_loopback()),
            IpAddr::V6(_) => global_ipv6(a.ip()) && local.has_ipv6(),
        };
        let seen = offer
            .addresses
            .iter()
            .find_map(|&(tag, a)| (tag == SEEN && outside(a)).then_some(a));
        if let Some(addr) = seen {
            if offer.nat == STEP && addr.is_ipv4() && addr.port() >= 1024 {
                // Only an authenticated peer can propose a step. The decoder
                // restricts it to ±1..4. Two counting routers use asymmetric
                // strides so that their next allocations can meet.
                for i in 1..=16 {
                    let n = if self.kind == STEP && lower { 2 * i - 1 } else { i };
                    let port = i32::from(addr.port()) + i32::from(offer.step) * n;
                    if (1024..=65535).contains(&port) {
                        add(SocketAddr::new(addr.ip(), port as u16), true);
                    }
                }
            } else {
                add(addr, false);
            }
        }
        for kind in [MAPPED, OWN_PORT] {
            if let Some(&(_, a)) = offer.addresses.iter().find(|&&(tag, a)| {
                tag == kind && outside(a) && (kind != OWN_PORT || seen.is_some_and(|s| s.ip() == a.ip()))
            }) {
                add(a, false);
            }
        }
        // Without two observations to compare, the address of a neighbor has
        // to do. Whoever answers there still has to prove the key of the peer.
        let same_network = match (seen, self.observed) {
            (Some(theirs), Some(own)) => theirs.ip() == own.ip(),
            (Some(_), None) => self.blind,
            (None, _) => true,
        };
        for &(tag, a) in &offer.addresses {
            if tag != LOCAL {
                continue;
            }
            if (global_ipv6(a.ip()) && local.has_ipv6()) || (same_network && local.neighbor(a.ip())) {
                add(a, false);
            }
        }
        targets
    }
}
