//! Path discovery with the help of a Relay or, without one, of the panel.
//! Only a fresh authenticated offer that names
//! an eligible address can cause a direct probe. Candidate addresses carry
//! no user data until two independent replies arrive from that exact socket.
mod attempt;
use super::{
    Device, Endpoint, Lane, Message, Path, monotonic,
    rendezvous::{Target, View, Watch},
    unix,
};
use abyss_mesh::paths::Paths;
use abyss_wire::{
    Key,
    probe::{Kind, Offer},
};
use attempt::Attempt;
use gcra::{GcraError, GcraState, RateLimit};
use std::{
    collections::HashMap,
    net::SocketAddr,
    time::{Duration, Instant},
};

const NEW_CALL_INTERVAL: Duration = Duration::from_secs(5);
const MAX_ACTIVE: usize = 8;
const MAX_ACCEPTED: usize = 4;
const KEEP: Duration = Duration::from_secs(10);
const CROSS_WAIT: Duration = Duration::from_millis(300);
const BACKOFF: [u64; 3] = [65, 180, 600];
/// A Relay normally connects sooner, and then also sees our address.
const RELAY_GRACE: Duration = Duration::from_secs(3);
/// In place of the path of the Relay that looks for us. Theirs start at 2.
const BLIND: u8 = 0;

/// What carries a CALL. The panel passes them on between devices that have
/// no Relay in common. It never carries anything else, so it is no Path.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Via {
    Relay(u8),
    Panel,
}
impl Via {
    fn number(self) -> u8 {
        match self {
            Self::Relay(id) => id,
            Self::Panel => BLIND,
        }
    }
    fn up(self, lanes: &HashMap<u8, Lane>, panel: bool) -> bool {
        match self {
            Self::Relay(id) => lanes.contains_key(&id),
            Self::Panel => panel,
        }
    }
}

fn call_rounds(uptime: Duration) -> [u64; 4] {
    if uptime < NEW_CALL_INTERVAL {
        // The other end can still be limiting CALLs from our previous
        // process. Keep four sends, but leave one near the 4 s deadline
        // so the peer can answer without waiting for a new attempt.
        [0, 500, 2000, 3650]
    } else {
        [0, 500, 1000, 2000]
    }
}

fn peer_limit() -> RateLimit {
    RateLimit::new(4, Duration::from_secs(480))
}

#[derive(Default)]
pub(super) struct Discovery {
    looking: Option<u8>,
    waiting: Option<(Instant, Via, Offer)>,
    // The last attempt had no Relay to look at our address.
    blind: bool,
    forget_at: Option<Instant>,
    lost_at: Option<Instant>,
    reason: Option<&'static str>,
    waits: usize,
    unanswered: bool,
    failures: u8,
    apart: bool,
    opened: Option<Instant>,
    attempt: Option<Attempt>,
    next_call: Option<Instant>,
    last_call: Option<(u64, Instant)>,
    replies: GcraState,
    punches: GcraState,
}
impl Discovery {
    fn held(&mut self, now: Instant) {
        if self
            .opened
            .take()
            .is_some_and(|at| now.saturating_duration_since(at) >= Duration::from_secs(300))
        {
            self.failures = 0;
            self.unanswered = false;
            self.waits = 0;
        }
    }
    pub fn lost(&mut self, now: Instant) {
        self.held(now);
        self.next_call = None;
        if self
            .lost_at
            .is_some_and(|t| now.saturating_duration_since(t) < Duration::from_secs(60))
        {
            self.next_call = Some(now + Duration::from_secs(60));
        }
        self.lost_at = Some(now);
        self.forget_at = Some(now + KEEP);
    }
    fn recent_call(&self, now: Instant) -> bool {
        self.last_call
            .is_some_and(|(_, at)| now.saturating_duration_since(at) < NEW_CALL_INTERVAL)
    }
    pub fn restarted(&mut self, now: Instant) {
        self.lost(now);
        // Two quick restarts can put every retry of the peer's new CALL
        // inside the inbound cooldown. Initiate our own CALL in that case.
        // The usual eligibility, attempt and punch limits still apply.
        if self.failures < 2 && self.recent_call(now) {
            self.next_call = None;
        }
    }
    pub fn status(&self, now: Instant, peer: &abyss_mesh::Peer) -> super::DirectInfo {
        let mut info = super::DirectInfo {
            lost: self.lost_at.map(|at| now.saturating_duration_since(at)),
            ..Default::default()
        };
        info.state = if peer.paths.sleeping() {
            info.next_try = self.next_call.and_then(|at| at.checked_duration_since(now));
            "asleep"
        } else if let Some(a) = &self.attempt {
            if a.answer == 0 { "calling" } else { "punching" }
        } else if peer.paths.direct_up() {
            "direct"
        } else if let Some(at) = self.next_call.filter(|&at| at > now) {
            info.next_try = Some(at.duration_since(now));
            info.reason = self.reason;
            "waiting"
        } else if self.looking.is_some() {
            "looking"
        } else {
            "waiting"
        };
        info
    }
    pub fn mapping_changed(&mut self) {
        // A gateway lease often arrives just after the first WATCH round.
        // A failed attempt using the older view must not postpone a retry.
        if let Some(attempt) = &mut self.attempt {
            attempt.outdated = true;
            return;
        }
        self.next_call = None;
        self.reason = None;
        self.waits = 0;
        self.unanswered = false;
        self.failures = 0;
        self.apart = false;
    }

    fn backoff(&mut self) -> u64 {
        let seconds = BACKOFF[self.waits];
        self.waits = (self.waits + 1).min(BACKOFF.len() - 1);
        seconds
    }

    // The caller claimed that it needed a new path but kept using the
    // old one, or woke an idle peer without ever sending it data.
    fn wasted(&mut self, now: Instant) {
        self.failures = self.failures.saturating_add(1);
        if self.failures >= 2 && self.next_call.is_none_or(|t| t <= now) {
            self.next_call = Some(now + Duration::from_secs(self.backoff()));
        }
    }

    fn timeout(&mut self, now: Instant) {
        let a = self.attempt.take().unwrap();
        if a.outdated {
            self.mapping_changed();
            return;
        }
        self.reason = Some(if a.answer == 0 {
            "no-answer"
        } else if a.peer_closed {
            "peer-udp-closed"
        } else {
            "no-way"
        });
        self.apart = a.unlikely && !a.peer_closed;
        let fast = if a.answer == 0 {
            !std::mem::replace(&mut self.unanswered, true)
        } else if a.peer_closed {
            false
        } else {
            self.failures = self.failures.saturating_add(1);
            a.step && self.failures == 1
        };
        let seconds = if self.apart {
            600
        } else if fast {
            5
        } else {
            self.backoff()
        };
        self.next_call = Some(now + Duration::from_secs(seconds));
    }

    fn active(&self) -> bool {
        self.looking.is_some() || self.attempt.is_some()
    }

    fn cancel(&mut self) {
        self.looking = None;
        self.waiting = None;
        self.attempt = None;
    }

    /// An attempt without any Relay says little once there is one.
    pub fn observed(&mut self) {
        if std::mem::take(&mut self.blind) {
            self.mapping_changed();
        }
    }

    pub fn reconnected(&mut self, now: Instant) {
        // The NAT can have changed even if our local address did not.
        // Keep proven routes, their probes and the per-peer rate limit.
        if self.active() {
            self.cancel();
            if self.forget_at.is_some() {
                self.forget_at = Some(now + KEEP);
            }
        }
        self.mapping_changed();
    }

    pub fn reset(&mut self) {
        self.cancel();
        self.forget_at = None;
        self.mapping_changed();
    }

    fn allow_reply(&mut self) -> bool {
        let rate = RateLimit::new(40, Duration::from_secs(2));
        self.replies.check_and_modify_at(&rate, monotonic(), 1).is_ok()
    }
    fn may_attempt(&mut self, now: Instant) -> bool {
        let mut state = self.punches;
        match state.check_and_modify_at(&peer_limit(), now, 1) {
            Ok(()) => true,
            Err(GcraError::DeniedUntil { next_allowed_at }) => {
                self.next_call = Some(self.next_call.map_or(next_allowed_at, |at| at.max(next_allowed_at)));
                false
            }
            Err(_) => false,
        }
    }
}

impl Device {
    fn active_attempts(&self) -> usize {
        self.peers.values().filter(|p| p.discovery.active()).count()
    }

    pub(super) fn probe_map(&mut self, now: Instant) {
        let s4 = self.config.s4();
        let stamp = now.saturating_duration_since(self.started).as_nanos() as i64;
        let mut packets = Vec::new();
        for (&key, remote) in &mut self.peers {
            let paths = &mut remote.peer.paths;
            let Some(path @ Path::Relay(id)) = paths.map_probe(now) else {
                continue;
            };
            if self.lanes.get(&id).is_none_or(|l| l.tx.is_closed()) {
                continue;
            }
            let seq = paths.next_sequence(path);
            // Leave silence_ms unset. A map check must not ask the remote
            // peer to re-establish an old WireGuard session.
            let ping = Message::ping(id, seq, stamp);
            if let Ok(payload) = remote.peer.probes.seal(s4, &ping) {
                paths.probe(path, seq, now);
                packets.push((key, path, payload));
            }
        }
        for (key, path, payload) in packets {
            self.send(key, path, 0, payload);
        }
    }

    pub(super) fn discover(&mut self, now: Instant) {
        let s4 = self.config.s4();
        for (&relay, lane) in &mut self.lanes {
            if let Some(watch) = self.watches.get_mut(&relay) {
                watch.step(now, self.started, s4, lane, &self.network, &mut self.udp);
            }
        }
        let mut counting = std::collections::HashSet::new();
        for (&key, remote) in &mut self.peers {
            let eligible = remote.peer.may_disclose_address(now);
            let paths = &mut remote.peer.paths;
            let discovery = &mut remote.discovery;
            if paths.suspend_if_idle(now) {
                discovery.held(now);
                if discovery.last_call.is_some_and(|(_, at)| paths.idle_at(at)) {
                    discovery.wasted(now);
                }
                discovery.cancel();
                if paths.learned().is_some() || discovery.forget_at.is_some() {
                    discovery.forget_at = Some(now + KEEP)
                }
            }
            if !eligible
                || discovery
                    .looking
                    .is_some_and(|id| id != BLIND && !self.lanes.contains_key(&id))
                || discovery
                    .waiting
                    .as_ref()
                    .is_some_and(|(at, ..)| now.saturating_duration_since(*at) >= Duration::from_secs(4))
            {
                discovery.cancel();
            } else if discovery.attempt.as_ref().is_some_and(|a| a.expired(now)) {
                discovery.timeout(now);
                if discovery.forget_at.is_some() {
                    discovery.forget_at = Some(now + KEEP);
                }
            }
            if paths.learned().is_some() {
                if paths.direct_up() {
                    if discovery.forget_at.take().is_some() {
                        if discovery.waiting.is_some() || discovery.attempt.as_ref().is_some_and(|a| a.replies > 0) {
                            discovery.wasted(now);
                        }
                        discovery.cancel();
                        discovery.opened = Some(now);
                    }
                } else if discovery.forget_at.is_none() {
                    discovery.lost(now);
                }
            }
            if discovery.forget_at.is_some_and(|t| now >= t) && !discovery.active() {
                if let Some(path @ Path::Direct(addr)) = paths.learned() {
                    paths.disable(path);
                    self.direct.remove(&addr);
                }
                self.accepted.retain(|_, owner| *owner != key);
                discovery.forget_at = None;
            }
            if let Some(a) = &discovery.attempt
                && a.view.counts()
            {
                counting.insert(a.relay);
            }
        }
        let mut packets = Vec::new();
        let mut calls = Vec::new();
        let mut active = self.active_attempts();
        // A lost Relay usually comes back at once, and it knows our address.
        let alone = self.panel
            && (self.map.relays.is_empty()
                || self
                    .alone
                    .is_some_and(|at| now.saturating_duration_since(at) >= RELAY_GRACE));
        for (&key, p) in &mut self.peers {
            let discovery = &mut p.discovery;
            if p.peer.paths.sleeping() {
                continue;
            }
            let eligible = p.peer.may_disclose_address(now);
            let silence = rx_age_ms(&p.peer, now);
            let paths = &mut p.peer.paths;
            for path in paths.due(now) {
                if let Path::Direct(addr) = path
                    && !paths.active(path, now)
                {
                    self.direct.remove(&addr);
                    discovery.lost(now);
                    paths.disable(path);
                    continue;
                }
                let seq = paths.next_sequence(path);
                let mut ping = Message::ping(
                    path.id(),
                    seq,
                    now.saturating_duration_since(self.started).as_nanos() as i64,
                );
                ping.silence_ms = silence;
                if let Ok(b) = p.peer.probes.seal(s4, &ping) {
                    paths.probe(path, seq, now);
                    packets.push((key, path, b));
                }
            }
            if eligible
                && !discovery.active()
                && active < MAX_ACTIVE
                && discovery.next_call.is_none_or(|t| now >= t)
                && !paths.direct_up()
                && let Some(relay) = observer(paths, &self.lanes, &self.watches, now).or(alone.then_some(BLIND))
                && discovery.may_attempt(now)
            {
                discovery.looking = Some(relay);
                active += 1;
            }
            if let Some(relay) = discovery.looking {
                // The same relay that carries calls also measures this pair's
                // NAT. Other relays keep their own port rotation and budget.
                if counting.contains(&relay) {
                    continue;
                }
                let view = if relay == BLIND {
                    View::blind()
                } else {
                    let lane = self.lanes.get_mut(&relay).unwrap();
                    let watch = self.watches.get_mut(&relay).unwrap();
                    let Some(view) = watch.take_view(now) else {
                        watch.begin(now, lane);
                        watch.step(now, self.started, s4, lane, &self.network, &mut self.udp);
                        continue;
                    };
                    view
                };
                discovery.looking = None;
                discovery.blind = relay == BLIND;
                if view.counts() {
                    counting.insert(relay);
                }
                let mut a = Attempt::new(relay, view, now);
                if let Some((_, via, offer)) = discovery.waiting.take() {
                    let lower = public_key_less(&self.map.this.key, key);
                    a.begin(&offer, &self.network, lower, now + a.view.turn_delay(&offer));
                    a.replies = 1;
                    // Back the way it came. Our Relay may not know the peer.
                    let via = if via.up(&self.lanes, self.panel) {
                        via
                    } else {
                        Via::Relay(relay)
                    };
                    let call = a.view.call(via.number(), a.local, a.answer, &self.network);
                    if let Ok(b) = p.peer.probes.seal(s4, &call) {
                        calls.push((key, via, b))
                    }
                }
                if view.closed(&self.network) {
                    discovery.reason = Some("udp-closed");
                    discovery.next_call = Some(now + Duration::from_secs(60));
                    active -= 1;
                    continue;
                }
                discovery.attempt = Some(a);
            }
            let Some(attempt) = &mut discovery.attempt else {
                continue;
            };
            if attempt.answer == 0 {
                let Some(mut via) = carrier(paths, &self.lanes, self.panel, now) else {
                    continue;
                };
                let age = now.saturating_duration_since(attempt.started);
                if let Some((at, from, offer)) = attempt.crossed.as_ref()
                    && now.saturating_duration_since(*at) >= CROSS_WAIT
                {
                    let offer = offer.clone();
                    if from.up(&self.lanes, self.panel) {
                        via = *from;
                    }
                    attempt.begin(&offer, &self.network, true, now + attempt.view.turn_delay(&offer));
                    attempt.replies += 1;
                } else if call_rounds(attempt.started.saturating_duration_since(self.started))
                    .get(attempt.round)
                    .is_some_and(|&ms| age >= Duration::from_millis(ms))
                {
                    attempt.round += 1;
                } else {
                    continue;
                }
                let call = attempt
                    .view
                    .call(via.number(), attempt.local, attempt.answer, &self.network);
                if let Ok(b) = p.peer.probes.seal(s4, &call) {
                    calls.push((key, via, b));
                }
                continue;
            }
            let targets = attempt.next(&mut self.punch_budget, &mut discovery.punches, now);
            for (addr, confirmation) in targets {
                if self.direct.get(&addr).is_some_and(|ep| ep.owner != key) {
                    continue;
                }
                let mut ping = attempt.challenge(addr, confirmation, self.started, now);
                ping.silence_ms = silence;
                if let Ok(b) = p.peer.probes.seal(s4, &ping) {
                    self.udp.push((addr, b));
                }
            }
        }
        for (key, path, b) in packets {
            self.send(key, path, 0, b);
        }
        for (key, via, b) in calls {
            self.send_call(key, via, 0, b);
        }
    }

    fn send_call(&mut self, key: Key, via: Via, lane: u8, sealed: Vec<u8>) {
        match via {
            Via::Relay(id) => {
                self.send(key, Path::Relay(id), lane, sealed);
            }
            Via::Panel => {
                let peer = self
                    .map
                    .peers
                    .iter()
                    .find(|p| super::key(&p.key).is_ok_and(|k| k == key));
                // A full queue drops it. The attempt repeats its CALL.
                if let (Some(outbox), Some(peer)) = (&self.outbox, peer) {
                    let _ = outbox.try_send(super::Call {
                        peer: peer.id.clone(),
                        sealed,
                    });
                }
            }
        }
    }

    /// The panel only says who sent it. The seal has to prove that too.
    pub(super) fn panel_call(&mut self, call: &super::Call) {
        let now = monotonic();
        let s4 = self.config.s4();
        let sender = self.map.peers.iter().find(|p| p.id == call.peer);
        let Some(key) = sender.and_then(|p| super::key(&p.key).ok()) else {
            return;
        };
        let Some(remote) = self.peers.get_mut(&key) else { return };
        if !self.probe_budget.allow(1, now) {
            return;
        }
        let previous = remote.peer.replay.epoch();
        let message = remote.peer.probes.open(s4, &call.sealed, &mut remote.peer.replay, now);
        let Ok(Some(message)) = message else {
            self.bind.probes_bad += 1;
            return;
        };
        self.bind.probes_in += 1;
        remote.notice_restart(previous, now);
        if let Kind::Call(offer) = message.kind {
            self.called(key, Via::Panel, 0, offer);
        }
    }

    pub(super) fn punch_input(&mut self, addr: SocketAddr, b: &[u8], tun: &tokio::sync::mpsc::Sender<Vec<u8>>) {
        let s4 = self.config.s4();
        let known = self.accepted.get(&addr).copied();
        let now = monotonic();
        // Only a confirmed endpoint owns the address. A separate incoming
        // association must not prevent another peer from proving ownership.
        if (s4 + 80..=s4 + 176).contains(&b.len()) && (b.len() - s4).is_multiple_of(16) {
            let matched = self.peers.iter_mut().find_map(|(&key, remote)| {
                let attempt = remote.discovery.attempt.as_ref()?;
                if known == Some(key)
                    || attempt.expired(now)
                    || !(attempt.matches(addr, now) || attempt.view.permits_source(addr, &self.network))
                    || !self.probe_budget.allow(1, now)
                {
                    return None;
                }
                remote
                    .peer
                    .probes
                    .open(s4, b, &mut remote.peer.replay, now)
                    .transpose()
                    .map(|m| (key, m))
            });
            if let Some((key, result)) = matched {
                if let Ok(m) = result {
                    self.bind.probes_in += 1;
                    self.message(key, Path::Direct(addr), 0, m);
                } else {
                    self.bind.probes_bad += 1;
                }
                return;
            }
        }
        if let Some(key) = known {
            self.input(key, Path::Direct(addr), 0, b, tun);
        } else {
            self.bind.unknown_src += 1;
        }
    }

    pub(super) fn message(&mut self, key: Key, path: Path, lane: u8, mut m: Message) {
        let now = monotonic();
        let s4 = self.config.s4();
        let active = if matches!(m.kind, Kind::Call(_))
            || matches!(path, Path::Direct(a) if self.accepted.get(&a) == Some(&key) && !self.direct.contains_key(&a))
        {
            self.active_attempts()
        } else {
            0
        };
        let p = self.peers.get_mut(&key).unwrap();
        let discovery = &mut p.discovery;
        match m.kind {
            Kind::Pong { punch, .. } => {
                if m.path != path.id() {
                    return;
                }
                if let Path::Direct(addr) = path
                    && punch
                {
                    let Some(a) = &mut discovery.attempt else {
                        return;
                    };
                    if !a.matches(addr, now) || self.direct.get(&addr).is_some_and(|ep| ep.owner != key) {
                        return;
                    }
                    let Some((first, second)) = a.answered(addr, &m, now) else {
                        return;
                    };
                    self.direct.retain(|other, ep| {
                        if ep.owner == key && *other != addr {
                            p.peer.paths.disable(Path::Direct(*other));
                            return false;
                        }
                        true
                    });
                    p.peer.paths.open_direct(addr, first, second, now);
                    let source = self.reply_from.filter(|(from, _)| *from == addr).map(|(_, src)| src);
                    self.direct.insert(addr, Endpoint { owner: key, source });
                    self.accepted.remove(&addr);
                    discovery.cancel();
                    discovery.opened = Some(now);
                    discovery.forget_at = None;
                    discovery.reason = None;
                    discovery.next_call = None;
                    if p.peer.paths.select(now) == Some(path) {
                        let waiting = p.release(now);
                        self.udp.extend(waiting.into_iter().map(|b| (addr, b)));
                    }
                } else if !punch
                    && p.peer
                        .paths
                        .ack_echo(path, m.seq, self.started, m.sent_ns, m.hold_us, now)
                {
                    p.peer.paths.peer_report(m.silence_ms, now);
                }
                return;
            }
            Kind::Ping { attempt } => {
                // Relay path numbers are local to each signed map. Echo
                // the sender's number on this same authenticated lane.
                if matches!(path, Path::Direct(_)) && m.path != path.id()
                    || matches!(path, Path::Relay(_)) && attempt.is_some()
                {
                    return;
                }
                let seen = match path {
                    Path::Direct(addr) if attempt.is_some() => Some(addr),
                    _ => None,
                };
                let mut proven = true;
                if let Path::Direct(addr) = path {
                    proven = self.direct.get(&addr).is_some_and(|ep| ep.owner == key);
                    let known = self.accepted.get(&addr) == Some(&key);
                    let nominated = discovery.attempt.as_ref().is_some_and(|a| {
                        attempt == Some(a.local)
                            && !a.expired(now)
                            && (a.matches(addr, now) || a.view.permits_source(addr, &self.network))
                    });
                    if !proven && !known {
                        if !nominated
                            || self.direct.contains_key(&addr)
                            || self.accepted.values().filter(|&&owner| owner == key).count() >= MAX_ACCEPTED
                        {
                            return;
                        }
                        // This only authorizes authentication of incoming
                        // packets and replies to probes. Application data
                        // continues to use the proven route.
                        self.accepted.insert(addr, key);
                        discovery.forget_at.get_or_insert(now + KEEP);
                    }
                    if p.peer.paths.sleeping() {
                        discovery.forget_at = Some(now + KEEP);
                    } else if attempt.is_none()
                        && known
                        && !proven
                        && p.peer.paths.learned().is_none()
                        && !discovery.active()
                        && active < MAX_ACTIVE
                        && discovery.failures <= 2
                        && p.peer.may_disclose_address(now)
                    {
                        discovery.attempt = Some(Attempt::resume(addr, now));
                    }
                    if nominated
                        && let Some(punch) = &mut discovery.attempt
                        && punch.heard(addr)
                    {
                        let mut challenge = punch.challenge(addr, false, self.started, now);
                        challenge.silence_ms = rx_age_ms(&p.peer, now);
                        if let Ok(frame) = p.peer.probes.seal(s4, &challenge) {
                            self.udp.push((addr, frame))
                        }
                    }
                }
                if !discovery.allow_reply() {
                    return;
                }
                p.peer.paths.peer_report(m.silence_ms, now);
                if proven && m.silence_ms != u32::MAX {
                    p.peer.session_hint(path, now);
                }
                m.kind = Kind::Pong {
                    punch: attempt.is_some(),
                    seen,
                };
                m.hold_us = 0;
                m.silence_ms = rx_age_ms(&p.peer, now);
            }
            Kind::Call(offer) => {
                if let Path::Relay(id) = path {
                    self.called(key, Via::Relay(id), lane, offer);
                }
                return;
            }
        }
        if let Ok(b) = p.peer.probes.seal(s4, &m) {
            self.send(key, path, lane, b);
        }
    }

    fn called(&mut self, key: Key, via: Via, lane: u8, mut offer: Offer) {
        let now = monotonic();
        let s4 = self.config.s4();
        let active = self.active_attempts();
        let p = self.peers.get_mut(&key).unwrap();
        let discovery = &mut p.discovery;
        if unix().as_secs().abs_diff(u64::from(offer.at)) > 120 || !p.peer.may_disclose_address(now) {
            return;
        }
        // Apply the same restriction to every target, including predicted
        // ports and spacer packets built from the peer's observation.
        offer.addresses.retain(|(_, addr)| self.network.allows(addr.ip()));
        let lower = public_key_less(&self.map.this.key, key);
        if offer.answers != 0 {
            let Some(a) = &mut discovery.attempt else {
                return;
            };
            // The peer may choose a different authenticated relay.
            if a.local != offer.answers || a.answer != 0 || a.expired(now) {
                return;
            }
            a.begin(&offer, &self.network, lower, now);
            return;
        }
        // The same CALL can arrive in several independently sealed
        // frames, even after a direct path was confirmed. Only the
        // original active attempt can repeat an answer to that ID.
        let m = if discovery.last_call.is_some_and(|(id, _)| id == offer.attempt) {
            let Some(a) = discovery.attempt.as_mut() else {
                return;
            };
            if a.answer != offer.attempt || a.replies >= 8 || a.expired(now) {
                return;
            }
            a.replies += 1;
            a.view.call(via.number(), a.local, a.answer, &self.network)
        } else {
            if discovery.recent_call(now)
                || (discovery.failures >= 2
                    && discovery.next_call.is_some_and(|t| now < t)
                    && !(discovery.apart && View::accepts_inbound(&offer)))
            {
                return;
            }
            if let Some(a) = discovery.attempt.as_mut() {
                if a.answer != 0 || a.expired(now) {
                    return;
                }
                if lower {
                    // Retain the local call briefly, but answer the
                    // crossed offer if our own answer never arrives.
                    discovery.last_call = Some((offer.attempt, now));
                    a.crossed = Some((now, via, offer));
                    return;
                }
            } else {
                if p.peer.paths.direct_up() && p.peer.paths.learned().is_some() {
                    p.peer.paths.peer_lost(now);
                    discovery.lost(now);
                }
                if !discovery.active() && (active >= MAX_ACTIVE || !discovery.may_attempt(now)) {
                    return;
                }
                // The peer waits for an answer, so do not wait for a Relay.
                let blind = (via == Via::Panel).then_some(BLIND);
                let Some(relay) = observer(&p.peer.paths, &self.lanes, &self.watches, now).or(blind) else {
                    return;
                };
                p.peer.paths.called(now);
                discovery.next_call = None;
                discovery.last_call = Some((offer.attempt, now));
                discovery.apart = false;
                discovery.waiting = Some((now, via, offer));
                discovery.looking.get_or_insert(relay);
                return;
            }
            discovery.last_call = Some((offer.attempt, now));
            discovery.apart = false;
            let attempt = discovery.attempt.as_mut().unwrap();
            attempt.begin(&offer, &self.network, lower, now + attempt.view.turn_delay(&offer));
            attempt.replies = 1;
            attempt
                .view
                .call(via.number(), attempt.local, attempt.answer, &self.network)
        };
        if let Ok(b) = p.peer.probes.seal(s4, &m) {
            self.send_call(key, via, lane, b);
        }
    }
}
/// The Relay that is most likely to know the peer. Without one the panel, for
/// which every CALL is a request and which learns who calls whom.
fn carrier(paths: &Paths, lanes: &HashMap<u8, Lane>, panel: bool, now: Instant) -> Option<Via> {
    paths
        .best_relay(now, |id| lanes.contains_key(&id))
        .filter(|&id| !panel || !paths.gone(id))
        .map(Via::Relay)
        .or(panel.then_some(Via::Panel))
}

/// The relay to ask for our address: one that sees UDP, if the peer has any.
fn observer(paths: &Paths, lanes: &HashMap<u8, Lane>, watches: &HashMap<u8, Watch>, now: Instant) -> Option<u8> {
    let sees = |id: &u8| watches.get(id).is_some_and(Watch::sees_udp);
    paths
        .best_relay(now, |id| lanes.contains_key(&id) && sees(&id))
        .or_else(|| paths.best_relay(now, |id| lanes.contains_key(&id)))
}

fn public_key_less(own: &str, other: Key) -> bool {
    super::key(own).is_ok_and(|k| k < other)
}

fn rx_age_ms(peer: &abyss_mesh::Peer, now: Instant) -> u32 {
    peer.rx_age(now)
        .map_or(u32::MAX, |d| d.as_millis().min(u128::from(u32::MAX - 1)) as u32)
}
