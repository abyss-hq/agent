//! Candidate discovery and socket ownership are separate phases. Neither a
//! PING nor a single PONG authorizes payload traffic to a new address.
use super::{BLIND, Duration, Instant, Message, SocketAddr, Target, Via, View};
use crate::network::Local;
use abyss_wire::probe::{Kind, Offer};
use gcra::{GcraState, RateLimit};
use rand::{Rng, TryRngCore, rngs::OsRng};

const CALL_END: Duration = Duration::from_secs(4);
const PUNCH_END: Duration = Duration::from_millis(3700);
const ROUNDS: [u64; 7] = [0, 100, 200, 400, 800, 1600, 3200];
const COLLECT: Duration = Duration::from_millis(100);
const RETRY: Duration = Duration::from_millis(200);

struct Challenge {
    addr: SocketAddr,
    seq: u32,
    stamp: i64,
    sent: Instant,
    confirmation: bool,
}

#[derive(Clone, Copy)]
struct Candidate {
    addr: SocketAddr,
    rtt: Duration,
}

pub(super) struct Attempt {
    pub relay: u8,
    pub local: u64,
    pub answer: u64,
    pub view: View,
    targets: Vec<Target>,
    pub peer_closed: bool,
    pub started: Instant,
    pub round: usize,
    pub replies: u8,
    pub crossed: Option<(Instant, Via, Offer)>,
    pub step: bool,
    pub unlikely: bool,
    pub outdated: bool,
    spacers: Vec<SocketAddr>,
    heard: Vec<SocketAddr>,
    listen: bool,
    sent: Vec<Challenge>,
    left: usize,
    found: Vec<Candidate>,
    first_response: Option<Instant>,
    chosen: Option<(Candidate, Instant, u8)>,
}

impl Attempt {
    pub fn new(relay: u8, view: View, now: Instant) -> Self {
        Self {
            relay,
            local: OsRng.unwrap_err().random_range(1..=u64::MAX),
            answer: 0,
            view,
            targets: Vec::new(),
            peer_closed: false,
            started: now,
            round: 0,
            replies: 0,
            crossed: None,
            step: false,
            unlikely: false,
            outdated: false,
            spacers: Vec::new(),
            heard: Vec::new(),
            listen: false,
            sent: Vec::new(),
            left: 0,
            found: Vec::new(),
            first_response: None,
            chosen: None,
        }
    }
    /// A peer is sending ordinary PINGs to a recently authenticated source
    /// even though the last confirmation of our own attempt was lost.
    pub fn resume(addr: SocketAddr, now: Instant) -> Self {
        let mut a = Self::new(BLIND, View::default(), now);
        a.answer = 1;
        a.heard.push(addr);
        a.round = 3;
        a.left = 16;
        a
    }

    pub fn begin(&mut self, offer: &Offer, network: &Local, lower: bool, now: Instant) {
        self.answer = offer.attempt;
        self.targets = self.view.targets(offer, network, lower);
        // A peer that measured closed UDP offers its global IPv6 at most.
        self.peer_closed = self.targets.is_empty() && !offer.addresses.iter().any(|(_, a)| a.is_ipv4());
        self.spacers = self.view.spacers(offer, lower, &self.targets);
        self.listen = self.view.listens_first(network);
        self.started = now;
        self.round = 0;
        self.crossed = None;
        self.step = self.view.step(offer);
        self.unlikely = self.view.unlikely(offer, network);
    }
    pub fn expired(&self, now: Instant) -> bool {
        let deadline = if self.answer == 0 { CALL_END } else { PUNCH_END };
        self.peer_closed || now.saturating_duration_since(self.started) >= deadline
    }
    pub fn matches(&self, addr: SocketAddr, now: Instant) -> bool {
        !self.expired(now)
            && addr.port() >= 1024
            && (self.heard.contains(&addr) || self.targets.iter().any(|t| t.addr.ip() == addr.ip()))
    }
    pub fn heard(&mut self, addr: SocketAddr) -> bool {
        if self.heard.contains(&addr) || self.heard.len() >= 24 {
            return false;
        }
        self.heard.push(addr);
        self.chosen.is_none() && self.round > 0 && self.left > 0
    }
    pub fn challenge(&mut self, addr: SocketAddr, confirmation: bool, started: Instant, now: Instant) -> Message {
        self.left -= 1;
        let stamp = now.saturating_duration_since(started).as_nanos() as i64;
        let seq = rand::random();
        self.sent.push(Challenge {
            addr,
            seq,
            stamp,
            sent: now,
            confirmation,
        });
        let mut ping = Message::ping(1, seq, stamp);
        ping.kind = Kind::Ping {
            attempt: Some(self.answer),
        };
        ping
    }
    pub fn answered(&mut self, addr: SocketAddr, m: &Message, now: Instant) -> Option<(Duration, Duration)> {
        let index = self
            .sent
            .iter()
            .position(|q| q.addr == addr && q.seq == m.seq && q.stamp == m.sent_ns)?;
        let q = self.sent.swap_remove(index);
        let rtt = now
            .saturating_duration_since(q.sent)
            .saturating_sub(Duration::from_micros(u64::from(m.hold_us)));
        if q.confirmation {
            return self
                .chosen
                .filter(|(c, _, _)| c.addr == addr)
                .map(|(c, _, _)| (c.rtt, rtt));
        }
        if let Some(c) = self.found.iter_mut().find(|c| c.addr == addr) {
            c.rtt = c.rtt.min(rtt);
        } else {
            self.first_response.get_or_insert(now);
            self.found.push(Candidate { addr, rtt });
        }
        None
    }
    pub fn next(&mut self, budget: &mut GcraState, peer: &mut GcraState, now: Instant) -> Vec<(SocketAddr, bool)> {
        if self.peer_closed || now < self.started {
            return vec![];
        }
        // Reserve the whole burst. Spacing probes while NAT allocates
        // sequential ports leaves both participants using stale predictions.
        if self.round == 0 {
            let cost = (3 * self.targets.len() + self.spacers.len() + 16).min(88);
            let mut credit = *peer;
            if credit.check_and_modify_at(&super::peer_limit(), now, 1).is_err()
                || budget
                    .check_and_modify_at(&RateLimit::new(100, Duration::from_millis(500)), now, cost as u32)
                    .is_err()
            {
                return vec![];
            }
            *peer = credit;
            self.started = now;
            self.left = cost;
        }
        if self.left == 0 {
            return vec![];
        }
        if let Some((c, at, asked)) = self.chosen {
            if now.saturating_duration_since(at) < RETRY.max(2 * c.rtt) {
                return vec![];
            }
            if asked < 3 {
                self.chosen = Some((c, now, asked + 1));
                return vec![(c.addr, true)];
            }
            self.chosen = None;
            self.found.retain(|candidate| candidate.addr != c.addr);
            if self.found.is_empty() {
                self.first_response = None;
            }
        }
        if let Some(t) = self.first_response {
            if now.saturating_duration_since(t) < COLLECT {
                return vec![];
            }
            let best = self
                .found
                .iter()
                .min_by_key(|c| {
                    let penalty = if c.addr.is_ipv4() {
                        Duration::from_millis(10)
                    } else {
                        Duration::ZERO
                    };
                    (c.rtt + penalty, c.addr.is_ipv4())
                })
                .unwrap();
            self.chosen = Some((*best, now, 1));
            return vec![(best.addr, true)];
        }
        if ROUNDS
            .get(self.round)
            .is_none_or(|&ms| now.saturating_duration_since(self.started) < Duration::from_millis(ms))
        {
            return vec![];
        }
        let wide = self.round < 3;
        let named = self
            .targets
            .iter()
            .filter(|t| (wide || !t.predicted) && !self.heard.contains(&t.addr))
            .map(|t| t.addr);
        let mut addresses = Vec::new();
        if wide {
            // A random-port router with an explicit lease must receive the
            // first packet through the mapped port. Sending first creates
            // another translation and directs replies to its random port.
            if !self.listen {
                addresses.extend(named)
            }
            addresses.extend_from_slice(&self.heard);
        } else {
            addresses.extend(self.heard.iter().copied().chain(named).take(4));
        }
        if self.round == 0 {
            addresses.extend_from_slice(&self.spacers)
        }
        self.round += 1;
        addresses
            .into_iter()
            .take(self.left)
            .map(|addr| (addr, false))
            .collect()
    }
}
