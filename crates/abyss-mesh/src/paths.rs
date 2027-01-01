//! Health and routing state owned by one authenticated peer.
mod health;
mod probing;
mod selection;
pub use health::PathInfo;
use probing::Metric;
use std::{
    collections::{BTreeMap, VecDeque},
    net::SocketAddr,
    time::{Duration, Instant},
};

const IDLE: Duration = Duration::from_secs(60);

#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Path {
    Direct(SocketAddr),
    Relay(u8),
}
impl Path {
    pub fn id(self) -> u8 {
        match self {
            Self::Direct(_) => 1,
            Self::Relay(id) => id,
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub struct Event {
    pub at: Instant,
    pub id: u8,
    pub kind: &'static str,
    pub reason: &'static str,
    pub from: Option<u8>,
    pub to: Option<u8>,
    pub detect: Option<Duration>,
}

#[derive(Default)]
pub struct Paths {
    metrics: BTreeMap<Path, Metric>,
    health: health::Health,
    events: VecDeque<Event>,
    degraded: bool,
    initialized: bool,
    asleep: bool,
    awake_until: Option<Instant>,
    last_data: Option<Instant>,
    selected: Option<Path>,
    last_id: Option<u8>,
    switches: u64,
    since: Option<Instant>,
    started: Option<Instant>,
    challenger: Option<(Path, Instant)>,
    failing: Option<(Instant, Instant)>,
}

#[derive(Debug, Copy, Clone)]
pub struct Selection {
    pub path: Path,
    pub rtt: Duration,
    pub age: Duration,
    pub degraded: bool,
}

impl Paths {
    fn push(&mut self, event: Event) {
        if self.events.len() == 256 {
            self.events.pop_front();
        }
        self.events.push_back(event);
    }
    fn event(&mut self, at: Instant, path: Path, kind: &'static str, reason: &'static str) {
        self.push(Event {
            at,
            id: path.id(),
            kind,
            reason,
            from: None,
            to: None,
            detect: None,
        });
    }
    pub fn events(&mut self) -> impl Iterator<Item = Event> + '_ {
        self.events.drain(..)
    }
    pub fn switches(&self) -> u64 {
        self.switches
    }
    pub fn enable(&mut self, path: Path) {
        if matches!(path, Path::Direct(_)) {
            self.asleep = false
        }
        let m = self.metrics.entry(path).or_default();
        m.explicit = true;
        m.closed = false;
    }
    pub fn disable(&mut self, path: Path) {
        self.metrics.remove(&path);
        if self.selected == Some(path) {
            self.selected = None;
        }
    }
    pub fn lane_down(&mut self, id: u8, now: Instant) {
        let path = Path::Relay(id);
        let m = self.metrics.entry(path).or_default();
        m.explicit = true;
        m.closed = true;
        m.rest();
        self.down(path, now, "lane-down");
    }
    pub fn offline(&mut self, path: Path) {
        self.down(path, Instant::now(), "peer-gone");
    }
    /// The Relay is connected, but said last that the peer is not.
    pub fn gone(&self, id: u8) -> bool {
        self.metrics
            .get(&Path::Relay(id))
            .is_some_and(|m| m.down_reason == Some("peer-gone"))
    }
    pub fn peer_lost(&mut self, now: Instant) {
        if let Some(path) = self.learned() {
            self.down(path, now, "peer-lost");
            if self.selected == Some(path)
                && let Some(id) = self.best_relay(now, |_| true)
            {
                self.switch(Path::Relay(id), now, "peer-lost", None);
            }
        }
    }
    fn down(&mut self, path: Path, now: Instant, reason: &'static str) {
        let Some(m) = self.metrics.get_mut(&path) else { return };
        if m.down(now, path, reason) {
            self.event(now, path, "path", reason);
        }
    }
    pub fn candidates(&self) -> impl Iterator<Item = Path> + '_ {
        self.metrics.keys().copied()
    }
    pub fn learned(&self) -> Option<Path> {
        self.metrics
            .iter()
            .find_map(|(&p, m)| (matches!(p, Path::Direct(_)) && !m.explicit).then_some(p))
    }
    pub fn direct_up(&self) -> bool {
        self.metrics
            .iter()
            .any(|(p, m)| matches!(p, Path::Direct(_)) && !m.closed && (m.explicit || m.working()))
    }
    pub fn active(&self, path: Path, _now: Instant) -> bool {
        self.metrics
            .get(&path)
            .is_some_and(|m| !m.closed && (m.explicit || m.last_ok.is_some()))
    }
    pub(super) fn answered(&self, path: Path) -> bool {
        self.metrics.get(&path).is_some_and(|m| m.last_ok.is_some())
    }
    /// During startup a peer may be reachable on only one of several
    /// connected relays. Use the lane that just carried its traffic.
    pub(super) fn select_for_greeting(&mut self, path: Path, now: Instant) {
        if matches!(path, Path::Relay(_))
            && (self.asleep || !self.initialized)
            && self.selected != Some(path)
            && self.metrics.get(&path).is_some_and(|m| !m.closed)
        {
            self.switch(path, now, "initial", None);
        }
    }
    pub fn transmitted(&mut self, path: Path) {
        if let Some(m) = self.metrics.get_mut(&path) {
            m.tx_packets += 1;
        }
    }
    pub fn received(&mut self, path: Path) {
        if let Some(m) = self.metrics.get_mut(&path) {
            m.rx_packets += 1;
        }
    }
    pub fn sleeping(&self) -> bool {
        self.asleep
    }
    fn wake_for(&mut self, now: Instant, period: Duration) {
        self.wake(now);
        self.awake_until = Some(self.awake_until.map_or(now + period, |at| at.max(now + period)));
    }
    pub fn data(&mut self, now: Instant) {
        self.last_data = Some(now);
        self.wake_for(now, IDLE);
    }
    /// An authenticated CALL can wake us without any application traffic.
    pub fn idle_at(&self, at: Instant) -> bool {
        self.last_data.is_none_or(|t| at.saturating_duration_since(t) >= IDLE)
    }
    pub fn called(&mut self, now: Instant) {
        self.wake_for(now, Duration::from_secs(10))
    }
    pub fn suspend_if_idle(&mut self, now: Instant) -> bool {
        if !self.asleep
            && self.awake_until.is_some_and(|t| t <= now)
            && !self
                .metrics
                .iter()
                .any(|(p, m)| matches!(p, Path::Direct(_)) && m.explicit)
        {
            self.sleep(now);
            return true;
        }
        false
    }
    pub fn sleep(&mut self, now: Instant) {
        self.awake_until = None;
        self.asleep = true;
        self.degraded = false;
        self.failing = None;
        self.challenger = None;
        if let Some(path) = self.learned() {
            self.down(path, now, "asleep");
            if self.selected == Some(path)
                && let Some(id) = self.best_relay(now, |_| true)
            {
                self.switch(Path::Relay(id), now, "asleep", None);
            }
        }
        for m in self.metrics.values_mut() {
            m.rest()
        }
    }
    pub fn wake(&mut self, now: Instant) {
        if !self.asleep {
            return;
        }
        self.asleep = false;
        self.health = health::Health::default();
        for m in self.metrics.values_mut() {
            m.wake();
        }
        if !self.initialized || self.selected.is_none_or(|p| !self.metrics[&p].usable(now, true)) {
            self.initialized = false;
            self.started = Some(now);
        }
    }
}
