//! Probe delivery alone cannot prove that AWG handshakes or full-sized
//! packets pass. Compare local byte counters with fresh, authenticated
//! receive-age reports. A quiet tunnel is never by itself a failure.
use super::{Duration, Instant, Metric, Path, Paths, probing::State};
const SILENCE: Duration = Duration::from_secs(25);
const FRESH: Duration = Duration::from_secs(5);
const BLOCK_MAX: Duration = Duration::from_secs(600);

#[derive(Default)]
pub(super) struct Health {
    init: Option<Instant>,
    attempts: u8,
    tx: Option<usize>,
    poll: Option<Instant>,
    last_tx: Option<Instant>,
    missing: u8,
    missing_at: Option<Instant>,
    from: Option<Instant>,
    report: Option<(Instant, u32)>,
}

#[derive(Default)]
pub(super) struct Penalty {
    promoted: Option<Instant>,
    up: Option<Instant>,
    last_failure: Option<Instant>,
    min_up: Duration,
    spared: u8,
    block: Option<(Instant, &'static str)>,
    previous: Duration,
    last_block: Option<Instant>,
}

impl Penalty {
    pub(super) fn promote(&mut self, now: Instant) {
        self.promoted = Some(now);
    }
    pub(super) fn recover(&mut self, now: Instant) {
        self.up.get_or_insert(now);
    }
    pub(super) fn fail(&mut self, now: Instant, learned: bool) {
        self.up = None;
        if !self
            .promoted
            .take()
            .is_some_and(|t| now.saturating_duration_since(t) <= Duration::from_secs(60))
        {
            return;
        }
        self.last_failure = Some(now);
        if learned && self.min_up.is_zero() && self.spared < 2 {
            self.spared += 1;
            return;
        }
        self.min_up = (self.min_up * 2).clamp(Duration::from_secs(10), Duration::from_secs(300));
    }
    pub(super) fn needs_stability(&self) -> bool {
        !self.min_up.is_zero()
    }
    pub(super) fn settled(&self, now: Instant) -> bool {
        self.min_up.is_zero() || self.up.is_some_and(|t| now.saturating_duration_since(t) >= self.min_up)
    }
    pub(super) fn block_reason(&self, now: Instant) -> Option<&'static str> {
        self.block.filter(|(until, _)| *until > now).map(|(_, reason)| reason)
    }
    pub(super) fn blocked(&self, now: Instant) -> bool {
        self.block.is_some_and(|(t, _)| t > now)
    }
    pub(super) fn maintain(&mut self, now: Instant) {
        if self
            .last_failure
            .is_some_and(|t| now.saturating_duration_since(t) >= Duration::from_secs(300))
        {
            self.min_up /= 2;
            self.last_failure = Some(now);
            if self.min_up < Duration::from_secs(10) {
                self.min_up = Duration::ZERO;
                self.spared = 0;
                self.last_failure = None;
            }
        }
        if !self.blocked(now) {
            self.block = None;
        }
        if self
            .last_block
            .is_some_and(|t| now.saturating_duration_since(t) >= BLOCK_MAX)
        {
            self.previous = Duration::ZERO;
            self.last_block = None;
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub struct PathInfo {
    pub id: u8,
    pub cost: Duration,
    pub last_pong: Option<Duration>,
    pub up: Option<Duration>,
    pub down_reason: Option<&'static str>,
    pub probes_sent: u64,
    pub probes_lost: u64,
    pub tx_packets: u64,
    pub rx_packets: u64,
    pub state: &'static str,
    pub delay: Duration,
    pub variance: Duration,
    pub loss: f64,
    pub min_up: Duration,
    pub blocked: Option<(Duration, &'static str)>,
    pub selectable: bool,
}
impl Metric {
    fn describe(&self, path: Path, now: Instant, waived: bool, active: bool) -> PathInfo {
        let blocked = self
            .penalty
            .block
            .filter(|(t, _)| *t > now)
            .map(|(t, reason)| (t.duration_since(now), reason));
        PathInfo {
            id: path.id(),
            cost: self.cost(path).unwrap_or_default(),
            last_pong: self.last_ok.map(|at| now.saturating_duration_since(at)),
            up: self
                .penalty
                .up
                .filter(|_| self.working())
                .map(|at| now.saturating_duration_since(at)),
            down_reason: self.down_reason,
            probes_sent: self.probes_sent,
            probes_lost: self.probes_lost,
            tx_packets: self.tx_packets,
            rx_packets: self.rx_packets,
            blocked,
            state: match self.state {
                State::Unknown => "unknown",
                State::Up => "up",
                State::Suspect => "suspect",
                State::Down => "down",
            },
            delay: self.delay(),
            variance: self.variance(),
            loss: self.loss(),
            min_up: self.penalty.min_up,
            selectable: self.usable(now, active) && (waived || self.penalty.settled(now)),
        }
    }
}

impl Paths {
    pub fn describe(&self, now: Instant) -> Vec<PathInfo> {
        self.metrics
            .iter()
            .map(|(&p, m)| m.describe(p, now, self.startup(now), self.selected == Some(p)))
            .collect()
    }
    pub fn peer_age(&self, now: Instant) -> Option<Duration> {
        let (at, age) = self.health.report?;
        (age != u32::MAX).then(|| Duration::from_millis(u64::from(age)) + now.saturating_duration_since(at))
    }
    pub fn peer_report(&mut self, age_ms: u32, now: Instant) {
        self.health.report = Some((now, age_ms));
        if let Some(age) = self.peer_age(now)
            && self
                .health
                .from
                .is_some_and(|from| age <= now.saturating_duration_since(from))
        {
            self.health.missing = 0;
        }
    }
    pub fn initiation(&mut self, path: Path, now: Instant) {
        if self.selected != Some(path) {
            return;
        }
        self.health.init.get_or_insert(now);
        self.health.attempts = self.health.attempts.saturating_add(1);
    }
    pub fn poll_due(&self, now: Instant) -> bool {
        self.health
            .poll
            .is_none_or(|t| now.saturating_duration_since(t) >= Duration::from_secs(1))
    }
    pub fn observe_wg(&mut self, now: Instant, sent: usize, last_handshake: Option<Duration>) {
        let age = self.peer_age(now);
        let h = &mut self.health;
        let previous = h.poll.replace(now);
        if h.tx.replace(sent).is_some_and(|old| sent > old) {
            if h.missing == 0 {
                h.from = previous;
                h.missing_at = Some(now);
            }
            h.last_tx = Some(now);
            h.missing = h.missing.saturating_add(1);
        } else if h.last_tx.is_some_and(|t| now.saturating_duration_since(t) >= SILENCE) {
            h.missing = 0;
        }
        let Some(path) = self.selected else { return };
        let Some(m) = self.metrics.get_mut(&path) else { return };
        if let (Some(init), Some(delay)) = (h.init, last_handshake)
            && delay <= now.saturating_duration_since(init)
        {
            h.init = None;
            h.attempts = 0;
            m.penalty.previous = Duration::ZERO;
        }
        if m.penalty.blocked(now) || !m.working() {
            return;
        }
        let reason = if h.attempts >= 2
            && h.init
                .is_some_and(|t| now.saturating_duration_since(t) >= Duration::from_secs(9))
        {
            "hs-fail"
        } else if self.since.is_some_and(|t| now.saturating_duration_since(t) >= SILENCE)
            && h.report.is_some_and(|(t, _)| now.saturating_duration_since(t) <= FRESH)
            && age.is_none_or(|d| d >= SILENCE)
            && h.missing >= 3
            && h.missing_at.is_some_and(|t| now.saturating_duration_since(t) >= FRESH)
        {
            "data-blocked"
        } else {
            return;
        };
        let p = &mut m.penalty;
        p.previous = (p.previous * 2).clamp(Duration::from_secs(60), BLOCK_MAX);
        p.last_block = Some(now);
        p.block = Some((now + p.previous, reason));
        p.fail(now, false);
        self.event(now, path, "blocked", reason);
        self.select(now);
    }
}
