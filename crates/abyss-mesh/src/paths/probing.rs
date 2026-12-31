//! Probe deadlines are fixed at send time. A late answer improves the RTT
//! estimates but cannot undo a loss or bring back a failed route.
use super::{Duration, Instant, Path, Paths, VecDeque, health::Penalty};

const KEEP_LATE: Duration = Duration::from_secs(5);
const PENDING: usize = 32;
const WINDOW: u32 = 20;

struct Pending {
    seq: u32,
    sent: Instant,
    deadline: Instant,
    lost: bool,
}

#[derive(Default, Clone, Copy)]
struct Estimate {
    delay: Duration,
    variance: Duration,
    high: bool,
}
impl Estimate {
    fn update(&mut self, mut sample: Duration, guard_spikes: bool) {
        let limit = 2 * self.delay;
        let high = !limit.is_zero() && sample > limit;
        if guard_spikes && high && !self.high {
            sample = limit
        }
        self.high = high;
        self.variance = (self.variance * 3 + self.delay.abs_diff(sample)) / 4;
        self.delay = (self.delay * 7 + sample) / 8;
    }
}

#[derive(Default, Clone, Copy, PartialEq, Eq)]
pub(super) enum State {
    #[default]
    Unknown,
    Up,
    Suspect,
    Down,
}
#[derive(Default)]
pub(super) struct Metric {
    pub probes_sent: u64,
    pub probes_lost: u64,
    pub tx_packets: u64,
    pub rx_packets: u64,
    pub explicit: bool,
    pub closed: bool,
    pub state: State,
    pub penalty: Penalty,
    pub last_ok: Option<Instant>,
    pub down_reason: Option<&'static str>,
    pub suspect: Option<Instant>,
    down_since: Option<Instant>,
    pending: VecDeque<Pending>,
    sent: Option<Instant>,
    seq: u32,
    highest_ack: u32,
    jitter: u32,
    unanswered: u32,
    losses: u32,
    successes: u32,
    history: u32,
    samples: u32,
    gap: Option<(u32, u32)>,
    raw: Option<Estimate>,
    route: Estimate,
}
impl Metric {
    pub fn working(&self) -> bool {
        matches!(self.state, State::Up | State::Suspect)
    }
    pub fn usable(&self, now: Instant, active: bool) -> bool {
        !self.closed
            && !self.penalty.blocked(now)
            && (self.state == State::Up || active && self.state == State::Suspect)
    }
    pub fn delay(&self) -> Duration {
        self.raw.unwrap_or_default().delay
    }
    pub fn variance(&self) -> Duration {
        self.raw.unwrap_or_default().variance
    }
    pub fn loss(&self) -> f64 {
        f64::from(self.history.count_ones()) / f64::from(self.samples.max(1))
    }
    pub fn cost(&self, path: Path) -> Option<Duration> {
        self.raw?;
        let bias = if matches!(path, Path::Relay(_)) { 20 } else { 0 };
        Some(
            self.route.delay
                + 2 * self.route.variance
                + Duration::from_millis(bias)
                + Duration::from_millis(500) * self.history.count_ones() / self.samples.max(1),
        )
    }
    pub fn rest(&mut self) {
        self.pending.clear();
        self.sent = None;
        self.losses = 0;
        self.successes = 0;
        self.unanswered = 0;
        self.suspect = None;
        if self.state == State::Suspect {
            self.state = State::Up
        }
    }
    pub fn wake(&mut self) {
        self.rest();
        if !self.closed && self.state == State::Down {
            self.state = State::Unknown;
            self.down_reason = None;
        }
    }
    fn timeout(&self) -> Duration {
        self.raw.map_or(Duration::from_secs(2), |r| {
            (2 * r.delay + 4 * r.variance).clamp(Duration::from_millis(300), Duration::from_millis(2500))
        })
    }
    fn sample(&mut self, lost: bool) {
        self.history = ((self.history << 1) | u32::from(lost)) & ((1 << WINDOW) - 1);
        self.samples = (self.samples + 1).min(WINDOW);
    }
    fn clear_loss(&mut self) {
        self.history = 0;
        self.samples = 0;
        self.gap = None;
    }
    pub fn down(&mut self, now: Instant, path: Path, reason: &'static str) -> bool {
        if self.state == State::Down {
            if reason != "probe-timeout" {
                self.down_reason = Some(reason)
            }
            return false;
        }
        let announce = self.working();
        self.state = State::Down;
        self.down_reason = Some(reason);
        self.down_since = Some(now);
        self.successes = 0;
        if reason != "asleep" {
            self.penalty
                .fail(now, matches!(path, Path::Direct(_)) && !self.explicit)
        }
        announce
    }
    fn up(&mut self, now: Instant) {
        if self
            .down_since
            .is_some_and(|at| now.saturating_duration_since(at) >= Duration::from_secs(40))
        {
            self.clear_loss();
        }
        self.state = State::Up;
        self.down_since = None;
        self.down_reason = None;
        self.suspect = None;
        self.penalty.recover(now);
    }
    fn lost(&mut self, path: Path, seq: u32, now: Instant, active: bool) -> bool {
        self.probes_lost += 1;
        if self.working() {
            self.sample(true);
            if self.history.count_ones() == 1 {
                self.gap = Some((seq, seq))
            }
            if let Some((first, last)) = &mut self.gap {
                *first = (*first).min(seq);
                *last = (*last).max(seq);
            }
        }
        self.losses = self.losses.saturating_add(1);
        self.successes = 0;
        if active && self.state == State::Up {
            self.state = State::Suspect;
            self.suspect = Some(now);
        }
        // Only the first three losses affect the route cost, even if a
        // single timer tick expires more probes during an outage.
        self.losses >= 3 && self.down(now, path, "probe-timeout")
    }
    fn measure(&mut self, delay: Duration, variance: Duration) {
        self.route = Estimate {
            delay,
            variance,
            high: false,
        };
        self.raw = Some(self.route);
    }
    fn expire(&mut self, path: Path, now: Instant, active: bool) -> bool {
        self.penalty.maintain(now);
        self.pending
            .retain(|p| !p.lost || now.saturating_duration_since(p.sent) <= KEEP_LATE);
        let mut failed = false;
        for i in 0..self.pending.len() {
            let p = &mut self.pending[i];
            if !p.lost && p.deadline <= now {
                p.lost = true;
                let seq = p.seq;
                failed |= self.lost(path, seq, now, active);
            }
        }
        if self.state != State::Down
            && self.unanswered >= 3
            && self
                .last_ok
                .is_none_or(|t| now.saturating_duration_since(t) >= Duration::from_secs(4))
        {
            failed = self.down(now, path, "probe-timeout");
        }
        failed
    }
    fn interval(&self, active: bool, burst: bool, degraded: bool) -> Duration {
        let ms = if degraded {
            1000
        } else if burst && !active || self.state == State::Suspect {
            // A lost PING can make a Relay cheaper before the old route
            // actually goes down. Keep testing that suspect standby quickly
            // so a restarted peer can be rediscovered without two 2 s waits.
            250
        } else if self.state != State::Up {
            2000
        } else if active {
            1000
        } else {
            3000
        };
        Duration::from_micros(ms * u64::from(self.jitter))
    }
}
impl Paths {
    pub fn due(&mut self, now: Instant) -> Vec<Path> {
        if self.asleep {
            return vec![];
        }
        let mut failed = Vec::new();
        for (&path, m) in &mut self.metrics {
            if !m.closed && m.expire(path, now, self.selected == Some(path)) {
                failed.push(path);
            }
        }
        for path in failed {
            self.event(now, path, "path", "probe-timeout")
        }
        self.select(now);
        let burst = self.failing.is_some() || self.selected.is_some_and(|p| self.metrics[&p].state == State::Suspect);
        self.metrics
            .iter()
            .filter_map(|(&path, m)| {
                (!m.closed
                    && m.sent.is_none_or(|t| {
                        now.saturating_duration_since(t)
                            >= m.interval(self.selected == Some(path), burst, self.degraded)
                    }))
                .then_some(path)
            })
            .collect()
    }
    pub fn next_sequence(&mut self, path: Path) -> u32 {
        let m = self.metrics.entry(path).or_default();
        m.seq = m.seq.wrapping_add(1);
        m.seq
    }
    pub fn probe(&mut self, path: Path, seq: u32, now: Instant) {
        let m = self.metrics.entry(path).or_default();
        let mut failed = false;
        if m.pending.len() == PENDING
            && let Some(p) = m.pending.pop_front()
            && !p.lost
        {
            failed = m.lost(path, p.seq, now, self.selected == Some(path));
        }
        m.seq = seq;
        m.probes_sent += 1;
        m.unanswered = m.unanswered.saturating_add(1);
        m.pending.push_back(Pending {
            seq,
            sent: now,
            deadline: now + m.timeout(),
            lost: false,
        });
        m.sent = Some(now);
        m.jitter = 900 + u32::from(rand::random::<u16>()) * 201 / 65536;
        if failed {
            self.event(now, path, "path", "probe-timeout");
        }
    }
    pub fn ack_echo(&mut self, path: Path, seq: u32, base: Instant, stamp: i64, hold_us: u32, now: Instant) -> bool {
        self.answer(path, seq, Some((base, stamp)), hold_us, now)
    }
    pub fn ack(&mut self, path: Path, seq: u32, hold_us: u32, now: Instant) -> bool {
        self.answer(path, seq, None, hold_us, now)
    }
    fn answer(&mut self, path: Path, seq: u32, stamp: Option<(Instant, i64)>, hold_us: u32, now: Instant) -> bool {
        let Some(m) = self.metrics.get_mut(&path) else {
            return false;
        };
        let Some(i) = m.pending.iter().position(|p| {
            p.seq == seq
                && stamp.is_none_or(|(start, ns)| p.sent.saturating_duration_since(start).as_nanos() as i64 == ns)
        }) else {
            return false;
        };
        let p = m.pending.remove(i).unwrap();
        let elapsed = now.saturating_duration_since(p.sent);
        if elapsed > KEEP_LATE {
            return false;
        }
        let rtt = elapsed.saturating_sub(Duration::from_micros(u64::from(hold_us)));
        if let Some(raw) = &mut m.raw {
            raw.update(rtt, false);
            m.route.update(rtt, true);
        } else {
            m.measure(rtt, rtt / 2);
        }
        if p.lost {
            return false;
        }
        m.sample(false);
        m.highest_ack = m.highest_ack.max(seq);
        if !m.explicit
            && matches!(path, Path::Direct(_))
            && let Some((first, last)) = m.gap
            && m.history.count_ones() >= 2
            && last - first == m.history.count_ones() - 1
            && last < m.highest_ack
            && !m.pending.iter().any(|p| !p.lost && p.seq < m.highest_ack)
        {
            m.clear_loss();
        }
        m.losses = 0;
        m.unanswered = 0;
        m.successes = m.successes.saturating_add(1);
        m.last_ok = Some(now);
        if m.state == State::Suspect {
            m.state = State::Up;
            m.suspect = None;
        } else if !m.working() && (m.successes >= 2 || self.degraded) {
            m.up(now);
            let learned = matches!(path, Path::Direct(_)) && !m.explicit;
            self.event(now, path, "path", "up");
            if learned {
                self.take_direct(path, now);
            }
        }
        true
    }
    /// A punch required two fresh answers. Use both RTT samples for the
    /// first estimate instead of synthesizing a regular probe.
    pub fn open_direct(&mut self, addr: std::net::SocketAddr, first: Duration, second: Duration, now: Instant) {
        let path = Path::Direct(addr);
        let m = self.metrics.entry(path).or_default();
        m.rest();
        m.clear_loss();
        m.measure(first.min(second), first.abs_diff(second));
        m.last_ok = Some(now);
        m.up(now);
        self.event(now, path, "path", "up");
        self.take_direct(path, now);
    }
}
