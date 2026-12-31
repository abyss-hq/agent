use super::{Duration, Event, Instant, Metric, Path, Paths, Selection, probing::State};

const STARTUP: Duration = Duration::from_secs(10);
const INITIAL: Duration = Duration::from_millis(1500);
const HOLD: Duration = Duration::from_secs(5);
const DWELL: Duration = Duration::from_secs(10);
const STALE: Duration = Duration::from_secs(1);
const NO_COST: Duration = Duration::from_nanos(i64::MAX as u64 / 4);

impl Metric {
    fn score(&self, p: Path) -> Duration {
        self.cost(p).unwrap_or(NO_COST)
    }
}

impl Paths {
    pub fn selected(&self, now: Instant) -> Option<Selection> {
        let path = self.selected?;
        let m = self.metrics.get(&path)?;
        Some(Selection {
            path,
            age: now.saturating_duration_since(self.since?),
            rtt: m.delay(),
            degraded: self.degraded || m.closed || m.penalty.blocked(now),
        })
    }
    pub(super) fn startup(&self, now: Instant) -> bool {
        self.started
            .is_none_or(|at| now.saturating_duration_since(at) < STARTUP)
    }
    /// Only the original lane of a PING can acknowledge it. A CALL can
    /// travel over any authenticated lane, ranked for this particular peer.
    pub fn best_relay(&self, now: Instant, available: impl Fn(u8) -> bool) -> Option<u8> {
        self.metrics
            .iter()
            .filter_map(|(&p, m)| {
                let Path::Relay(id) = p else { return None };
                (!m.closed && available(id)).then(|| {
                    (
                        !m.usable(now, self.selected == Some(p)),
                        m.down_reason == Some("peer-gone"),
                        m.score(p),
                        id,
                    )
                })
            })
            .min()
            .map(|(_, _, _, id)| id)
    }
    /// An alternate registration can take a pending handshake before it
    /// has answered a probe. Never bypass a WireGuard block or displace a
    /// working direct route to do so.
    pub fn handshake_relay(&mut self, now: Instant, available: impl Fn(u8) -> bool) -> Option<u8> {
        let id = self.best_relay(now, |id| {
            available(id) && !self.metrics[&Path::Relay(id)].penalty.blocked(now)
        })?;
        if self.selected != Some(Path::Relay(id)) && self.selected.is_none_or(|p| !self.metrics[&p].usable(now, true)) {
            self.switch(Path::Relay(id), now, "handshake", None);
        }
        Some(id)
    }
    fn cheapest(&self, now: Instant, waived: bool) -> Option<Path> {
        self.metrics
            .iter()
            .filter(|&(&p, m)| m.usable(now, self.selected == Some(p)) && (waived || m.penalty.settled(now)))
            .min_by_key(|&(&p, m)| m.score(p))
            .map(|(&p, _)| p)
    }
    fn standby(&self, since: Instant, now: Instant) -> Option<Path> {
        self.metrics
            .iter()
            .filter(|(_, m)| m.usable(now, false))
            .min_by_key(|&(&p, m)| (m.last_ok.is_none_or(|t| t < since), !m.penalty.settled(now), m.score(p)))
            .map(|(&p, _)| p)
    }
    pub(super) fn take_direct(&mut self, path: Path, now: Instant) {
        // A freshly validated address has just answered twice. A cheaper
        // route can take over at once unless it has a stability penalty.
        if self.initialized
            && !self.degraded
            && !self.metrics[&path].penalty.needs_stability()
            && self.metrics[&path].usable(now, false)
            && let Some(old) = self.selected
            && old != path
            && self.better(old, path)
        {
            self.switch(path, now, "better", None);
        } else {
            self.select(now);
        }
    }
    fn better(&self, old: Path, new: Path) -> bool {
        let current = self.metrics[&old].score(old);
        let margin = if matches!((old, new), (Path::Relay(_), Path::Direct(_))) {
            Duration::ZERO
        } else {
            Duration::from_millis(20).max(current * 15 / 100)
        };
        self.metrics[&new].score(new) + margin < current
    }
    pub(super) fn switch(&mut self, path: Path, now: Instant, reason: &'static str, detect: Option<Duration>) {
        self.failing = None;
        self.challenger = None;
        let from = self.last_id.replace(path.id()).filter(|&id| id != path.id());
        if from.is_some() {
            self.switches += 1
        }
        if self.selected != Some(path) {
            self.since = Some(now);
            self.health = Default::default();
        }
        self.selected = Some(path);
        self.metrics.get_mut(&path).unwrap().penalty.promote(now);
        self.push(Event {
            at: now,
            id: path.id(),
            kind: "switch",
            reason,
            from,
            to: Some(path.id()),
            detect,
        });
    }
    fn failover(&mut self, old: Path, now: Instant) {
        let m = &self.metrics[&old];
        let (since, detected) = *self.failing.get_or_insert((m.suspect.unwrap_or(now), now));
        let Some(next) = self.standby(since, now) else {
            self.failing = None;
            self.challenger = None;
            self.degraded = true;
            self.event(now, old, "degraded", "all-down");
            return;
        };
        if self.metrics[&next].last_ok.is_none_or(|at| at < since) && now.saturating_duration_since(detected) < STALE {
            return;
        }
        let reason = if let Some(reason) = m.penalty.block_reason(now) {
            reason
        } else if m.closed {
            "lane-down"
        } else if m.down_reason == Some("peer-gone") {
            "peer-gone"
        } else {
            "failover"
        };
        self.switch(next, now, reason, m.last_ok.map(|t| now.saturating_duration_since(t)));
    }
    fn improve(&mut self, old: Path, now: Instant) {
        self.failing = None;
        let waived = self.startup(now);
        let Some(p) = self.cheapest(now, waived).filter(|&p| p != old && self.better(old, p)) else {
            self.challenger = None;
            return;
        };
        let since = match self.challenger {
            Some((previous, at)) if previous == p => at,
            _ => {
                self.challenger = Some((p, now));
                now
            }
        };
        if waived
            || now.saturating_duration_since(since) >= HOLD
                && self.since.is_some_and(|at| now.saturating_duration_since(at) >= DWELL)
        {
            self.switch(p, now, "better", None);
        }
    }
    fn choose(&mut self, now: Instant) {
        let started = *self.started.get_or_insert(now);
        if self.selected.is_none() {
            // While probes are in flight there is still a provisional
            // route for application traffic and for a fresh handshake.
            let first = self
                .cheapest(now, true)
                .or_else(|| self.best_relay(now, |_| true).map(Path::Relay))
                .or_else(|| {
                    self.metrics
                        .iter()
                        .find(|(_, m)| m.explicit && !m.closed)
                        .map(|(&p, _)| p)
                });
            if let Some(p) = first {
                if self.last_id.is_some() {
                    self.switch(p, now, "reconfig", None);
                } else {
                    self.selected = Some(p);
                    self.since = Some(now);
                    self.last_id = Some(p.id());
                    self.metrics.get_mut(&p).unwrap().penalty.promote(now);
                }
            }
        }
        let Some(current) = self.selected else { return };
        if self.asleep {
            if self.metrics[&current].closed
                && let Some(id) = self.best_relay(now, |_| true)
            {
                self.switch(Path::Relay(id), now, "lane-down", None);
            }
            return;
        }
        if !self.initialized {
            if let Some(p) = self.cheapest(now, true)
                && (now.saturating_duration_since(started) >= INITIAL
                    || matches!(p, Path::Direct(_)) && !self.metrics[&p].explicit)
            {
                self.initialized = true;
                self.switch(p, now, "initial", None);
            } else if self.metrics[&current].state == State::Down
                && let Some(id) = self.best_relay(now, |_| true)
                && current != Path::Relay(id)
            {
                self.switch(Path::Relay(id), now, "failover", None);
            }
        } else if self.degraded {
            if let Some(mut next) = self.cheapest(now, true) {
                if self.metrics[&current].usable(now, true) {
                    next = current
                }
                self.degraded = false;
                self.started = Some(now);
                if current != next {
                    self.switch(next, now, "recovered", None)
                } else {
                    self.since = Some(now);
                    self.health = Default::default();
                }
                self.event(now, next, "recovered", "recovered");
            }
        } else if !self.metrics[&current].usable(now, true) {
            self.failover(current, now);
        } else {
            self.improve(current, now);
        }
    }
    pub fn select(&mut self, now: Instant) -> Option<Path> {
        self.choose(now);
        self.selected.filter(|p| {
            let m = &self.metrics[p];
            !m.closed && !m.penalty.blocked(now)
        })
    }
}
