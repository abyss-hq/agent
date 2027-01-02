//! Hysteria's server is the QUIC sender for downloads. CUBIC cuts the
//! window even on isolated radio losses. Quinn 0.11's experimental BBR
//! can retain an inflated rate from a single burst of ACKs. Quinn also
//! paces from the window, so that error can keep a bottleneck flooded.
//!
//! Sample delivery over a round trip. Use queue growth and substantial
//! loss to drain the path, and keep probing while it has spare capacity.
use quinn::congestion::{Controller, ControllerFactory};
use quinn_proto::RttEstimator;
use std::{
    any::Any,
    sync::Arc,
    time::{Duration, Instant},
};

// Keep the in-flight limit within Quinn's per-connection send budget.
pub(super) const SEND_WINDOW: u64 = 10_000_000;

pub(super) struct Factory;

impl ControllerFactory for Factory {
    fn build(self: Arc<Self>, now: Instant, mtu: u16) -> Box<dyn Controller> {
        Box::new(Download::new(now, mtu))
    }
}

#[derive(Clone)]
pub(super) struct Download {
    mtu: u64,
    window: u64,
    startup: bool,
    recovery: Option<Instant>,
    base_rtt: Duration,
    draining: u8,
    previous_rtt: Duration,
    round: Round,
}

#[derive(Clone)]
struct Round {
    start: Instant,
    first_sent: Instant,
    last_sent: Instant,
    shortest: Duration,
    delivered: u64,
    lost: u64,
    limited: bool,
}

impl Round {
    fn new(now: Instant, sent: Instant) -> Self {
        Self {
            start: now,
            first_sent: sent,
            last_sent: sent,
            shortest: Duration::MAX,
            delivered: 0,
            lost: 0,
            limited: true,
        }
    }

    // ACK compression can make the receive interval shorter than the
    // time spent sending the same data. Use the slower of the two rates.
    fn in_flight(&self, now: Instant, base_rtt: Duration) -> u64 {
        let span = now
            .saturating_duration_since(self.start)
            .max(self.last_sent.saturating_duration_since(self.first_sent));
        (self.delivered as f64 * (base_rtt.min(span).as_secs_f64() / span.as_secs_f64())) as u64
    }
}

impl Download {
    pub(super) fn new(now: Instant, mtu: u16) -> Self {
        Self {
            mtu: mtu.into(),
            window: 10 * u64::from(mtu),
            startup: true,
            recovery: None,
            base_rtt: Duration::MAX,
            draining: 0,
            previous_rtt: Duration::MAX,
            round: Round::new(now, now),
        }
    }

    pub(super) fn ack(&mut self, now: Instant, sent: Instant, bytes: u64, limited: bool, rtt: Duration) {
        if self.recovery.is_some_and(|start| sent <= start) {
            return;
        }
        let sample = now.saturating_duration_since(sent).max(Duration::from_millis(1));
        let round = &mut self.round;
        round.shortest = round.shortest.min(sample);
        round.last_sent = round.last_sent.max(sent);
        round.delivered = round.delivered.saturating_add(bytes);
        round.limited &= limited;
        self.base_rtt = self.base_rtt.min(sample);

        let queued = rtt.saturating_sub(self.base_rtt);
        // Leave room for timer granularity and a pair of packets on slow links.
        let target = (self.base_rtt / 8)
            .clamp(Duration::from_millis(5), Duration::from_millis(12))
            .max(self.base_rtt / (self.window / (2 * self.mtu)) as u32);
        let ramp = self.startup && queued < target;
        if ramp && !limited {
            self.window = self.window.saturating_add(bytes.saturating_mul(2) / 3).min(SEND_WINDOW);
        }
        if now.saturating_duration_since(round.start) < rtt.max(Duration::from_millis(8)) {
            return;
        }

        // A handful of lost packets in a small sample gives a noisy loss ratio.
        // Never ignore a burst that consumes over a quarter of a small window.
        let tolerance = (4 * self.mtu).min(self.window / 4);
        let heavy_loss = round.lost > (round.delivered / 20).max(tolerance);
        let congested = queued > target && !round.limited && round.delivered > self.window / 3;
        // Give the queue two round trips to drain. If delay is still rising,
        // competing traffic or a longer route may have changed the baseline.
        let stalled = congested && self.draining >= 2 && round.shortest >= self.previous_rtt;
        if heavy_loss || (congested && (!stalled || round.lost > 0)) {
            self.startup = false;
            let bdp = round.in_flight(now, self.base_rtt);
            let desired = bdp.saturating_add(bdp / 16);
            if heavy_loss {
                self.window = desired.clamp(self.window / 2, self.window * 7 / 8);
            } else {
                self.window = desired.clamp(self.window * 7 / 8, self.window * 15 / 16);
            }
        } else if !ramp && !round.limited && round.delivered > self.window / 2 {
            // Add a fixed number of packets per round so an established flow
            // cannot keep its lead by growing faster than a new connection.
            // Probe more slowly near the delay target and on small windows.
            let packets = if queued < target / 2 { 12 } else { 4 };
            self.window += (packets * self.mtu).min(self.window / 4);
        }
        if stalled && !heavy_loss {
            self.base_rtt = round.shortest;
        }
        self.draining = if congested && !heavy_loss && !stalled {
            self.draining.saturating_add(1)
        } else {
            0
        };
        self.previous_rtt = round.shortest;
        self.window = self.window.clamp(4 * self.mtu, SEND_WINDOW);
        *round = Round::new(now, round.last_sent);
    }
}

impl Controller for Download {
    fn on_ack(&mut self, now: Instant, sent: Instant, bytes: u64, limited: bool, rtt: &RttEstimator) {
        self.ack(now, sent, bytes, limited, rtt.get());
    }

    fn on_congestion_event(&mut self, now: Instant, sent: Instant, persistent: bool, lost: u64) {
        if !persistent && self.recovery.is_some_and(|start| sent <= start) {
            return;
        }
        if persistent || lost == 0 {
            // Quinn uses zero lost bytes for ECN. Back off once per flight.
            self.window = if persistent {
                4 * self.mtu
            } else {
                (self.window * 7 / 10).max(4 * self.mtu)
            };
            self.recovery = Some(now);
            self.startup = persistent;
            self.round = Round::new(now, now);
            self.draining = 0;
        } else {
            self.round.lost = self.round.lost.saturating_add(lost);
        }
    }

    fn on_mtu_update(&mut self, mtu: u16) {
        self.mtu = mtu.into();
        self.window = self.window.max(4 * self.mtu);
    }

    fn initial_window(&self) -> u64 {
        10 * self.mtu
    }

    fn window(&self) -> u64 {
        self.window
    }

    fn clone_box(&self) -> Box<dyn Controller> {
        Box::new(self.clone())
    }

    fn into_any(self: Box<Self>) -> Box<dyn Any> {
        self
    }
}
