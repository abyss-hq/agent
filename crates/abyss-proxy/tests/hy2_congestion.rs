//! Replay QUIC feedback without depending on wall time or a privileged network.
#[path = "../src/hysteria/congestion.rs"]
mod congestion;

use congestion::{Download, Factory, SEND_WINDOW};
use quinn::congestion::{Controller, ControllerFactory};
use std::{
    sync::Arc,
    time::{Duration, Instant},
};

const MTU: u64 = 1200;
const RTT: Duration = Duration::from_millis(60);

struct Path {
    cc: Download,
    now: Instant,
}

impl Path {
    fn new() -> Self {
        let now = Instant::now();
        let cc = Arc::new(Factory)
            .build(now, MTU as u16)
            .into_any()
            .downcast::<Download>()
            .unwrap();
        Self { cc: *cc, now }
    }

    // A group of ACKs arrives together. The sender filled the previous
    // window, except for packets declared lost in this round.
    fn flight(&mut self, delay: Duration, lost: u64) -> u64 {
        let sent = self.now;
        self.now += delay;
        let packets = self.cc.window() / MTU;
        if lost > 0 {
            self.cc.on_congestion_event(self.now, sent, false, lost * MTU);
        }
        for _ in lost..packets {
            self.cc.ack(self.now, sent, MTU, false, delay);
        }
        self.cc.window()
    }
}

#[test]
fn isolated_losses_do_not_collapse_a_busy_download() {
    let mut path = Path::new();
    // First an upload, in which the server mostly acknowledges client data.
    let initial = path.cc.initial_window();
    for _ in 0..20 {
        path.now += RTT;
        path.cc.ack(path.now, path.now - RTT, 64, true, RTT);
    }
    assert_eq!(path.cc.window(), initial);
    for _ in 0..10 {
        path.flight(RTT, 1);
    }
    // 120 Mbit/s for 60 ms takes 900 kB in flight.
    assert!(path.cc.window() >= 900_000);
    for _ in 0..20 {
        path.flight(RTT, 1);
    }
    assert!(path.cc.window() <= SEND_WINDOW);
}

#[test]
fn queued_data_and_bursts_of_loss_back_off_then_recover() {
    let mut path = Path::new();
    for _ in 0..8 {
        path.flight(RTT, 0);
    }
    let peak = path.cc.window();
    let queued = path.flight(RTT * 2, 0);
    assert!(queued < peak);
    let after_loss = path.flight(RTT, queued / MTU / 4);
    assert!(after_loss < queued);
    for _ in 0..10 {
        path.flight(RTT, 0);
    }
    assert!(path.cc.window() > after_loss);
}

#[test]
fn a_small_window_still_responds_to_a_burst_of_loss() {
    let mut path = Path::new();
    let before = path.cc.window();
    assert!(path.flight(RTT, 4) < before);
}

#[test]
fn a_persistent_queue_does_not_starve_the_download() {
    let mut path = Path::new();
    for _ in 0..8 {
        path.flight(RTT, 0);
    }
    let before = path.cc.window();
    // A competing transfer keeps the same queue after our first cut.
    let delay = RTT + Duration::from_millis(20);
    let first = path.flight(delay, 0);
    assert!(first < before);
    let second = path.flight(delay, 0);
    assert!(path.flight(delay, 0) >= second);
}

#[test]
fn a_late_download_can_catch_up_near_the_queue_target() {
    // Both connections are busy and see the same queue. Growing in
    // proportion to their current windows preserves an arbitrary head start.
    let probe = |rounds| {
        let mut path = Path::new();
        for _ in 0..rounds {
            path.flight(RTT, 0);
        }
        let before = path.flight(RTT * 2, 0);
        let after = path.flight(RTT + Duration::from_millis(5), 0);
        (before, after - before)
    };
    let (early, early_step) = probe(9);
    let (late, late_step) = probe(6);
    assert!(early > late * 3);
    assert!(late_step >= MTU);
    assert_eq!(late_step, early_step);
}

#[test]
fn a_route_with_a_longer_rtt_can_fill_the_link_again() {
    let mut path = Path::new();
    for _ in 0..8 {
        path.flight(RTT, 0);
    }
    let before = path.cc.window();
    for _ in 0..36 {
        path.flight(RTT * 2, 0);
    }
    assert!(path.cc.window() >= before);
}

#[test]
fn ecn_reduces_once_per_flight_and_persistent_congestion_restarts() {
    let mut path = Path::new();
    for _ in 0..5 {
        path.flight(RTT, 0);
    }
    let peak = path.cc.window();
    let sent = path.now;
    path.now += RTT;
    path.cc.on_congestion_event(path.now, sent, false, 0);
    let reduced = path.cc.window();
    assert!(reduced < peak);
    path.cc.on_congestion_event(path.now, sent, false, 0);
    path.cc.ack(path.now, sent, MTU, false, RTT);
    assert_eq!(path.cc.window(), reduced);
    path.cc.on_congestion_event(path.now, sent, true, MTU);
    assert_eq!(path.cc.window(), 4 * MTU);
    path.cc.on_mtu_update(1452);
    assert_eq!(path.cc.window(), 4 * 1452);
    path.now += RTT;
    assert!(path.flight(RTT, 0) > 4 * 1452);
}
