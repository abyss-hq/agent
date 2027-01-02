use abyss_mesh::paths::{Path, Paths};
use std::time::{Duration, Instant};

fn answer(paths: &mut Paths, path: Path, t: Instant, ms: u64) {
    let seq = paths.next_sequence(path);
    paths.probe(path, seq, t - Duration::from_millis(ms));
    assert!(paths.ack(path, seq, 0, t));
}

#[test]
fn map_checks_use_one_idle_lane_and_require_a_timely_matching_reply() {
    let a = Path::Relay(2);
    let b = Path::Relay(3);
    let mut paths = Paths::default();
    let start = Instant::now();
    let at = |s| start + Duration::from_secs(s);
    paths.enable(a);
    paths.enable(b);
    paths.select(start);
    assert_eq!(paths.map_probe(start), None, "active peers already probe");
    paths.sleep(start);
    assert_eq!(paths.map_probe(start), Some(a));
    paths.probe(a, 1, start);
    assert_eq!(paths.map_probe(at(4)), None);
    assert!(!paths.ack_echo(a, 1, start, 1, 0, at(1)));
    assert!(!paths.ack_echo(b, 1, start, 0, 0, at(1)));
    assert!(!paths.ack_echo(a, 1, start, 0, 0, at(4)));
    assert_eq!(paths.describe(at(4))[0].last_pong, None);
    assert_eq!(paths.map_probe(at(5)), Some(b));
    paths.probe(b, 1, at(5));
    assert!(paths.ack_echo(b, 1, start, 5_000_000_000, 0, at(6)));
    assert_eq!(paths.select(at(6)), Some(b));
    assert!(paths.sleeping());
    assert!(paths.due(at(10)).is_empty());
    assert_eq!(paths.map_probe(at(10)), Some(b));
    paths.probe(b, 2, at(10));
    paths.offline(b);
    assert!(
        !paths.ack(b, 2, 0, at(11)),
        "a pre-disconnect PONG must not revive the peer"
    );
    assert_eq!(paths.map_probe(at(11)), None);
    paths.lane_down(2, at(12));
    assert_eq!(paths.map_probe(at(15)), Some(b));
    paths.probe(b, 3, at(15));
    assert!(paths.ack(b, 3, 0, at(16)));
    assert!(!paths.gone(3));
    paths.lane_down(3, at(17));
    assert_eq!(paths.map_probe(at(25)), None);
    paths.wake(at(26));
    paths.enable(b);
    assert_eq!(paths.map_probe(at(26)), None);
}

#[test]
fn failover_and_return_requires_confirmed_pong() {
    let now = Instant::now();
    let direct = Path::Direct("127.0.0.1:4500".parse().unwrap());
    let backup = Path::Relay(2);
    let mut paths = Paths::default();
    paths.enable(backup);
    assert_eq!(paths.select(now), Some(backup));
    paths.probe(direct, 7, now);
    assert!(!paths.ack(direct, 8, 0, now));
    assert!(paths.ack(direct, 7, 0, now));
    assert!(!paths.ack(direct, 7, 0, now));
    assert_eq!(paths.describe(now)[0].state, "unknown");
    assert_eq!(paths.select(now), Some(backup));
    let start = now + Duration::from_secs(2);
    healthy(&mut paths, backup, start, 100);
    answer(&mut paths, direct, start, 5);
    assert_eq!(paths.select(start), Some(direct));
    for seq in 8..11 {
        paths.probe(direct, seq, start);
    }
    let down = start + Duration::from_millis(300);
    answer(&mut paths, backup, down, 100);
    paths.due(down);
    assert_eq!(paths.select(down), Some(backup));
    answer(&mut paths, direct, down, 5);
    assert_eq!(paths.select(down), Some(backup));
    answer(&mut paths, direct, down, 5);
    let view = paths.describe(down)[0];
    assert_eq!((view.probes_sent, view.probes_lost), (7, 3));
    assert_eq!((view.tx_packets, view.rx_packets), (0, 0));
    assert_eq!(paths.select(down), Some(direct));
    paths.disable(direct);
    paths.disable(backup);
    assert_eq!(paths.select(down), None);
}

#[test]
fn route_estimate_limits_one_spike_and_takes_the_second_in_full() {
    let a = Path::Relay(2);
    let b = Path::Relay(3);
    let mut paths = Paths::default();
    let start = Instant::now();
    healthy(&mut paths, a, start, 20);
    healthy(&mut paths, b, start, 40);
    assert_eq!(paths.select(start), Some(a));
    let t = start + Duration::from_secs(2);
    paths.select(t);
    answer(&mut paths, a, t, 120);
    let view = paths.describe(t)[0];
    assert_eq!(view.delay, Duration::from_micros(32500));
    // Cost uses the clipped 40ms sample. The raw estimator sees 120ms.
    assert_eq!(view.cost, Duration::from_micros(63750));
    assert_eq!(paths.select(t), Some(a));
    let t = t + Duration::from_secs(1);
    answer(&mut paths, a, t, 120);
    assert!(paths.describe(t)[0].cost > Duration::from_millis(100));
    assert_eq!(paths.select(t), Some(b));
}

#[test]
fn rtt_removes_peer_hold_and_truncates_each_update() {
    let path = Path::Relay(2);
    let mut paths = Paths::default();
    let t = Instant::now();
    for (i, (ns, want)) in [(1003, 3), (1002, 2), (1004, 2), (999, 1)].into_iter().enumerate() {
        let sent = t + Duration::from_secs(i as u64);
        paths.probe(path, i as u32, sent);
        let now = sent + Duration::from_nanos(ns);
        assert!(paths.ack(path, i as u32, 1, now));
        assert_eq!(paths.describe(now)[0].delay, Duration::from_nanos(want));
    }
}

#[test]
fn thirty_two_unanswered_probes_can_arrive_in_reverse_order() {
    let path = Path::Relay(2);
    let mut paths = Paths::default();
    let t = Instant::now();
    paths.enable(path);
    for seq in 0..33 {
        paths.probe(path, seq, t);
    }
    let now = t + Duration::from_millis(2);
    assert!(!paths.ack(path, 0, 0, now));
    for seq in (1..33).rev() {
        assert!(paths.ack(path, seq, 0, now));
        assert!(!paths.ack(path, seq, 0, now));
    }
    let stats = paths.describe(now)[0];
    assert_eq!((stats.probes_sent, stats.probes_lost), (33, 1));
    assert_eq!(stats.state, "up");
}

#[test]
fn losses_after_the_third_are_counted_without_penalizing_a_down_route() {
    let relay = Path::Relay(2);
    let t = Instant::now();
    for (count, expire) in [(6, true), (32 + 6, false)] {
        let mut paths = Paths::default();
        healthy(&mut paths, relay, t, 5);
        for seq in 3..3 + count {
            paths.probe(relay, seq, t);
        }
        let mut now = t;
        if expire {
            now += Duration::from_millis(300);
            paths.due(now);
        }
        let view = paths.describe(now)[0];
        assert_eq!(view.state, "down");
        assert_eq!(view.probes_lost, 6);
        assert_eq!(view.loss, 3.0 / 5.0);
        assert_eq!(paths.events().filter(|e| e.reason == "probe-timeout").count(), 1);
    }
}

#[test]
fn a_contiguous_gap_heals_when_an_earlier_pong_arrives_out_of_order() {
    let addr = "127.0.0.1:61500".parse().unwrap();
    let direct = Path::Direct(addr);
    let mut paths = Paths::default();
    let t = Instant::now();
    let at = |ms| t + Duration::from_millis(ms);
    // The first probe gets a long deadline. Five quick answers shorten
    // subsequent deadlines, so probes 7 and 8 expire before probe 1.
    paths.open_direct(addr, Duration::from_millis(1), Duration::from_millis(301), t);
    paths.probe(direct, 1, t);
    for ms in 1..=5 {
        answer(&mut paths, direct, at(ms), 1);
    }
    paths.probe(direct, 7, at(6));
    paths.probe(direct, 8, at(7));
    paths.due(at(307));
    answer(&mut paths, direct, at(309), 1);
    let view = paths.describe(at(309))[0];
    assert_eq!(view.probes_lost, 2);
    assert!(view.loss > 0.0);
    assert!(paths.ack(direct, 1, 0, at(310)));
    let view = paths.describe(at(310))[0];
    assert_eq!(view.probes_lost, 2);
    assert_eq!(view.loss, 0.0);
}

#[test]
fn probe_cadence_speeds_up_on_silence_and_a_late_pong_only_updates_rtt() {
    let a = Path::Relay(2);
    let b = Path::Relay(3);
    let mut paths = Paths::default();
    let t = Instant::now();
    let at = |ms| t + Duration::from_millis(ms);
    healthy(&mut paths, a, t, 20);
    healthy(&mut paths, b, t, 125);
    paths.select(t);
    paths.select(at(1500));
    paths.probe(a, 21, at(2000));
    assert!(paths.due(at(2299)).is_empty());
    assert_eq!(paths.due(at(2300)), vec![a, b]);
    let before = paths.describe(at(2300))[0];
    assert_eq!(before.state, "suspect");
    paths.probe(a, 22, at(2300));
    assert!(!paths.ack(a, 21, 0, at(2400)));
    let late = paths.describe(at(2400))[0];
    assert_eq!((late.probes_lost, late.state), (1, "suspect"));
    assert!(late.delay > before.delay);
    assert!(paths.ack(a, 22, 0, at(2410)));
    assert_eq!(paths.describe(at(2410))[0].state, "up");
    assert!(!paths.due(at(3199)).contains(&a));
    assert!(paths.due(at(3401)).contains(&a));
}

#[test]
fn settled_routes_wait_for_a_sustained_improvement_but_fail_over_immediately() {
    let a = Path::Relay(2);
    let b = Path::Relay(3);
    let mut paths = Paths::default();
    let now = Instant::now();
    let at = |s| now + Duration::from_secs(s);
    paths.enable(a);
    paths.enable(b);
    healthy(&mut paths, a, now, 150);
    assert_eq!(paths.select(now), Some(a));
    assert_eq!(paths.select(at(2)), Some(a));
    healthy(&mut paths, a, at(11), 150);
    healthy(&mut paths, b, at(11), 20);
    assert_eq!(paths.select(at(12)), Some(a));
    assert_eq!(paths.select(at(16)), Some(a));
    assert_eq!(paths.select(at(17)), Some(b));
    paths.offline(b);
    answer(&mut paths, a, at(18), 150);
    assert_eq!(paths.select(at(18)), Some(a));
}

fn healthy(paths: &mut Paths, path: Path, t: Instant, ms: u64) {
    paths.enable(path);
    answer(paths, path, t - Duration::from_millis(ms + 1), ms);
    answer(paths, path, t, ms);
}

#[test]
fn wireguard_handshake_stall_excludes_the_path_until_recovery() {
    let mut p = Paths::default();
    let a = Path::Relay(2);
    let b = Path::Relay(3);
    let start = Instant::now();
    let at = |s| start + Duration::from_secs(s);
    healthy(&mut p, a, start, 8);
    healthy(&mut p, b, start, 100);
    assert_eq!(p.select(start), Some(a));
    p.initiation(a, start);
    p.initiation(a, at(5));
    p.observe_wg(at(8), 0, None);
    assert_eq!(p.select(at(8)), Some(a));
    p.observe_wg(at(9), 0, None);
    assert_eq!(p.select(at(9)), None);
    assert_eq!(p.select(at(10)), Some(b));
    let stats = p.describe(at(9));
    assert_eq!(stats[0].blocked, Some((Duration::from_secs(60), "hs-fail")));
    assert_eq!(stats[0].min_up, Duration::from_secs(10));
    assert!(p.events().any(|ev| ev.kind == "blocked" && ev.reason == "hs-fail"));
    assert_eq!(p.handshake_relay(at(10), |id| id == 2), None);
    assert_eq!(p.handshake_relay(at(10), |_| true), Some(3));
    p.disable(b);
    assert_eq!(p.select(at(68)), None);
    healthy(&mut p, a, at(69), 8);
    assert_eq!(p.select(at(69)), Some(a));
    p.initiation(a, at(71));
    p.initiation(a, at(76));
    p.observe_wg(at(80), 0, Some(Duration::from_secs(1)));
    assert_eq!(p.select(at(80)), Some(a));
    p.due(at(310));
    assert_eq!(p.describe(at(310))[0].min_up, Duration::ZERO);
}

#[test]
fn wireguard_data_block_requires_repeated_writes_and_fresh_authenticated_reports() {
    let a = Path::Relay(2);
    for (writes, age, fresh, blocked) in [
        (true, u32::MAX, true, true),
        (false, u32::MAX, true, false),
        (true, u32::MAX, false, false),
        (true, 10, true, false),
    ] {
        let mut paths = Paths::default();
        let start = Instant::now();
        for sec in 0..=25 {
            let t = start + Duration::from_secs(sec);
            healthy(&mut paths, a, t, 10);
            paths.select(t);
            if sec == 0 || fresh {
                paths.peer_report(age, t);
            }
            paths.observe_wg(t, if writes { sec as usize * 100 } else { 0 }, None);
        }
        let now = start + Duration::from_secs(25);
        assert_eq!(paths.select(now).is_none(), blocked);
        assert_eq!(paths.events().any(|ev| ev.reason == "data-blocked"), blocked);
    }
}

#[test]
fn flapping_relay_must_be_stable_before_beating_a_healthy_route() {
    let mut paths = Paths::default();
    let a = Path::Relay(2);
    let b = Path::Relay(3);
    let start = Instant::now();
    let at = |s| start + Duration::from_secs(s);
    healthy(&mut paths, a, start, 5);
    healthy(&mut paths, b, start, 150);
    assert_eq!(paths.select(start), Some(a));
    paths.select(at(2));
    paths.offline(a);
    answer(&mut paths, b, at(3), 150);
    assert_eq!(paths.select(at(3)), Some(b));
    healthy(&mut paths, a, at(11), 5);
    for t in [11, 16, 21, 25] {
        healthy(&mut paths, b, at(t), 150);
        healthy(&mut paths, a, at(t), 5);
        assert_eq!(paths.select(at(t)), Some(b));
    }
    assert_eq!(paths.select(at(26)), Some(a));
}

#[test]
fn relay_for_discovery_follows_peer_health_and_rejects_stale_timestamps() {
    let mut paths = Paths::default();
    let t = Instant::now();
    let direct = Path::Direct("127.0.0.1:61000".parse().unwrap());
    for (path, delay) in [(Path::Relay(2), 120), (Path::Relay(3), 20), (direct, 5)] {
        paths.enable(path);
        paths.probe(path, 24, t);
        let now = t + Duration::from_millis(delay);
        assert!(!paths.ack_echo(path, 24, t, 1, 0, now));
        assert!(paths.ack_echo(path, 24, t, 0, 0, now));
        answer(&mut paths, path, now, delay);
    }
    let now = t + Duration::from_millis(150);
    assert_eq!(paths.select(now), Some(direct));
    assert_eq!(paths.best_relay(now, |_| true), Some(3));
    assert_eq!(paths.best_relay(now, |id| id == 2), Some(2));
    assert_eq!(paths.handshake_relay(now, |_| true), Some(3));
    assert_eq!(paths.select(now), Some(direct));
    paths.offline(Path::Relay(3));
    assert_eq!(paths.best_relay(now, |_| true), Some(2));
    assert_eq!(paths.best_relay(now, |_| false), None);
}

#[test]
fn path_status_has_actual_cost_and_survives_peer_gone_and_recovery() {
    let a = Path::Relay(2);
    let b = Path::Relay(3);
    let mut paths = Paths::default();
    let t = Instant::now();
    healthy(&mut paths, a, t, 20);
    healthy(&mut paths, b, t, 100);
    assert_eq!(paths.select(t), Some(a));
    let view = paths.describe(t + Duration::from_secs(1))[0];
    assert_eq!(view.cost, Duration::from_millis(55));
    assert_eq!(view.up, Some(Duration::from_secs(1)));
    assert_eq!(view.last_pong, view.up);
    assert_eq!(view.down_reason, None);
    assert_eq!(paths.switches(), 0);
    paths.select(t + Duration::from_millis(1500));
    paths.offline(a);
    let view = paths.describe(t + Duration::from_secs(2))[0];
    assert_eq!(view.up, None);
    assert_eq!(view.last_pong, Some(Duration::from_secs(2)));
    assert_eq!(view.down_reason, Some("peer-gone"));
    answer(&mut paths, b, t + Duration::from_secs(2), 100);
    assert_eq!(paths.select(t + Duration::from_secs(2)), Some(b));
    assert_eq!(paths.switches(), 1);
    healthy(&mut paths, a, t + Duration::from_secs(3), 20);
    let view = paths.describe(t + Duration::from_secs(4))[0];
    assert_eq!(view.down_reason, None);
    assert_eq!(view.up, Some(Duration::from_secs(1)));
    let settled = paths.describe(t + Duration::from_secs(11))[0];
    assert_eq!(settled.cost, Duration::from_millis(40) + settled.variance * 2);
    for i in 0..3 {
        let sent = t + Duration::from_secs(12 + i);
        paths.probe(a, i as u32, sent);
        paths.due(sent + Duration::from_millis(300));
    }
    assert_eq!(
        paths.describe(t + Duration::from_secs(15))[0].down_reason,
        Some("probe-timeout")
    );
}

#[test]
fn idle_peer_rests_on_relay_discards_old_challenges_and_wakes_on_data() {
    let mut p = Paths::default();
    let t = Instant::now();
    let relay = Path::Relay(2);
    let addr = "127.0.0.1:4545".parse().unwrap();
    let direct = Path::Direct(addr);
    p.enable(relay);
    p.sleep(t);
    assert!(p.due(t).is_empty());
    p.called(t);
    assert!(!p.suspend_if_idle(t + Duration::from_secs(9)));
    assert!(p.suspend_if_idle(t + Duration::from_secs(10)));
    let now = t + Duration::from_secs(11);
    p.data(now);
    healthy(&mut p, relay, now, 50);
    p.open_direct(addr, Duration::from_millis(1), Duration::from_millis(2), now);
    assert_eq!(p.select(now), Some(direct));
    p.probe(relay, 77, now + Duration::from_secs(59));
    assert!(!p.suspend_if_idle(now + Duration::from_secs(59)));
    let later = now + Duration::from_secs(60);
    assert!(p.suspend_if_idle(later));
    assert!(p.due(later).is_empty());
    assert!(!p.ack(relay, 77, 0, later));
    assert_eq!(p.select(later), Some(relay));
    assert!(
        p.events()
            .any(|e| e.reason == "asleep" && e.from == Some(1) && e.to == Some(2))
    );
    p.data(later);
    assert!(p.due(later).contains(&relay));
}

#[test]
fn first_healthy_pong_revives_a_degraded_peer() {
    let mut p = Paths::default();
    let t = Instant::now();
    let relay = Path::Relay(2);
    healthy(&mut p, relay, t, 10);
    p.select(t);
    p.select(t + Duration::from_secs(2));
    p.offline(relay);
    let later = t + Duration::from_secs(3);
    p.select(later);
    assert!(p.selected(later).unwrap().degraded);
    answer(&mut p, relay, later, 20);
    assert_eq!(p.select(later), Some(relay));
    assert!(!p.selected(later).unwrap().degraded);
    let events = p.events().map(|e| e.kind).collect::<Vec<_>>();
    assert!(events.contains(&"degraded") && events.contains(&"recovered"));
}

#[test]
fn lane_failure_waits_for_a_stale_backup_and_reports_detection_time() {
    let first = Path::Relay(2);
    let backup = Path::Relay(3);
    for fresh in [true, false] {
        let mut paths = Paths::default();
        let t = Instant::now();
        let at = |ms| t + Duration::from_millis(ms);
        healthy(&mut paths, first, t, 10);
        healthy(&mut paths, backup, t, 80);
        assert_eq!(paths.select(t), Some(first));
        assert_eq!(paths.select(at(1500)), Some(first));
        paths.lane_down(2, at(2000));
        assert_eq!(paths.select(at(2000)), None);
        assert_eq!(paths.describe(at(2000))[0].down_reason, Some("lane-down"));
        assert_eq!(paths.switches(), 0);
        let delay = if fresh {
            answer(&mut paths, backup, at(2200), 80);
            2200
        } else {
            assert_eq!(paths.select(at(2999)), None);
            3000
        };
        assert_eq!(paths.select(at(delay)), Some(backup));
        assert_eq!(paths.switches(), 1);
        let event = paths
            .events()
            .find(|ev| ev.kind == "switch" && ev.reason == "lane-down")
            .unwrap();
        assert_eq!((event.from, event.to), (Some(2), Some(3)));
        assert_eq!(event.detect, Some(Duration::from_millis(delay)));
    }
}

#[test]
fn a_newly_confirmed_direct_path_can_win_after_the_startup_period() {
    let mut p = Paths::default();
    let t = Instant::now();
    let relay = Path::Relay(2);
    let addr = "127.0.0.1:4545".parse().unwrap();
    healthy(&mut p, relay, t, 20);
    assert_eq!(p.select(t), Some(relay));
    assert_eq!(p.select(t + Duration::from_secs(2)), Some(relay));
    let later = t + Duration::from_secs(15);
    healthy(&mut p, relay, later, 20);
    p.open_direct(addr, Duration::from_millis(5), Duration::from_millis(7), later);
    assert_eq!(p.select(later), Some(Path::Direct(addr)));
    assert!(
        p.events()
            .any(|ev| ev.reason == "better" && ev.from == Some(2) && ev.to == Some(1))
    );
}

#[test]
fn healing_the_previous_direct_address_skips_the_normal_dwell() {
    let mut p = Paths::default();
    let start = Instant::now();
    let at = |ms| start + Duration::from_millis(ms);
    let relay = Path::Relay(2);
    let addr = "127.0.0.1:60140".parse().unwrap();
    let direct = Path::Direct(addr);
    healthy(&mut p, relay, start, 85);
    p.select(start);
    p.open_direct(addr, Duration::from_millis(8), Duration::from_millis(9), at(200));
    assert_eq!(p.select(at(200)), Some(direct));
    p.peer_lost(at(15000));
    assert_eq!(p.select(at(15000)), Some(relay));
    answer(&mut p, direct, at(15100), 8);
    assert_eq!(p.select(at(15100)), Some(relay));
    answer(&mut p, direct, at(17200), 8);
    assert_eq!(p.select(at(17200)), Some(direct));
}

#[test]
fn a_suspect_direct_path_keeps_fast_probes_after_a_switch_to_relay() {
    let mut paths = Paths::default();
    let t = Instant::now();
    let at = |ms| t + Duration::from_millis(ms);
    let addr = "127.0.0.1:61499".parse().unwrap();
    let direct = Path::Direct(addr);
    let relay = Path::Relay(2);
    healthy(&mut paths, relay, t, 80);
    paths.select(t);
    paths.open_direct(addr, Duration::from_millis(20), Duration::from_millis(22), at(150));
    assert_eq!(paths.select(at(150)), Some(direct));
    // A restart loses the very first ordinary direct probe. With the
    // initial loss window empty, that one loss makes the Relay cheaper.
    paths.probe(direct, 1, at(200));
    for (i, ms) in [500, 800].into_iter().enumerate() {
        assert!(paths.due(at(ms)).contains(&direct));
        assert_eq!(paths.selected(at(ms)).unwrap().path, relay);
        assert_eq!(paths.describe(at(ms))[0].state, "suspect");
        paths.probe(direct, i as u32 + 2, at(ms));
    }
    paths.due(at(1100));
    assert_eq!(paths.describe(at(1100))[0].state, "down");
    assert!(!paths.direct_up());
}
