use abyss_monitor::{
    Monitor,
    network::{Counters, default_interface},
};
use std::{
    thread::sleep,
    time::{Duration, Instant},
};

const SHORTEST: Duration = Duration::from_millis(400);

#[test]
fn a_sample_covers_the_time_since_the_last_one() {
    let mut monitor = Monitor::new(SHORTEST).expect("a supported system");
    assert!(monitor.sample().is_none(), "too early to tell anything");
    // Keep one processor busy, so that there is something to see.
    let until = Instant::now() + 2 * SHORTEST;
    while Instant::now() < until {
        std::hint::spin_loop();
    }
    let sample = monitor.sample().expect("enough time has passed");
    assert!((1..=5).contains(&sample.seconds), "{}", sample.seconds);
    assert!((1..=1000).contains(&sample.cpu), "{}", sample.cpu);
    for space in [Some(sample.memory), sample.disk, sample.swap].into_iter().flatten() {
        assert!(space.total > 0 && space.used <= space.total);
    }
    assert!(sample.booted > 1_000_000_000);

    assert!(monitor.sample().is_none());
    sleep(SHORTEST);
    assert!(monitor.sample().is_some());
}

#[test]
fn the_contract_accepts_a_sample() {
    let mut monitor = Monitor::new(SHORTEST).expect("a supported system");
    sleep(SHORTEST);
    let mut report: abyss_protocol::Report =
        serde_json::from_slice(include_bytes!("../../../protocol/v1/testdata/report.idle.json")).unwrap();
    report.monitor = monitor.sample();
    assert!(report.monitor.is_some());
    let wire = serde_json::to_vec(&report).unwrap();
    assert!(abyss_protocol::Report::decode(&wire).unwrap() == report);
}

#[test]
fn an_interface_counts_from_when_it_is_first_seen() {
    let mut counters = Counters::default();
    assert_eq!(counters.advance([("eth0", 1000, 2000)]), (0, 0));
    assert_eq!(counters.advance([("eth0", 1500, 2100)]), (500, 100));
    assert_eq!(counters.advance([("eth0", 1600, 2100), ("eth1", 9000, 9000)]), (100, 0));
    assert_eq!(counters.advance([("eth0", 1600, 2200), ("eth1", 9001, 9002)]), (1, 102));
    // Its driver was loaded again.
    assert_eq!(counters.advance([("eth0", 30, 40), ("eth1", 9001, 9002)]), (30, 40));
    // It was away, and nobody knows for how long its bytes have been there.
    assert_eq!(counters.advance([("eth1", 9001, 9002)]), (0, 0));
    assert_eq!(counters.advance([("eth0", 70, 70), ("eth1", 9001, 9002)]), (0, 0));
}

#[test]
fn a_container_is_counted_at_its_default_route() {
    let routes = "\
Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT
eth1\t0000A8C0\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0
eth0\t00000000\t010011AC\t0003\t0\t0\t0\t00000000\t0\t0\t0
";
    assert_eq!(default_interface(routes), Some("eth0"));
    // Half of the internet is what a tunnel takes.
    let half = "Iface\nabyss0\t00000000\t00000000\t0001\t0\t0\t0\t00000080\t0\t0\t0\n";
    assert_eq!(default_interface(half), None);
    assert_eq!(default_interface(""), None);
}
