use abyss_wire::probe::ProbeBudget;
use std::time::{Duration, Instant};

#[test]
fn each_candidate_key_costs_one_attempt() {
    let mut budget = ProbeBudget::default();
    let now = Instant::now();
    assert!(!budget.allow(0, now));
    assert!(!budget.allow(usize::MAX, now));
    for _ in 0..25_000 {
        assert!(budget.allow(2, now));
    }
    assert!(!budget.allow(2, now));
    assert!(!budget.allow(2, now + Duration::from_micros(3)));
    assert!(budget.allow(2, now + Duration::from_micros(4)));
}
