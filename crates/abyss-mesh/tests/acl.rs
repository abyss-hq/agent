use abyss_mesh::acl::{Filter, Pools, Rule};
use std::{
    net::Ipv4Addr,
    time::{Duration, Instant},
};

#[test]
fn node_api_port_vectors() {
    let vectors: serde_json::Value =
        serde_json::from_str(include_str!("../../../protocol/v1/testdata/ports.json")).unwrap();
    for v in vectors["rules"].as_array().unwrap() {
        let rule = Rule::parse(v["rule"].as_str().unwrap()).unwrap();
        let low = v["from"].as_u64().unwrap() as u16;
        let high = v["to"].as_u64().unwrap() as u16;
        for p in 0u8..=255 {
            let expected = if v["every"].as_bool().unwrap_or(false) {
                p != 0
            } else {
                v["protocols"].as_array().unwrap().contains(&serde_json::Value::from(p))
            };
            for port in [low.saturating_sub(1), low, high, high.saturating_add(1)] {
                let inside = !matches!(p, 6 | 17) || (low..=high).contains(&port);
                assert_eq!(rule.allows(p, port), expected && inside);
            }
        }
    }
    for bad in vectors["none"].as_array().unwrap() {
        assert!(Rule::parse(bad.as_str().unwrap()).is_none());
    }
}
fn udp(src: Ipv4Addr, dst: Ipv4Addr, from: u16, to: u16) -> Vec<u8> {
    let mut b = vec![0; 28];
    b[0] = 0x45;
    b[3] = 28;
    b[9] = 17;
    b[12..16].copy_from_slice(&src.octets());
    b[16..20].copy_from_slice(&dst.octets());
    b[20..22].copy_from_slice(&from.to_be_bytes());
    b[22..24].copy_from_slice(&to.to_be_bytes());
    b
}
#[test]
fn responses_revoke_expire_and_anti_spoof() {
    let a = Ipv4Addr::new(100, 65, 0, 1);
    let b = Ipv4Addr::new(100, 65, 0, 2);
    let sent = udp(a, b, 8000, 443);
    let reply = udp(b, a, 443, 8000);
    let mut filter = Filter::new(a, b, vec![]);
    let now = Instant::now();
    assert!(!filter.incoming(&reply, now));
    assert!(filter.outgoing(&sent, now));
    assert!(filter.incoming(&reply, now));
    let later = now + Duration::from_secs(121);
    assert!(!filter.incoming(&reply, later));
    filter.set(vec![Rule::parse("udp:8000").unwrap()]);
    assert!(filter.incoming(&reply, later));
    assert!(!filter.incoming(&udp(a, a, 443, 8000), later));
    filter.set(vec![]);
    assert!(filter.outgoing(&sent, later));
    assert!(!filter.incoming(&reply, later));
}

const LOCAL: Ipv4Addr = Ipv4Addr::new(100, 65, 0, 1);
const A: Ipv4Addr = Ipv4Addr::new(100, 65, 0, 2);
const B: Ipv4Addr = Ipv4Addr::new(100, 65, 0, 3);
const SYN: u8 = 2;
const RST: u8 = 4;
const ACK: u8 = 16;

fn rules(expressions: &[&str]) -> Vec<Rule> {
    expressions.iter().map(|s| Rule::parse(s).unwrap()).collect()
}

fn tcp(src: Ipv4Addr, dst: Ipv4Addr, from: u16, to: u16, flags: u8) -> Vec<u8> {
    let mut p = udp(src, dst, from, to);
    p.resize(40, 0);
    p[3] = 40;
    p[9] = 6;
    p[33] = flags;
    p
}

fn icmp(src: Ipv4Addr, dst: Ipv4Addr, kind: u8, id: u16) -> Vec<u8> {
    let mut p = udp(src, dst, 0, 0);
    p[9] = 1;
    p[20] = kind;
    p[24..26].copy_from_slice(&id.to_be_bytes());
    p
}

fn error(peer: Ipv4Addr, kind: u8, quoted: &[u8]) -> Vec<u8> {
    let mut p = icmp(peer, LOCAL, kind, 0);
    p.extend_from_slice(quoted);
    p[3] = p.len() as u8;
    p
}

#[test]
fn flood_keeps_new_connections_other_peers_and_outbound_flows() {
    let pools = Pools::default();
    let mut a = Filter::with_pools(LOCAL, A, rules(&["udp:*"]), pools.clone());
    let mut b = Filter::with_pools(LOCAL, B, rules(&["tcp:22"]), pools.clone());
    let now = Instant::now();
    let allowed = tcp(B, LOCAL, 5500, 22, SYN);
    assert!(b.incoming(&allowed, now));
    for i in 0..10 {
        assert!(b.outgoing(&udp(LOCAL, B, 6000 + i, 53), now));
    }
    for i in 0..70_000 {
        let p = udp(A, LOCAL, 1 + (i % 60_000) as u16, 1 + (i / 60_000) as u16);
        assert!(a.incoming(&p, now));
    }
    assert_eq!(a.stats().conntrack, 4096);
    assert_eq!(a.stats().accepted, 70_000);
    assert_eq!(b.stats().conntrack, 11);
    assert_eq!(pools.stats().conntrack, 4107);
    assert!(b.incoming(&allowed, now));
    for i in 0..10 {
        assert!(b.incoming(&udp(B, LOCAL, 53, 6000 + i), now));
    }
    assert_eq!(pools.stats().replies, 11);
    assert_eq!(pools.stats().rules, 2);
}

#[test]
fn host_and_peer_pools_have_independent_limits() {
    let pools = Pools::with_limits(4, 4);
    let mut a = Filter::with_pools(LOCAL, A, rules(&["tcp:22"]), pools.clone());
    let mut b = Filter::with_pools(LOCAL, B, vec![], pools.clone());
    let now = Instant::now();
    for port in 0..4 {
        assert!(b.outgoing(&udp(LOCAL, B, port, 53), now));
    }
    for port in 0..100 {
        assert!(a.incoming(&tcp(A, LOCAL, port, 22, SYN), now));
    }
    assert_eq!(pools.stats().conntrack, 8);
    for port in 0..4 {
        assert!(b.incoming(&udp(B, LOCAL, 53, port), now));
    }
    for port in 100..200 {
        assert!(a.outgoing(&udp(LOCAL, A, port, 53), now));
    }
    assert_eq!(b.stats().conntrack, 0);
    assert_eq!(a.stats().conntrack, 8);
    for port in 96..100 {
        assert!(a.incoming(&tcp(A, LOCAL, port, 22, ACK), now));
    }
    assert_eq!(a.stats().replies, 4);
    assert_eq!(pools.stats().conntrack, 8);
}

#[test]
fn eviction_uses_last_activity_across_classes_and_sources() {
    let pools = Pools::with_limits(3, 2);
    let mut a = Filter::with_pools(LOCAL, A, rules(&["*"]), pools.clone());
    let mut b = Filter::with_pools(LOCAL, B, rules(&["*"]), pools.clone());
    let now = Instant::now();
    let at = |n| now + Duration::from_secs(n);
    assert!(b.incoming(&udp(B, LOCAL, 1, 53), at(0)));
    assert!(a.incoming(&udp(A, LOCAL, 1, 53), at(1)));
    assert!(a.incoming(&tcp(A, LOCAL, 2, 22, SYN), at(2)));
    assert!(a.outgoing(&udp(LOCAL, A, 53, 1), at(3)));
    // At A's cap the local response saved its UDP flow, so the TCP flow goes.
    assert!(a.incoming(&icmp(A, LOCAL, 8, 1), at(4)));
    assert!(!a.incoming(&error(A, 3, &tcp(LOCAL, A, 22, 2, ACK)), at(4)));
    assert!(a.incoming(&error(A, 3, &udp(LOCAL, A, 53, 1)), at(4)));
    assert_eq!(b.stats().conntrack, 1);
    // A second flow for B hits the shared limit. B's oldest flow goes.
    assert!(b.incoming(&tcp(B, LOCAL, 2, 22, SYN), at(5)));
    assert_eq!(b.stats().conntrack, 1);
    assert!(!b.incoming(&error(B, 3, &udp(LOCAL, B, 53, 1)), at(6)));
    assert_eq!(pools.stats().conntrack, 3);

    assert!(a.outgoing(&tcp(LOCAL, A, 5, 443, SYN), at(7)));
    assert!(b.outgoing(&udp(LOCAL, B, 6, 53), at(8)));
    assert!(a.outgoing(&icmp(LOCAL, A, 8, 9), at(9)));
    assert!(a.incoming(&tcp(A, LOCAL, 443, 5, ACK), at(10)));
    assert!(b.outgoing(&udp(LOCAL, B, 7, 53), at(11)));
    assert!(!b.incoming(&error(B, 3, &udp(LOCAL, B, 6, 53)), at(12)));
    assert!(a.incoming(&error(A, 3, &icmp(LOCAL, A, 8, 9)), at(12)));
    assert_eq!(pools.stats().conntrack, 6);
}

#[test]
fn idle_timeouts_are_strict_and_bidirectional() {
    let mut gre = udp(LOCAL, A, 0, 0);
    let mut gre_reply = udp(A, LOCAL, 0, 0);
    gre[9] = 47;
    gre_reply[9] = 47;
    for (sent, reply, seconds) in [
        (tcp(LOCAL, A, 99, 443, SYN), tcp(A, LOCAL, 443, 99, ACK), 600),
        (udp(LOCAL, A, 99, 53), udp(A, LOCAL, 53, 99), 120),
        (icmp(LOCAL, A, 8, 12), icmp(A, LOCAL, 0, 12), 30),
        (gre, gre_reply, 120),
    ] {
        let mut f = Filter::new(LOCAL, A, vec![]);
        let now = Instant::now();
        let idle = Duration::from_secs(seconds);
        assert!(f.outgoing(&sent, now));
        assert!(f.incoming(&reply, now + idle));
        assert!(f.outgoing(&sent, now + 2 * idle));
        assert!(f.incoming(&reply, now + 3 * idle));
        assert!(!f.incoming(&reply, now + 4 * idle + Duration::from_nanos(1)));
        assert_eq!(f.stats().conntrack, 0);
    }
}

#[test]
fn bounded_purge_does_not_let_an_expired_reply_through() {
    let mut f = Filter::new(LOCAL, A, rules(&["tcp:22"]));
    let now = Instant::now();
    for i in 0..20 {
        assert!(f.outgoing(&udp(LOCAL, A, i, 53), now));
        assert!(f.outgoing(&icmp(LOCAL, A, 8, i), now));
        assert!(f.incoming(&tcp(A, LOCAL, i, 22, SYN), now));
    }
    let later = now + Duration::from_secs(601);
    let mut fragment = udp(A, LOCAL, 53, 0);
    fragment[7] = 1;
    assert!(!f.incoming(&fragment, later));
    assert_eq!(f.stats().conntrack, 36);
    // The second batch still leaves entry 19. Its direct lookup expires it.
    assert!(!f.incoming(&udp(A, LOCAL, 53, 19), later));
    assert_eq!(f.stats().conntrack, 11);
    assert!(!f.incoming(&fragment, later));
    assert_eq!(f.stats().conntrack, 0);
}

#[test]
fn revoked_udp_stays_dead_while_either_side_sends() {
    let mut f = Filter::new(LOCAL, A, rules(&["udp:53"]));
    let now = Instant::now();
    let at = |n| now + Duration::from_secs(n);
    let query = udp(A, LOCAL, 5000, 53);
    let answer = udp(LOCAL, A, 53, 5000);
    assert!(f.incoming(&query, at(0)));
    f.set(vec![]);
    assert_eq!(f.stats().conntrack, 0);
    assert!(!f.incoming(&query, at(100)));
    assert!(f.outgoing(&answer, at(200)));
    assert!(!f.incoming(&query, at(300)));
    assert_eq!(f.stats().conntrack, 0);
    assert!(f.outgoing(&answer, at(421)));
    assert!(f.incoming(&query, at(422)));
    assert_eq!(f.stats().conntrack, 1);
}

#[test]
fn only_a_new_tcp_syn_can_replace_a_revoked_connection() {
    let mut f = Filter::new(LOCAL, A, rules(&["tcp:22"]));
    let now = Instant::now();
    let request = tcp(A, LOCAL, 5000, 22, SYN);
    let sent = |flags| tcp(LOCAL, A, 22, 5000, flags);
    assert!(f.incoming(&request, now));
    // A simultaneous open on a live flow does not change who owns it.
    assert!(f.outgoing(&sent(SYN), now));
    f.set(vec![]);
    assert_eq!(f.stats().conntrack, 0);
    for flags in [ACK, SYN | ACK, RST, SYN | RST] {
        assert!(f.outgoing(&sent(flags), now));
        assert!(!f.incoming(&request, now));
    }
    assert!(f.outgoing(&sent(SYN), now));
    assert!(f.incoming(&request, now));
    assert_eq!(f.stats().conntrack, 1);
    assert!(f.outgoing(&tcp(LOCAL, A, 22, 5001, RST), now));
    assert!(!f.incoming(&tcp(A, LOCAL, 5001, 22, ACK), now));
}

#[test]
fn reallowing_a_flow_requires_a_real_packet_to_revive_it() {
    let mut f = Filter::new(LOCAL, A, rules(&["tcp:22"]));
    let now = Instant::now();
    let request = tcp(A, LOCAL, 5000, 22, SYN);
    let answer = tcp(LOCAL, A, 22, 5000, SYN | ACK);
    let quote = error(A, 11, &answer[..28]);
    assert!(f.incoming(&request, now));
    assert!(f.incoming(&quote, now));
    f.set(vec![]);
    f.set(rules(&["tcp:22", "icmp:*"]));
    assert_eq!(f.stats().conntrack, 0);
    assert!(!f.incoming(&quote, now));
    assert!(f.incoming(&request, now));
    assert_eq!(f.stats().accepted, 2);
    assert_eq!(f.stats().conntrack, 1);
    assert!(f.incoming(&request, now));
    assert!(f.incoming(&quote, now));
    assert_eq!(f.stats().replies, 3);
}

#[test]
fn errors_must_quote_the_same_peer_and_cannot_extend_a_flow() {
    let pools = Pools::default();
    let mut a = Filter::with_pools(LOCAL, A, rules(&["icmp:*"]), pools.clone());
    let mut b = Filter::with_pools(LOCAL, B, rules(&["icmp:*"]), pools.clone());
    let now = Instant::now();
    let sent = udp(LOCAL, A, 5000, 53);
    assert!(a.outgoing(&sent, now));
    assert!(!b.incoming(&error(B, 3, &sent), now));
    assert!(!a.incoming(&error(A, 3, &sent[..27]), now));
    assert!(!a.incoming(&error(A, 3, &udp(A, LOCAL, 53, 5000)), now));
    assert!(!a.incoming(&error(A, 3, &udp(LOCAL, A, 5001, 53)), now));
    for kind in [3, 11, 12] {
        assert!(a.incoming(&error(A, kind, &sent), now + Duration::from_secs(100)));
    }
    assert!(!a.incoming(&udp(A, LOCAL, 53, 5000), now + Duration::from_secs(121)));
    assert_eq!(pools.stats().conntrack, 0);
}

#[test]
fn echo_requests_and_replies_with_the_same_id_are_distinct() {
    let mut f = Filter::new(LOCAL, A, vec![]);
    let now = Instant::now();
    assert!(f.outgoing(&icmp(LOCAL, A, 0, 7), now));
    assert_eq!(f.stats().conntrack, 0);
    assert!(f.outgoing(&icmp(LOCAL, A, 8, 7), now));
    assert!(!f.incoming(&icmp(A, LOCAL, 8, 7), now));
    assert!(!f.incoming(&icmp(A, LOCAL, 0, 8), now));
    assert!(f.incoming(&icmp(A, LOCAL, 0, 7), now));
    f.set(rules(&["icmp:*"]));
    assert!(f.incoming(&icmp(A, LOCAL, 0, 8), now));
    assert_eq!(f.stats().conntrack, 1);
    assert!(f.incoming(&icmp(A, LOCAL, 8, 7), now));
    assert_eq!(f.stats().conntrack, 2);
}

#[test]
fn discarded_maps_have_no_effect_and_reassigned_addresses_lose_both_origins() {
    let pools = Pools::default();
    let mut a = Filter::with_pools(LOCAL, A, rules(&["udp:53"]), pools.clone());
    let mut b = Filter::with_pools(LOCAL, B, rules(&["udp:53"]), pools.clone());
    let now = Instant::now();
    let inbound = udp(A, LOCAL, 5000, 53);
    let outbound = udp(LOCAL, A, 4000, 123);
    let reply = udp(A, LOCAL, 123, 4000);
    assert!(a.incoming(&inbound, now));
    assert!(a.outgoing(&outbound, now));
    assert!(b.incoming(&udp(B, LOCAL, 5000, 53), now));
    drop(Filter::with_pools(LOCAL, A, vec![], pools.clone()));
    assert_eq!(pools.stats().conntrack, 3);
    assert!(a.incoming(&inbound, now));
    assert_eq!(a.stats().replies, 1);
    let mut replacement = Filter::with_pools(LOCAL, A, vec![], pools.clone());
    pools.retain_peers(|ip| ip == B);
    replacement.set(vec![]);
    assert_eq!(pools.stats().rules, 1);
    assert_eq!(pools.stats().conntrack, 1);
    assert_eq!(pools.stats().accepted, 2);
    assert_eq!(pools.stats().replies, 1);
    assert!(!a.outgoing(&outbound, now));
    assert!(!a.incoming(&inbound, now));
    assert!(!replacement.incoming(&inbound, now));
    assert!(!replacement.incoming(&reply, now));
    assert_eq!(pools.stats().dropped, 2);
    assert!(b.incoming(&udp(B, LOCAL, 5000, 53), now));
    assert_eq!(b.stats().replies, 1);
}

#[test]
fn default_outbound_limit_is_device_wide_without_a_per_peer_cap() {
    let pools = Pools::default();
    let mut a = Filter::with_pools(LOCAL, A, vec![], pools.clone());
    let mut b = Filter::with_pools(LOCAL, B, vec![], pools.clone());
    let now = Instant::now();
    for port in 0..32_768 {
        assert!(a.outgoing(&udp(LOCAL, A, port, 53), now));
    }
    assert_eq!(a.stats().conntrack, 32_768);
    assert!(b.outgoing(&udp(LOCAL, B, 0, 53), now));
    assert_eq!(pools.stats().conntrack, 32_768);
    assert_eq!(a.stats().conntrack, 32_767);
    assert!(!a.incoming(&udp(A, LOCAL, 53, 0), now));
    assert!(a.incoming(&udp(A, LOCAL, 53, 1), now));
    assert!(b.incoming(&udp(B, LOCAL, 53, 0), now));
}

#[test]
fn fragments_without_ports_require_full_coverage_even_for_known_flows() {
    let now = Instant::now();
    let mut f = Filter::new(LOCAL, A, rules(&["tcp:22"]));
    let mut first = tcp(A, LOCAL, 4000, 22, SYN);
    first[6] = 0x20;
    assert!(f.incoming(&first, now));
    let mut later = first.clone();
    later[7] = 1;
    let mut short = first[..28].to_vec();
    short[3] = 28;
    assert!(!f.incoming(&later, now));
    assert!(!f.incoming(&short, now));
    f.set(rules(&["tcp:0-1000", "tcp:1002-65535"]));
    assert!(!f.incoming(&later, now));
    f.set(rules(&["tcp:0-1000", "tcp:1001-65535"]));
    assert!(f.incoming(&later, now));
    assert!(f.incoming(&short, now));
    short[6] = 0;
    assert!(!f.incoming(&short, now));
    assert_eq!(f.stats().conntrack, 1);
    assert_eq!(f.stats().replies, 0);
}
