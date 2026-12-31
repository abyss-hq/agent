use abyss_mesh::{AwgConfig, Output, Peer, acl::Rule};
use abyss_wire::public_key;
use std::{net::Ipv4Addr, time::Instant};

fn config() -> AwgConfig {
    let v: serde_json::Value =
        serde_json::from_str(include_str!("../../../protocol/v1/testdata/map.plain.json")).unwrap();
    let mut blob = String::new();
    for (k, v) in v["awg"].as_object().unwrap() {
        blob.push_str(&format!(
            "{k}={}\n",
            v.as_str().map_or_else(|| v.to_string(), String::from)
        ));
    }
    AwgConfig::parse(&blob).unwrap()
}
fn data(src: Ipv4Addr, dst: Ipv4Addr) -> Vec<u8> {
    let mut b = vec![0; 36];
    b[0] = 0x45;
    b[3] = 36;
    b[8] = 64;
    b[9] = 17;
    b[12..16].copy_from_slice(&src.octets());
    b[16..20].copy_from_slice(&dst.octets());
    b[20..22].copy_from_slice(&50000u16.to_be_bytes());
    b[22..24].copy_from_slice(&443u16.to_be_bytes());
    b[24..26].copy_from_slice(&16u16.to_be_bytes());
    b[28..].copy_from_slice(b"mesh-data".get(..8).unwrap());
    b
}
fn network(out: Vec<Output>) -> Vec<Vec<u8>> {
    out.into_iter()
        .filter_map(|x| {
            if let Output::Network(packet) = x {
                Some(packet)
            } else {
                None
            }
        })
        .collect()
}

#[test]
fn encrypted_exchange_duplicate_handshake_and_revoke() {
    let now = Instant::now();
    let a = Ipv4Addr::new(100, 65, 0, 1);
    let b = Ipv4Addr::new(100, 65, 0, 2);
    let mut alice = Peer::new([9; 32], a, public_key([18; 32]), b, &config(), vec![]).unwrap();
    let mut bob = Peer::new(
        [18; 32],
        b,
        public_key([9; 32]),
        a,
        &config(),
        vec![Rule::parse("udp:443").unwrap()],
    )
    .unwrap();
    let packet = data(a, b);
    let first = alice.send(&packet, now);
    let batch: usize = first
        .iter()
        .map(|item| match item {
            Output::Preamble(p) | Output::Network(p) => p.len(),
            Output::Tunnel(_) => unreachable!(),
        })
        .sum();
    assert_eq!(alice.traffic(now).sent, batch);
    assert_eq!(alice.rx_age(now), None);
    assert_eq!(first.iter().filter(|x| matches!(x, Output::Preamble(_))).count(), 6);
    let hello = network(first).pop().unwrap();
    assert_eq!(hello.len(), 148 + 31);
    let response = network(bob.receive(None, &hello, now)).pop().unwrap();
    assert_eq!(response.len(), 92 + 57);
    assert_eq!(bob.traffic(now).received, 148);
    let packets = network(alice.receive(None, &response, now));
    let later = now + std::time::Duration::from_secs(1);
    assert!(alice.receive(None, &response, later).is_empty());
    assert_eq!(alice.traffic(later).received, 92);
    assert_eq!(alice.rx_age(later), Some(later - now));
    let mut decrypted = vec![];
    for encrypted in packets {
        assert!(!encrypted.windows(8).any(|s| s == &packet[28..]));
        assert_eq!(encrypted.len() % 16, 0);
        decrypted.extend(bob.receive(None, &encrypted, later));
        assert!(bob.receive(None, &encrypted, later).is_empty());
    }
    assert_eq!(
        bob.traffic(later).received,
        148 + 32 + 32 + packet.len().next_multiple_of(16)
    );
    assert_eq!(bob.rx_age(later), Some(std::time::Duration::ZERO));
    assert_eq!(decrypted, vec![Output::Tunnel(packet.clone())]);
    bob.set_rules(vec![]);
    let encrypted = network(alice.send(&packet, now)).pop().unwrap();
    assert!(bob.receive(None, &encrypted, now).is_empty());
}

#[test]
fn after_startup_a_greeting_uses_the_relay_that_brought_the_first_hint() {
    use abyss_mesh::paths::Path;
    use std::time::Duration;
    let now = Instant::now();
    let a = Ipv4Addr::new(100, 65, 0, 1);
    let b = Ipv4Addr::new(100, 65, 0, 2);
    let direct = Path::Direct("192.0.2.1:15000".parse().unwrap());
    let at = |ms| now + Duration::from_millis(ms);
    for asleep in [true, false] {
        let mut alice = Peer::new([9; 32], a, public_key([18; 32]), b, &config(), vec![]).unwrap();
        alice.paths.enable(Path::Relay(2));
        alice.paths.enable(Path::Relay(3));
        if asleep {
            alice.paths.sleep(now);
        }
        assert_eq!(alice.paths.select(now), Some(Path::Relay(2)));
        alice.session_hint(direct, now);
        assert!(alice.tick(at(120)).is_empty(), "no round trip over UDP");
        alice.session_hint(Path::Relay(3), at(125));
        alice.session_hint(Path::Relay(2), at(200));
        assert!(alice.tick(at(224)).is_empty(), "wait for the peer to initiate");
        assert_eq!(network(alice.tick(at(225))).len(), 1);
        assert_eq!(alice.paths.select(at(225)), Some(Path::Relay(3)));
        assert_eq!(alice.paths.sleeping(), asleep);
        assert!(alice.tick(at(400)).is_empty());
    }
}

#[test]
fn crossed_greetings_try_again_when_both_answers_are_lost() {
    use abyss_mesh::paths::Path;
    use std::time::Duration;
    let start = Instant::now();
    let at = |ms| start + Duration::from_millis(ms);
    let a = Ipv4Addr::new(100, 65, 0, 1);
    let b = Ipv4Addr::new(100, 65, 0, 2);
    let mut alice = Peer::new([9; 32], a, public_key([18; 32]), b, &config(), vec![]).unwrap();
    let rules = vec![Rule::parse("udp:443").unwrap()];
    let mut bob = Peer::new([18; 32], b, public_key([9; 32]), a, &config(), rules).unwrap();
    // Both computers have restarted, and no application sends anything.
    let greet = |peer: &mut Peer| {
        peer.paths.enable(Path::Relay(2));
        peer.session_hint(Path::Relay(2), start);
        network(peer.tick(at(100))).pop().unwrap()
    };
    let (from_alice, from_bob) = (greet(&mut alice), greet(&mut bob));
    // Each side answers the other. Both answers get lost.
    assert_eq!(network(bob.receive(None, &from_alice, at(150))).len(), 1);
    assert_eq!(network(alice.receive(None, &from_bob, at(150))).len(), 1);
    assert!(alice.tick(at(5050)).is_empty() && bob.tick(at(5050)).is_empty());
    let hello = network(alice.tick(at(5500))).pop().expect("another attempt");
    assert_eq!(network(bob.tick(at(5500))).len(), 1);
    let answer = network(bob.receive(None, &hello, at(5550))).pop().unwrap();
    for packet in network(alice.receive(None, &answer, at(5600))) {
        bob.receive(None, &packet, at(5650));
    }
    // The tunnel works at once, and there is nothing left to repeat.
    let sent = network(alice.send(&data(a, b), at(5700)));
    assert_eq!(sent.len(), 1);
    assert_eq!(bob.receive(None, &sent[0], at(5750)), [Output::Tunnel(data(a, b))]);
    assert!(alice.tick(at(12000)).is_empty() && bob.tick(at(12000)).is_empty());
}

#[test]
fn a_spoofed_source_cannot_authorize_address_disclosure() {
    let a = Ipv4Addr::new(100, 65, 0, 1);
    let b = Ipv4Addr::new(100, 65, 0, 2);
    let mut alice = Peer::new([9; 32], a, public_key([18; 32]), b, &config(), vec![]).unwrap();
    let now = Instant::now();
    assert!(alice.send(&data(b, b), now).is_empty());
    assert!(!alice.may_disclose_address(now));
    assert!(!alice.send(&data(a, b), now).is_empty());
    assert!(alice.may_disclose_address(now));
    assert!(!alice.may_disclose_address(now + std::time::Duration::from_secs(60)));
    alice.set_rules(vec![Rule::parse("udp:443").unwrap()]);
    assert!(alice.may_disclose_address(now + std::time::Duration::from_secs(60)));
}
