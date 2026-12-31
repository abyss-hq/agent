use abyss_wire::{
    Key,
    probe::{Keys, Kind, Window},
};
use std::time::Instant;

#[test]
fn go_probe_vectors() {
    let vectors: serde_json::Value = serde_json::from_str(include_str!("vectors/packets.json")).unwrap();
    let key = |id: &str, which: &str| -> Key {
        hex::decode(vectors["keys"][id][which].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap()
    };
    let keys = Keys::new(key("b", "private"), key("a", "public")).unwrap();
    let mut sender = Keys::new(key("a", "private"), key("b", "public")).unwrap();
    for v in vectors["packets"].as_array().unwrap() {
        let packet = hex::decode(v["packet"].as_str().unwrap()).unwrap();
        let plain = hex::decode(v["plain"].as_str().unwrap()).unwrap();

        let mut window = Window::default();
        let now = Instant::now();
        let m = keys.open(16, &packet, &mut window, now).unwrap().unwrap();
        assert_eq!(m.path, plain[2]);
        assert_eq!(m.seq.to_be_bytes(), plain[4..8]);
        assert_eq!(m.sent_ns.to_be_bytes(), plain[24..32]);
        assert_eq!(m.hold_us.to_be_bytes(), plain[32..36]);
        assert_eq!(m.silence_ms.to_be_bytes(), plain[36..40]);
        assert_eq!(usize::from(m.k) * 16, plain.len() + 8);
        match &m.kind {
            Kind::Ping { attempt } => {
                assert_eq!(plain[1], 1);
                assert_eq!(attempt.is_some(), plain[3] & 1 != 0);
                if let Some(id) = attempt {
                    assert_eq!(id.to_be_bytes(), plain[40..48]);
                }
            }
            Kind::Pong { punch, seen } => {
                assert_eq!(plain[1], 2);
                assert_eq!(*punch, plain[3] & 1 != 0);
                assert_eq!(seen.is_some(), plain[3] & 2 != 0);
                if let Some(addr) = seen {
                    assert_eq!(addr.port().to_be_bytes(), plain[57..59]);
                    assert_eq!(addr.is_ipv6(), plain[40] == 6);
                }
            }
            Kind::Call(o) => {
                assert_eq!(plain[1], 3);
                assert_eq!(o.attempt.to_be_bytes(), plain[40..48]);
                assert_eq!(o.answers.to_be_bytes(), plain[48..56]);
                assert_eq!(o.at.to_be_bytes(), plain[56..60]);
                assert_eq!(o.rtt_ms.to_be_bytes(), plain[60..62]);
                assert_eq!(o.nat, plain[62]);
                assert_eq!(o.step as u8, plain[63]);
                assert_eq!(o.addresses.len(), usize::from(plain[64]));
                if !o.addresses.is_empty() {
                    assert_eq!(o.addresses[0], (1, "203.0.113.7:50017".parse().unwrap()));
                    assert_eq!(o.addresses[3], (4, "[2001:db8:1::7]:41641".parse().unwrap()));
                }
            }
        }
        let sealed = sender.seal(16, &m).unwrap();
        assert_eq!(keys.open(16, &sealed, &mut Window::default(), now).unwrap(), Some(m));
        assert!(keys.open(16, &packet, &mut window, now).is_err());
    }
}
