use abyss_protocol::{DeviceMapAnswer, Error, MapIdentity, VerifiedMap};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use serde_json::{Value, json};
use x25519_dalek::{X25519_BASEPOINT_BYTES, x25519};

fn bytes(value: &Value) -> [u8; 32] {
    URL_SAFE_NO_PAD
        .decode(value.as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap()
}

#[test]
fn signed_map_contract() {
    let data: Value = serde_json::from_slice(include_bytes!("../../../protocol/v1/testdata/map.signed.json")).unwrap();
    let id = MapIdentity {
        network_id: data["device"]["network_id"].as_str().unwrap().into(),
        device_id: data["device"]["id"].as_str().unwrap().into(),
        signer: bytes(&data["signer"]),
        public_key: x25519(bytes(&data["device"]["private_key"]), X25519_BASEPOINT_BYTES),
    };
    for test in data["cases"].as_array().unwrap() {
        let name = &test["name"];
        let answer = DeviceMapAnswer::decode(&serde_json::to_vec(&test["answer"]).unwrap()).unwrap();
        let result = answer.verify(&id, data["now"].as_u64().unwrap(), data["in_force"].as_u64().unwrap());
        match result {
            Ok(VerifiedMap::Gone(_)) => assert_eq!(test["taken"]["gone"], true, "{name}"),
            Ok(VerifiedMap::Active(map)) => {
                let original: Value = serde_json::from_str(&answer.map).unwrap();
                let left_out = original["relays"].as_array().unwrap().len()
                    + original["peers"].as_array().unwrap().len()
                    - map.relays.len()
                    - map.peers.len();
                let peers = map
                    .peers
                    .iter()
                    .map(|p| json!({"name":p.name, "accepts":p.accepts}))
                    .collect::<Vec<_>>();
                let relays = map.relays.iter().map(|r| &r.name).collect::<Vec<_>>();
                let got = json!({"gone":false, "left_out":left_out,"peers":peers,"relays":relays});
                assert_eq!(&got, &test["taken"], "{name}");
            }
            Err(e) => {
                let reason = match e {
                    Error::Expired | Error::TooLong => "expires_at",
                    Error::Older | Error::Ahead => "issued_at",
                    Error::Device => "self",
                    Error::Network => "network",
                    Error::Signature => "signature",
                    Error::Invalid("AmneziaWG settings") => "awg",
                    Error::Schema(_) => "schema",
                    _ => panic!("unexpected {e} for {name}"),
                };
                assert_eq!(test["refused"], reason, "{name}");
            }
        }
    }
}

#[test]
fn every_map_rule() {
    let data: Value = serde_json::from_slice(include_bytes!("../../../protocol/v1/testdata/ports.json")).unwrap();
    let rules = data["rules"].as_array().unwrap();
    let none = data["none"].as_array().unwrap();
    for rule in rules.iter().map(|v| &v["rule"]).chain(none) {
        let mut raw: Value =
            serde_json::from_slice(include_bytes!("../../../protocol/v1/testdata/map.plain.json")).unwrap();
        raw["peers"][0]["accepts"] = json!([rule]);
        let fits = abyss_protocol::DeviceMap::decode(&serde_json::to_vec(&raw).unwrap()).is_ok();
        assert_eq!(
            fits,
            !none.contains(rule) || matches!(rule.as_str(), Some("65536" | "1-65536" | "443-80")),
            "{rule}"
        );
    }
}

fn signed(doc: String) -> (DeviceMapAnswer, MapIdentity) {
    use ed25519_dalek::{Signer, SigningKey};
    let key = SigningKey::from_bytes(&[37; 32]);
    let plain: Value = serde_json::from_str(include_str!("../../../protocol/v1/testdata/map.plain.json")).unwrap();
    let id = MapIdentity {
        signer: key.verifying_key().to_bytes(),
        network_id: plain["network"]["id"].as_str().unwrap().into(),
        device_id: plain["self"]["id"].as_str().unwrap().into(),
        public_key: bytes(&plain["self"]["key"]),
    };
    let signature = key.sign(format!("abyss-map-v1\n{doc}").as_bytes());
    (
        DeviceMapAnswer {
            v: 1,
            revision: "current".into(),
            map: doc,
            signature: URL_SAFE_NO_PAD.encode(signature.to_bytes()),
        },
        id,
    )
}

#[test]
fn duplicate_members_are_invalid_even_when_the_panel_signed_the_original_text() {
    let plain = include_str!("../../../protocol/v1/testdata/map.plain.json");
    let (answer, _) = signed(plain.into());
    let envelope = String::from_utf8(answer.encode().unwrap()).unwrap();
    let twice = envelope.replacen('{', r#"{"\u0076":1,"#, 1);
    assert!(matches!(DeviceMapAnswer::decode(twice.as_bytes()), Err(Error::Json)));
    for twice in [
        plain.replacen('{', r#"{"issued_at":0,"#, 1),
        plain.replacen(r#""name": "desktop""#, r#""\u006eame":"another","name":"desktop""#, 1),
    ] {
        assert_ne!(twice, plain);
        let (answer, id) = signed(twice);
        assert!(matches!(answer.verify(&id, 1798441201, 0), Err(Error::Json)));
        assert_eq!(answer.stored_issued_at(&id), Err(Error::Json));
    }
}

#[test]
fn omissions_are_bounded_redacted_and_do_not_drop_valid_entries() {
    let mut plain: Value = serde_json::from_str(include_str!("../../../protocol/v1/testdata/map.plain.json")).unwrap();
    let peer = plain["peers"][0].clone();
    let relay = plain["relays"][0].clone();
    plain["relays"] = json!([relay, relay]);
    plain["peers"] = json!([peer, peer, {"key":"private text goes here"}]);
    let (a, id) = signed(plain.to_string());
    let (VerifiedMap::Active(map), info) = a.verify_with_omissions(&id, 1798441201, 0).unwrap() else {
        panic!()
    };
    assert_eq!((map.relays.len(), map.peers.len(), info.count), (1, 1, 3));
    assert_eq!(info.reasons.len(), 3);
    assert!(info.reasons[0].starts_with("relays[1]: "));
    assert!(info.reasons[1].starts_with("peers[1]: "));
    assert!(info.reasons[2].starts_with("peers[2]: "));
    assert!(!format!("{info:?}").contains("private text"));
    plain["peers"] = Value::Array(vec![Value::Null; 1005]);
    let (a, id) = signed(plain.to_string());
    let (_, info) = a.verify_with_omissions(&id, 1798441201, 0).unwrap();
    assert_eq!(info.count, 1006);
    assert_eq!(info.reasons.len(), 20);
    assert!(info.reasons[1].contains("more than 999"));
}

#[test]
fn mapped_and_expanded_forwarder_addresses_are_compared_by_ip() {
    let mut plain: Value = serde_json::from_str(include_str!("../../../protocol/v1/testdata/map.plain.json")).unwrap();
    plain["relays"][0]["entrances"] = json!([
        {"address":"::ffff:203.0.113.5","port":443},
        {"address":"2001:db8:0:0:0:0:0:1","port":443},
        {"address":"2001:db8::1","port":443},
        {"address":"2001:db8::1","port":444}
    ]);
    let (a, id) = signed(plain.to_string());
    let (VerifiedMap::Active(map), info) = a.verify_with_omissions(&id, 1798441201, 0).unwrap() else {
        panic!()
    };
    assert_eq!(info.count, 0);
    let entrances = &map.relays[0].entrances;
    assert_eq!(entrances.len(), 2);
    assert_eq!(entrances[0].address, "2001:db8::1");
    assert_eq!(entrances[1].port, 444);
}

#[test]
fn a_relay_with_an_unusable_url_is_left_out() {
    let mut plain: Value =
        serde_json::from_str(include_str!("../../../protocol/v1/testdata/map.websocket.json")).unwrap();
    let path = "/063a61c3-7635-4a78-af4a-64804a13d619";
    for (host, port) in [
        ("relay.example.com", Some(443)),
        ("relay.example.com:8443", Some(8443)),
        ("relay.example.com:65536", None),
        ("-relay.example.com", None),
        ("relay..example.com", None),
        ("203.0.113.5", None),
    ] {
        plain["relays"][1]["url"] = json!(format!("wss://{host}{path}"));
        let (a, id) = signed(plain.to_string());
        let (VerifiedMap::Active(map), info) = a.verify_with_omissions(&id, 1798441201, 0).unwrap() else {
            panic!()
        };
        let got = map.relays.get(1).map(|r| r.websocket().unwrap());
        assert_eq!(got, port.map(|port| ("relay.example.com", port, path)), "{host}");
        assert_eq!(info.count, usize::from(port.is_none()), "{host}");
        assert!(map.relays[0].websocket().is_none());
    }
}
