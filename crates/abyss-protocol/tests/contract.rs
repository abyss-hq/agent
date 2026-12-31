use abyss_protocol::*;
use std::{fs, path::Path};

fn round_trip(name: &str, input: &[u8]) -> Result<Vec<u8>, Error> {
    match name.split('.').next().unwrap() {
        "config" => Snapshot::decode(input)?.encode(),
        "report" => Report::decode(input)?.encode(),
        "enroll-request" => EnrollRequest::decode(input)?.encode(),
        "enroll-response" => EnrollResponse::decode(input)?.encode(),
        "device-code-request" => DeviceCodeRequest::decode(input)?.encode(),
        "device-code-response" => DeviceCodeResponse::decode(input)?.encode(),
        "device-token-request" => DeviceTokenRequest::decode(input)?.encode(),
        "device-token-response" => DeviceTokenResponse::decode(input)?.encode(),
        "device-error" => NodeDeviceError::decode(input)?.encode(),
        "device-join-code-request" => DeviceJoinCodeRequest::decode(input)?.encode(),
        "device-join-code" => DeviceJoinCode::decode(input)?.encode(),
        "device-enroll-request" => DeviceEnrollRequest::decode(input)?.encode(),
        "device-enrolled" => DeviceEnrolled::decode(input)?.encode(),
        "link-request" => LinkRequest::decode(input)?.encode(),
        "link-answer" => LinkAnswer::decode(input)?.encode(),
        "map" => DeviceMap::decode(input)?.encode(),
        _ => panic!("unknown vector {name}"),
    }
}

#[test]
fn wire_examples_round_trip_and_invalid_examples_are_refused() {
    let root = Path::new("../../protocol/v1/testdata");
    for (dir, valid) in [(root.to_owned(), true), (root.join("invalid"), false)] {
        let mut count = 0;
        for file in fs::read_dir(dir).unwrap() {
            let f = file.unwrap();
            let name = f.file_name().into_string().unwrap();
            if !name.ends_with(".json") || matches!(name.as_str(), "ports.json" | "map.signed.json") {
                continue;
            }
            let raw = fs::read(f.path()).unwrap();
            let out = round_trip(&name, &raw);
            assert_eq!(out.is_ok(), valid, "{name} {:?}", out.as_ref().err());
            if let Ok(bytes) = out {
                let value = |b: &[u8]| serde_json::from_slice::<serde_json::Value>(b).unwrap();
                assert!(value(&raw) == value(&bytes), "round trip {name}");
            }
            count += 1;
        }
        assert!(count >= if valid { 30 } else { 100 });
    }
}

#[test]
fn policies_and_credentials_must_survive_reloading_safely() {
    let mut s = Snapshot::decode(include_bytes!("../../../protocol/v1/testdata/config.profiles.json")).unwrap();
    let users = s.users_in_force().to_vec();
    assert!(s.users.is_empty());
    let mut bad = s.clone();
    bad.users = users.clone();
    bad.protected_users.clear();
    assert!(bad.validate().is_err());
    let mut bad = s.clone();
    bad.protected_users[0].uuid = users[1].uuid.clone();
    assert!(bad.validate().is_err());
    let mut bad = s.clone();
    bad.protected_users[0].password.clear();
    assert!(bad.validate().is_err());
    let mut bad = s.clone();
    bad.node.as_mut().unwrap().forwards[0].port = 443;
    assert!(bad.validate().is_err());
    s.node
        .as_mut()
        .unwrap()
        .inbound
        .as_mut()
        .unwrap()
        .outbound
        .site_rules
        .push(SiteRule {
            to: "refuse".into(),
            devices: Some(vec![]),
            names: vec!["example.org".into()],
            ..Default::default()
        });
    let restored = Snapshot::decode(&s.encode().unwrap()).unwrap();
    assert_eq!(restored, s);
    assert_eq!(restored.users_in_force(), users);
    assert!(!format!("{s:?}").contains(&users[0].uuid));
}

#[test]
fn empty_rule_keeps_the_cache_valid_and_disabled_status_is_authoritative() {
    let mut raw: serde_json::Value =
        serde_json::from_slice(include_bytes!("../../../protocol/v1/testdata/config.active.json")).unwrap();
    raw["node"]["status"] = serde_json::json!("disabled");
    raw["node"]["inbound"]["outbound"]["site_rules"] = serde_json::json!([{"to":"allow","exact":[],"devices":[]}]);
    let snap = Snapshot::decode(&serde_json::to_vec(&raw).unwrap()).unwrap();
    let copy = Snapshot::decode(&snap.encode().unwrap()).unwrap();
    assert_eq!(snap, copy);
    assert_eq!(copy.node.unwrap().status, "disabled");
}

#[test]
fn ids_in_a_deny_rule_cannot_silently_miss_the_device() {
    let mut snap = Snapshot::decode(include_bytes!("../../../protocol/v1/testdata/config.profiles.json")).unwrap();
    let inb = snap.node.as_mut().unwrap().inbound.as_mut().unwrap();
    inb.direct_blocked[0].make_ascii_uppercase();
    assert!(snap.validate().is_err());
}

#[test]
fn a_go_forwarder_with_no_upstream_is_canonicalized_only_on_input() {
    let data = include_bytes!("../../../protocol/v1/testdata/invalid/config.forwarder-without-forward.json");
    assert!(Snapshot::decode(data).is_err());
    let snap = Snapshot::from_panel(data).unwrap();
    assert_eq!(snap.node.as_ref().unwrap().forward, Some(None));
    let encoded = snap.encode().unwrap();
    assert_eq!(Snapshot::decode(&encoded).unwrap(), snap);
    let raw: serde_json::Value = serde_json::from_slice(&encoded).unwrap();
    assert_eq!(raw["node"].get("forward"), Some(&serde_json::Value::Null));
    let invalid = include_bytes!("../../../protocol/v1/testdata/invalid/config.forwarder-with-inbound-only.json");
    assert!(Snapshot::from_panel(invalid).is_err());
}
