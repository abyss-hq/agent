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
        "device-mesh-request" => DeviceMeshRequest::decode(input)?.encode(),
        "device-join-code-request" => DeviceJoinCodeRequest::decode(input)?.encode(),
        "device-join-code" => DeviceJoinCode::decode(input)?.encode(),
        "device-enroll-request" => DeviceEnrollRequest::decode(input)?.encode(),
        "device-enrolled" => DeviceEnrolled::decode(input)?.encode(),
        "device-call-request" => DeviceCallRequest::decode(input)?.encode(),
        "device-challenge-request" => DeviceChallengeRequest::decode(input)?.encode(),
        "device-calls" => DeviceCalls::decode(input)?.encode(),
        "device-report" => DeviceReport::decode(input)?.encode(),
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
fn a_name_on_the_https_port_has_one_destination() {
    let good = Snapshot::decode(include_bytes!(
        "../../../protocol/v1/testdata/config.forwarder-names.json"
    ))
    .unwrap();
    let refused = |change: fn(&mut SnapshotNode)| {
        let mut bad = good.clone();
        change(bad.node.as_mut().unwrap());
        matches!(bad.validate(), Err(Error::Invalid("forward names")))
    };
    assert!(refused(|n| n.forwards[3].server_names = vec!["www.example.edu".into()]));
    assert!(refused(|n| n.forwards[2].server_names = vec!["www.example.net".into()]));
    assert!(!refused(|n| n.forwards[2].server_names = vec!["www.example.edu".into()]));
    // The names of an exit node on the port are its own.
    let with_exit = |node: &mut SnapshotNode, port| {
        let other = Snapshot::decode(include_bytes!("../../../protocol/v1/testdata/config.active.json")).unwrap();
        let mut inbound = other.node.unwrap().inbound.unwrap();
        inbound.port = port;
        inbound.server_names = vec![node.forwards[0].server_names[0].clone()];
        node.role.clear();
        node.roles = vec!["exit_node".into(), "forwarder".into()];
        node.forward = Some(None);
        node.inbound = Some(inbound);
    };
    let check = |port| {
        let mut snapshot = good.clone();
        with_exit(snapshot.node.as_mut().unwrap(), port);
        snapshot.validate()
    };
    assert!(matches!(check(443), Err(Error::Invalid("forward names"))));
    assert!(check(9443).is_ok());
}

#[test]
fn a_relay_over_websocket_shares_its_port_with_one_listener_of_that_kind() {
    let good = Snapshot::decode(include_bytes!("../../../protocol/v1/testdata/config.websocket.json")).unwrap();
    let node = good.node.as_ref().unwrap();
    let (relay, inbound) = (node.relay.as_ref().unwrap(), node.inbound.as_ref().unwrap());
    assert_eq!(relay.port, inbound.port);
    let refused = |why: &str, change: fn(&mut Inbound, &mut Relay)| {
        let mut bad = good.clone();
        let node = bad.node.as_mut().unwrap();
        change(node.inbound.as_mut().unwrap(), node.relay.as_mut().unwrap());
        assert!(matches!(bad.validate(), Err(Error::Invalid(told)) if told == why));
    };
    // REALITY does not share it, and neither does a second WebSocket.
    refused("relay port", |inbound, _| {
        inbound.transport = Transport {
            kind: "tcp".into(),
            ..Default::default()
        };
    });
    refused("profile port or id", |inbound, _| {
        let path = inbound.transport.path.clone();
        let profile = &mut inbound.profiles[0];
        profile.port = inbound.port;
        profile.transport.kind = "ws".into();
        profile.transport.path = path;
    });
    // A relay with REALITY has the port of an exit node with REALITY.
    refused("shared REALITY listener", |inbound, relay| {
        relay.transport.clear();
        relay.watch = Some(WatchPorts {
            from: 20_000,
            to: 20_023,
        });
        relay.s4 = 17;
        relay.target.clone_from(&inbound.target);
        relay.server_names.clone_from(&inbound.server_names);
        relay.short_ids.clone_from(&inbound.short_ids);
    });
    let mut bad = good.clone();
    let id = bad.node.as_ref().unwrap().relay.as_ref().unwrap().uuid.clone();
    bad.users[0].uuid = id;
    assert!(matches!(bad.validate(), Err(Error::Invalid("relay identity"))));
}

#[test]
fn a_connection_to_a_shared_port_is_for_one_profile() {
    let good = Snapshot::decode(include_bytes!(
        "../../../protocol/v1/testdata/config.profiles-shared.json"
    ))
    .unwrap();
    let shared = |s: &Snapshot| -> Vec<String> {
        let inbound = s.node.as_ref().unwrap().inbound.as_ref().unwrap();
        inbound.with_primary().map(|p| p.id.clone()).collect()
    };
    assert_eq!(shared(&good), ["web", "feed"]);
    let after = |change: &dyn Fn(&mut Inbound)| {
        let mut snapshot = good.clone();
        change(snapshot.node.as_mut().unwrap().inbound.as_mut().unwrap());
        snapshot.validate().map(|()| shared(&snapshot))
    };
    let refused = |change: &dyn Fn(&mut Inbound)| {
        let result = after(change);
        assert!(matches!(result, Err(Error::Invalid("profiles on a shared port"))));
    };
    // The root is above every other path of XHTTP.
    refused(&|i| i.profiles[2].with_primary = true);
    let paths = |a: &str, b: &str| {
        let (a, b) = (a.to_owned(), b.to_owned());
        move |i: &mut Inbound| {
            i.profiles[0].transport.path.clone_from(&a);
            i.profiles[2].transport.path.clone_from(&b);
            i.profiles[2].with_primary = true;
        }
    };
    for (a, b) in [
        ("/feed", "/feed"),
        ("/feed", "/feed/"),
        ("/feed/one", "/feed"),
        ("/", "/"),
    ] {
        refused(&paths(a, b));
    }
    for (a, b) in [("/feed", "/feeds"), ("/feed/one", "/feed/two")] {
        assert_eq!(after(&paths(a, b)).unwrap(), ["web", "feed", "own"]);
    }
    // A service has two methods. The same word can be a path of XHTTP.
    refused(&|i| i.profiles[0].transport.path = "/example.Feed/TunMulti".into());
    refused(&|i| i.profiles[0].transport.path = "/example.Feed/Tun/".into());
    assert!(after(&|i| i.profiles[0].transport.path = "/example.Feed".into()).is_ok());
    let grpc = |i: &mut Inbound| {
        i.transport.kind = "grpc".into();
        i.transport.service_name = "example.Feed".into();
    };
    refused(&grpc);
    // The primary counts while it is paused, and Vision can be a guest of another.
    let mut paused = good.clone();
    let inbound = paused.node.as_mut().unwrap().inbound.as_mut().unwrap();
    grpc(inbound);
    inbound.paused = true;
    paused.protected_users = std::mem::take(&mut paused.users);
    assert!(paused.validate().is_err());
    let vision = |i: &mut Inbound| {
        i.profiles[2].transport = ProfileTransport {
            kind: "tcp".into(),
            ..Default::default()
        };
        i.profiles[2].with_primary = true;
    };
    refused(&vision);
    let guest = after(&|i| {
        vision(i);
        grpc(i);
        i.transport.service_name = "example.Other".into();
    });
    assert_eq!(guest.unwrap(), ["web", "feed", "own"]);
    // Whoever does not ask for it is left alone, and the field means nothing without REALITY.
    let asked = |i: &mut Inbound| i.profiles.iter_mut().for_each(|p| p.with_primary = false);
    assert!(after(&asked).unwrap().is_empty());
    let websocket = after(&|i| {
        i.transport.kind = "ws".into();
        i.transport.path = "/feed".into();
    });
    assert!(websocket.unwrap().is_empty());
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
