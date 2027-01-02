//! The control plane selects a subset of a local permission, never the reverse.
use abyss_core::StateDir;
use abyss_panel::DeviceCredentials;
use abyss_protocol::Snapshot;
use abyssd::functions::{Change, Function, Local};
use anyhow::Result;
use serde_json::{Value, json};
use std::process::Command;

fn personal(state: &StateDir) -> Result<DeviceCredentials> {
    let enrolled: Value = serde_json::from_slice(include_bytes!(
        "../../../protocol/v1/testdata/device-enrolled.laptop.json"
    ))?;
    let credentials = json!({
        "url":"https://panel.example","signer":enrolled["signer"],"device_id":enrolled["device_id"],
        "network_id":enrolled["network"]["id"],"bearer":enrolled["access_token"],"token_sha256":"a".repeat(64)
    });
    state.write("credentials.json", &serde_json::to_vec(&credentials)?)?;
    Ok(DeviceCredentials::load(state)?)
}

#[test]
fn the_owner_determines_defaults_and_a_bad_permissions_file_fails_closed() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("agent");
    let state = StateDir::open(&path)?;
    assert!(Local::change(&state, None).is_err());
    let mut credentials: Value = serde_json::from_slice(include_bytes!(
        "../../../protocol/v1/testdata/enroll-response.machine.json"
    ))?;
    credentials["url"] = json!("https://panel.example");
    credentials["token_sha256"] = json!("b".repeat(64));
    state.write("credentials.json", &serde_json::to_vec(&credentials)?)?;
    let (all, is_personal) = Local::change(&state, None)?;
    assert_eq!(all.roles(), ["exit_node", "relay", "forwarder", "edge"]);
    assert!(!is_personal);
    let command = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_abyssd"))
            .arg("--state-dir")
            .arg(&path)
            .args(args)
            .output()
    };
    assert!(command(&["functions", "deny", "relay", "exit-node"])?.status.success());
    assert_eq!(Local::change(&state, None)?.0.roles(), ["edge"]);
    assert!(command(&["roles", "allow", "forwarding"])?.status.success());
    assert_eq!(Local::change(&state, None)?.0.roles(), ["forwarder", "edge"]);
    let mut device = personal(&state)?;
    let (none, is_personal) = Local::change(&state, None)?;
    assert!(!none.any() && is_personal);
    assert!(command(&["functions", "allow", "relay-mesh"])?.status.success());
    let local = Local::personal(&state, &device);
    assert_eq!(local.permissions().roles(), ["relay"]);
    device.url = "https://another.example".to_owned();
    assert!(!Local::personal(&state, &device).permissions().any());
    state.write("functions.json", b"{")?;
    assert!(!local.permissions().any());
    assert!(Local::change(&state, None).is_err());
    Ok(())
}

/// The panel and the scripts of administrators still give out the older words.
#[test]
fn a_function_goes_by_its_name_and_by_the_older_words() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("agent");
    let state = StateDir::open(&path)?;
    personal(&state)?;
    for (words, roles) in [
        (&["lighthouse", "relay-mesh"][..], &["relay"][..]),
        (&["transit", "transit-node", "forwarding", "forwarder"], &["forwarder"]),
        (&["domains", "edge"], &["edge"]),
        (&["relay"], &["relay", "forwarder"]),
    ] {
        for word in words {
            for (action, left) in [("allow", roles), ("deny", &[])] {
                let output = Command::new(env!("CARGO_BIN_EXE_abyssd"))
                    .arg("--state-dir")
                    .arg(&path)
                    .args(["functions", action, word])
                    .output()?;
                assert!(output.status.success(), "{action} {word}");
                assert_eq!(Local::change(&state, None)?.0.roles(), left, "{action} {word}");
            }
        }
    }
    Ok(())
}

#[test]
fn every_combination_keeps_only_the_permitted_data_and_a_valid_wire_shape() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let state = StateDir::open(dir.path().join("agent"))?;
    personal(&state)?;
    let mut doc: Value = serde_json::from_slice(include_bytes!("../../../protocol/v1/testdata/config.several.json"))?;
    let edge: Value = serde_json::from_slice(include_bytes!("../../../protocol/v1/testdata/config.edge.json"))?;
    doc["node"]["edge"] = edge["node"]["edge"].clone();
    doc["node"]["roles"] = json!(["exit_node", "relay", "forwarder", "edge"]);
    doc["mesh_device"] = doc["node"]["id"].clone();
    let functions = [
        Function::ExitNode,
        Function::Lighthouse,
        Function::Transit,
        Function::Domains,
    ];
    for mask in 0..16 {
        Local::change(
            &state,
            Some(&Change::Deny {
                functions: vec![Function::All],
            }),
        )?;
        let permitted = functions
            .into_iter()
            .enumerate()
            .filter_map(|(bit, f)| (mask & (1 << bit) != 0).then_some(f))
            .collect();
        let (policy, _) = Local::change(&state, Some(&Change::Allow { functions: permitted }))?;
        let mut snapshot = Snapshot::decode(&serde_json::to_vec(&doc)?)?;
        policy.restrict(&mut snapshot);
        let wire = snapshot.encode()?;
        let saved = Snapshot::decode(&wire)?;
        assert_eq!(snapshot, saved);
        assert_eq!(
            saved.node.as_ref().map(|n| n.roles()).unwrap_or_default(),
            policy.roles()
        );
        assert_eq!(saved.users.is_empty(), mask & 1 == 0);
        assert_eq!(saved.mesh_device, doc["mesh_device"]);
        assert_eq!(saved.generation == 0, mask == 0);
        if let Some(node) = saved.node {
            assert_eq!(node.inbound.is_some(), mask & 1 != 0);
            assert_eq!(node.relay.is_some(), mask & 2 != 0);
            assert_eq!(node.forward.is_some(), mask & 4 != 0);
            assert_eq!(node.edge.is_some(), mask & 8 != 0);
        }
    }
    Ok(())
}
