#![cfg(any(unix, windows))]
use abyss_ipc::{Client, Error, MAX_REQUEST, MAX_RESPONSE, Status};
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// Independent of the server feature. Act like a deployed v1 agent.
async fn agent(status: &str, body: String) -> (tempfile::TempDir, Client) {
    let dir = tempfile::tempdir().unwrap();
    #[cfg(unix)]
    let socket = dir.path().join("agent.sock");
    #[cfg(unix)]
    let listener = tokio::net::UnixListener::bind(&socket).unwrap();
    #[cfg(windows)]
    let socket = format!(
        r"\\.\pipe\abyss-test{}",
        dir.path().file_name().unwrap().to_str().unwrap()
    );
    #[cfg(windows)]
    let mut listener = tokio::net::windows::named_pipe::ServerOptions::new()
        .first_pipe_instance(true)
        .create(&socket)
        .unwrap();
    let response = format!(
        "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    tokio::spawn(async move {
        #[cfg(unix)]
        let (mut socket, _) = listener.accept().await.unwrap();
        #[cfg(windows)]
        let socket = {
            listener.connect().await.unwrap();
            &mut listener
        };
        let mut input = [0; 4096];
        let _ = socket.read(&mut input).await.unwrap();
        // A client enforcing the size limit may close before the last byte.
        let _ = socket.write_all(response.as_bytes()).await;
        // A pipe drops what has not been read yet when it closes.
        #[cfg(windows)]
        while socket.read(&mut input).await.is_ok_and(|len| len > 0) {}
    });
    (dir, Client::at(socket).unwrap())
}

#[tokio::test]
async fn accepts_v1_and_only_exports_desktop_fields() {
    let data = json!({
        "kind":"device", "version":"abyssd/0.2.0", "name":"laptop","address":"100.64.0.1",
        "peers":[
            {"name":"desktop", "address":"100.64.0.2", "path":"direct","delay_ms":0.3},
            {"name":"phone", "address":"100.64.0.3", "path":"relay", "relay":"north"},
            {"name":"sleeping", "address":"100.64.0.4", "path":"", "degraded":true, "delay_ms":0}
        ],
        "relays":[
            {"name":"north", "connected":true, "delay_ms":1.25, "extra":"hidden"},
            {"name":"south", "connected":true, "entrance_index":2, "address":"hidden"}
        ],
        "map":{"ended":false, "private":"hidden"}, "mesh":{"public_key":"hidden"}, "device_id":"hidden",
        "internet":{"automatic":true, "selected":"London", "running":false, "kill_switch":true,
            "error":"suspended", "exits":["London"], "future_field":"hidden"}
    });
    let (_dir, client) = agent("200 OK", data.to_string()).await;
    let status = client.status().await.unwrap();
    assert!(!serde_json::to_string(&status).unwrap().contains("hidden"));
    let projected = serde_json::to_value(status.clone().for_desktop()).unwrap();
    assert_eq!(projected["internet"]["error"], "unavailable");
    assert!(!projected.to_string().contains("suspended"));
    let Status::Device(device) = status else {
        panic!("expected device")
    };
    assert_eq!(device.peers[1].relay.as_deref(), Some("north"));
    assert_eq!(device.relays[0].entrance_index, None);
    assert_eq!(device.relays[1].entrance_index, Some(2));
    assert_eq!(device.peers[0].delay_ms, Some(0.3));
    assert!(device.peers[2].degraded);
    let exit = device.internet.unwrap();
    assert!(exit.kill_switch && !exit.running);
    assert_eq!(exit.error.as_deref(), Some("suspended"));
    assert_eq!(exit.selected.as_deref(), Some("London"));
}

#[tokio::test]
async fn supports_waiting_older_and_non_device_agents() {
    let (_dir, client) = agent("200 OK", r#"{"kind":"device"}"#.to_owned()).await;
    let Status::Device(waiting) = client.status().await.unwrap() else {
        panic!("expected device")
    };
    assert!(waiting.peers.is_empty() && waiting.relays.is_empty() && waiting.internet.is_none());
    for (kind, expected) in [("unregistered", Status::Unregistered), ("machine", Status::Machine)] {
        let (_dir, client) = agent("200 OK", json!({"kind":kind, "node_id":"unknown"}).to_string()).await;
        assert_eq!(client.status().await.unwrap(), expected);
    }
}

#[tokio::test]
async fn errors_are_bounded_and_never_quote_input_or_response() {
    for (http, expected) in [
        ("200 OK", Error::InvalidResponse),
        ("403 Forbidden", Error::Denied),
        ("409 Conflict", Error::Refused),
        ("404 Not Found", Error::Unsupported),
        ("302 Found\r\nLocation: https://example.invalid/", Error::Refused),
    ] {
        let (_dir, client) = agent(http, "private-value".to_owned()).await;
        let err = client.status().await.unwrap_err();
        assert_eq!(err, expected);
        assert!(!format!("{err} {err:?}").contains("private-value"));
    }
    let (dir, client) = agent("200 OK", "a".repeat(MAX_RESPONSE + 1)).await;
    assert_eq!(client.status().await.unwrap_err(), Error::ResponseTooLarge);
    drop(dir);
    assert_eq!(
        client.exit_import("x".repeat(MAX_REQUEST + 1)).await,
        Err(Error::RequestTooLarge)
    );
    assert_eq!(client.health().await, Err(Error::Unavailable));
}

#[tokio::test]
async fn reverse_path_filter_errors_explain_the_setting_without_quoting_the_socket() {
    let reply = "Strict reverse path filtering on private-card would drop replies to the agent. \
                 Set net.ipv4.conf.private-card.rp_filter to 2";
    let (_dir, client) = agent("409 Conflict", reply.to_owned()).await;
    let err = client.exit_use("First").await.unwrap_err();
    assert!(err.to_string().contains("rp_filter"));
    assert!(!format!("{err} {err:?}").contains("private-card"));
    for body in [
        format!("{reply}\nprivate-value"),
        reply.replacen("private-card", "eth0", 1),
    ] {
        let (_dir, client) = agent("409 Conflict", body).await;
        assert_eq!(client.exit_auto().await, Err(Error::Refused));
    }
}
