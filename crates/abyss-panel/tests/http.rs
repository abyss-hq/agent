use abyss_core::StateDir;
use abyss_panel::{Client, Credentials, DeviceCredentials, Error, HttpPolicy, JoinState, Wireguard};
use abyss_protocol::{LinkRequest, Report};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use serde_json::{Value, json};
use std::time::Duration;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    task::JoinHandle,
};
use uuid::Uuid;

const MACHINE: &str = include_str!("../../../protocol/v1/testdata/enroll-response.machine.json");
const MACHINE_TOKEN: &str = include_str!("../../../protocol/v1/testdata/device-token-response.machine.json");
const DEVICE: &str = include_str!("../../../protocol/v1/testdata/device-enrolled.laptop.json");
const DEVICE_CODE: &str = include_str!("../../../protocol/v1/testdata/device-join-code.laptop.json");
const SERVER_CODE: &str = include_str!("../../../protocol/v1/testdata/device-code-response.machine.json");
const CONFIG: &str = include_str!("../../../protocol/v1/testdata/config.active.json");
const REPORT: &[u8] = include_bytes!("../../../protocol/v1/testdata/report.idle.json");
const LINK: &[u8] = include_bytes!("../../../protocol/v1/testdata/link-request.app.json");
const LINK_REPLY: &str = include_str!("../../../protocol/v1/testdata/link-answer.app.json");

struct Request {
    line: String,
    authorization: Option<String>,
    body: Value,
}

async fn receive(conn: &mut TcpStream) -> Request {
    let mut data = Vec::new();
    while !data.ends_with(b"\r\n\r\n") {
        data.push(conn.read_u8().await.unwrap());
        assert!(data.len() < 16_384);
    }
    let head = String::from_utf8(data).unwrap();
    let header = |name: &str| {
        head.lines()
            .filter_map(|s| s.split_once(": "))
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v)
    };
    let len = header("content-length").unwrap_or("0").parse().unwrap();
    let mut payload = vec![0; len];
    conn.read_exact(&mut payload).await.unwrap();
    let line = head.lines().next().unwrap();
    let path = line.split_whitespace().nth(1).unwrap();
    let body = if len == 0 {
        Value::Null
    } else if path.ends_with("/code") || path.ends_with("/token") {
        assert_eq!(header("content-type"), Some("application/x-www-form-urlencoded"));
        assert!(header("authorization").is_none());
        let fields: Vec<(String, String)> = serde_urlencoded::from_bytes(&payload).unwrap();
        let mut body = json!({});
        for (k, v) in fields {
            assert!(body.get(&k).is_none());
            body[k] = json!(v);
        }
        body
    } else {
        assert_eq!(header("content-type"), Some("application/json"));
        serde_json::from_slice(&payload).unwrap()
    };
    Request {
        line: line.into(),
        authorization: header("authorization").map(str::to_owned),
        body,
    }
}

async fn mock(replies: Vec<String>) -> (String, JoinHandle<Vec<Request>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/base", listener.local_addr().unwrap());
    let task = tokio::spawn(async move {
        let mut got = Vec::new();
        for response in replies {
            let (mut conn, _) = listener.accept().await.unwrap();
            got.push(receive(&mut conn).await);
            conn.write_all(response.as_bytes()).await.unwrap();
        }
        got
    });
    (url, task)
}

fn reply(status: u16, body: &str) -> String {
    format!(
        "HTTP/1.1 {status} Response\r\nConnection: close\r\nContent-Type: application/json\r\n\
         Content-Length: {}\r\n\r\n{body}",
        body.len()
    )
}

fn join_key(url: &str) -> String {
    let json = json!({"v":1,"key":Uuid::new_v4().to_string(),"url":url,"secret":"A".repeat(43)});
    format!("abyss-mj1.{}", URL_SAFE_NO_PAD.encode(json.to_string()))
}

fn dir() -> (tempfile::TempDir, StateDir) {
    let tmp = tempfile::tempdir().unwrap();
    let state = StateDir::open(tmp.path().join("state")).unwrap();
    (tmp, state)
}

fn device_without_key(state: &StateDir, url: &str) {
    let enrolled: Value = serde_json::from_str(DEVICE).unwrap();
    let credentials = json!({
        "url":url, "device_id":enrolled["device_id"], "network_id":enrolled["network"]["id"],
        "bearer":enrolled["access_token"], "signer":enrolled["signer"], "token_sha256":"a".repeat(64),
    });
    state
        .write("credentials.json", credentials.to_string().as_bytes())
        .unwrap();
    state.write("map.json", b"old map").unwrap();
}

#[tokio::test]
async fn only_an_approved_explicit_join_can_restore_a_missing_device_key() {
    let (url, requests) = mock(vec![
        reply(200, DEVICE_CODE),
        reply(400, r#"{"error":"access_denied"}"#),
        reply(200, DEVICE_CODE),
        reply(200, DEVICE),
    ])
    .await;
    let c = Client::new(&url).unwrap();
    let (_tmp, state) = dir();
    let install = state.install_id().unwrap();
    device_without_key(&state, &url);
    let old = state.read("credentials.json").unwrap();
    let explicit = JoinState::explicit(&state);
    assert!(matches!(
        c.join_device(&state, "pc", "v1", |_| panic!()).await,
        Err(Error::Credentials)
    ));
    assert!(matches!(
        c.enroll(explicit, &join_key(&url), "pc", "v1").await,
        Err(Error::WrongRole)
    ));
    let denied = c.try_join_device(explicit, "pc", "v1", |_| Ok(())).await;
    assert!(matches!(denied, Err(Error::Denied)));
    assert!(state.read("wireguard.json").unwrap().is_none());
    assert_eq!(state.read("credentials.json").unwrap(), old);
    assert_eq!(state.read("map.json").unwrap().unwrap(), b"old map");

    c.try_join_device(explicit, "pc", "v1", |_| {
        assert!(state.read("wireguard.json").unwrap().is_none());
        Ok(())
    })
    .await
    .unwrap();
    let key = Wireguard::load(&state).unwrap().public_key();
    assert!(state.read("map.json").unwrap().is_none());
    assert!(DeviceCredentials::load(&state).is_ok());
    let requests = requests.await.unwrap();
    assert!(requests.iter().all(|r| r.body["install_id"] == install));
    assert_ne!(requests[0].body["public_key"], requests[2].body["public_key"]);
    assert_eq!(requests[2].body["public_key"], URL_SAFE_NO_PAD.encode(key));
}

#[tokio::test]
async fn server_recovery_requires_unambiguous_state_and_an_explicit_code_or_key() {
    let (url, requests) = mock(vec![
        reply(403, ""),
        reply(200, MACHINE),
        reply(200, SERVER_CODE),
        reply(200, MACHINE_TOKEN),
    ])
    .await;
    let c = Client::new(&url).unwrap();
    let key = join_key(&url);
    let (_tmp, state) = dir();
    let install = state.install_id().unwrap();
    let explicit = JoinState::explicit(&state);
    let broken = br#"{"url":"truncated"#;
    state.write("credentials.json", broken).unwrap();
    assert!(matches!(
        c.enroll(explicit, &key, "node", "v1").await,
        Err(Error::Credentials)
    ));
    state.write("snapshot.json", CONFIG.as_bytes()).unwrap();
    state.write("map.json", b"old map").unwrap();
    assert!(matches!(
        c.enroll(explicit, &key, "node", "v1").await,
        Err(Error::Credentials)
    ));
    state.remove("map.json").unwrap();
    assert!(matches!(
        c.enroll(&state, &key, "node", "v1").await,
        Err(Error::Credentials)
    ));
    assert!(matches!(
        c.try_join_device(explicit, "node", "v1", |_| panic!()).await,
        Err(Error::WrongRole)
    ));
    assert!(matches!(
        c.enroll(explicit, &key, "node", "v1").await,
        Err(Error::Http { status: 403, .. })
    ));
    assert_eq!(state.read("credentials.json").unwrap().unwrap(), broken);
    assert_eq!(state.read("snapshot.json").unwrap().unwrap(), CONFIG.as_bytes());
    assert!(c.enroll(explicit, &key, "node", "v1").await.unwrap().joined_by(&key));
    assert!(state.read("snapshot.json").unwrap().is_none());
    state.write("credentials.json", broken).unwrap();
    state.write("reality.key", b"old key").unwrap();
    c.try_join(explicit, "node", "v1", |_| Ok(())).await.unwrap();
    assert!(Credentials::load(&state).is_ok());
    assert!(state.read("reality.key").unwrap().is_none());
    assert!(requests.await.unwrap().iter().all(|r| r.body["install_id"] == install));
}

#[tokio::test]
async fn corrupt_device_credentials_cannot_turn_a_computer_into_a_server() {
    let (url, requests) = mock(vec![reply(200, DEVICE_CODE), reply(200, DEVICE)]).await;
    let c = Client::new(&url).unwrap();
    let (_tmp, state) = dir();
    let explicit = JoinState::explicit(&state);
    let key = json!({"private_key":URL_SAFE_NO_PAD.encode([1;32]), "listen_port": 25000});
    state.write("wireguard.json", key.to_string().as_bytes()).unwrap();
    state.write("credentials.json", b"{").unwrap();
    assert!(matches!(
        c.try_join(explicit, "pc", "v1", |_| panic!()).await,
        Err(Error::WrongRole)
    ));
    c.try_join_device(explicit, "pc", "v1", |_| Ok(())).await.unwrap();
    assert!(DeviceCredentials::load(&state).is_ok());
    assert_eq!(
        state.read("wireguard.json").unwrap().unwrap(),
        key.to_string().as_bytes()
    );
    let public_key = Wireguard::load(&state).unwrap().public_key();
    assert_eq!(
        requests.await.unwrap()[0].body["public_key"],
        URL_SAFE_NO_PAD.encode(public_key)
    );
}

#[tokio::test]
async fn concurrent_restore_wins_over_a_late_approval() {
    let (url, requests) = mock(vec![
        reply(200, DEVICE_CODE),
        reply(200, DEVICE),
        reply(200, SERVER_CODE),
        reply(200, MACHINE_TOKEN),
    ])
    .await;
    let c = Client::new(&url).unwrap();
    let (_tmp, state) = dir();
    device_without_key(&state, &url);
    let old = state.read("credentials.json").unwrap();
    let key = json!({"private_key":URL_SAFE_NO_PAD.encode([2;32]), "listen_port": 25000});
    let result = c
        .try_join_device(JoinState::explicit(&state), "pc", "v1", |_| {
            let _lock = state.lock()?;
            state.write("wireguard.json", key.to_string().as_bytes())?;
            Ok(())
        })
        .await;
    assert!(matches!(result, Err(Error::Changed)));
    assert_eq!(
        state.read("wireguard.json").unwrap().unwrap(),
        key.to_string().as_bytes()
    );
    assert_eq!(state.read("map.json").unwrap().unwrap(), b"old map");
    assert_eq!(state.read("credentials.json").unwrap(), old);

    let (_tmp, state) = dir();
    state.write("credentials.json", b"{").unwrap();
    state.write("snapshot.json", CONFIG.as_bytes()).unwrap();
    let mut restored: Value = serde_json::from_str(MACHINE).unwrap();
    restored["url"] = json!(url);
    restored["token_sha256"] = json!("b".repeat(64));
    let result = c
        .try_join(JoinState::explicit(&state), "node", "v1", |_| {
            let _lock = state.lock()?;
            state.write("credentials.json", restored.to_string().as_bytes())?;
            Ok(())
        })
        .await;
    assert!(matches!(result, Err(Error::Changed)));
    assert_eq!(
        state.read("credentials.json").unwrap().unwrap(),
        restored.to_string().as_bytes()
    );
    assert_eq!(state.read("snapshot.json").unwrap().unwrap(), CONFIG.as_bytes());
    assert_eq!(requests.await.unwrap().len(), 4);
}

#[cfg(unix)]
#[tokio::test]
async fn recovery_never_treats_an_unsafe_key_or_credentials_file_as_missing() {
    use std::{
        fs,
        os::unix::fs::{PermissionsExt, symlink},
    };
    let url = "http://127.0.0.1:1";
    let c = Client::new(url).unwrap();
    let (tmp, state) = dir();
    device_without_key(&state, url);
    let explicit = JoinState::explicit(&state);
    state.remove("map.json").unwrap();
    symlink("nowhere", tmp.path().join("state/map.json")).unwrap();
    assert!(matches!(
        c.try_join_device(explicit, "pc", "v1", |_| panic!()).await,
        Err(Error::State(_))
    ));
    state.remove("map.json").unwrap();
    let path = tmp.path().join("state/wireguard.json");
    for link in [true, false] {
        if link {
            symlink("nowhere", &path).unwrap();
        } else {
            state.write("wireguard.json", b"broken").unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        }
        assert!(matches!(
            c.try_join_device(explicit, "pc", "v1", |_| panic!()).await,
            Err(Error::State(_))
        ));
        fs::remove_file(&path).unwrap();
    }
    state.write("wireguard.json", b"broken").unwrap();
    assert!(matches!(
        c.try_join_device(explicit, "pc", "v1", |_| panic!()).await,
        Err(Error::Credentials)
    ));
    state.remove("credentials.json").unwrap();
    state.write("map.json", b"saved map").unwrap();
    assert!(matches!(
        c.enroll(explicit, &join_key(url), "node", "v1").await,
        Err(Error::WrongRole)
    ));
    symlink("nowhere", tmp.path().join("state/credentials.json")).unwrap();
    assert!(matches!(
        c.try_join_device(explicit, "pc", "v1", |_| panic!()).await,
        Err(Error::State(_))
    ));
    assert_eq!(state.read("wireguard.json").unwrap().unwrap(), b"broken");
}

#[test]
fn refuse_untrusted_targets_and_tls_downgrades() {
    for bad in [
        "file:///etc/hosts",
        "http://panel.example.com",
        "http://10.0.0.1",
        "https://user@server",
        "https://server?token=invalid",
        "https://server#url",
        "https://server:0",
        "https://panel.example\n.com",
    ] {
        assert!(Client::new(bad).is_err(), "{bad}");
    }
    assert!(Client::configured("https://example.com", Some(b"untrusted"), HttpPolicy::Loopback).is_err());
    assert!(Client::join_key_url("abyss-mj1.untrusted", HttpPolicy::Loopback).is_err());
    assert_eq!(
        Client::new("HTTPS://Panel.Example:443/base/").unwrap().url(),
        "https://panel.example/base"
    );
}

#[tokio::test]
async fn machine_key_config_usage_and_edge_links() {
    let (url, task) = mock(vec![
        reply(200, MACHINE),
        reply(200, CONFIG),
        reply(204, ""),
        reply(204, ""),
        reply(200, LINK_REPLY),
    ])
    .await;
    let (_tmp, dir) = dir();
    let key = join_key(&url);
    let c = Client::new(&Client::join_key_url(&key, HttpPolicy::Loopback).unwrap()).unwrap();
    let auth = c.enroll(&dir, &key, "server", "abyssd/0.1").await.unwrap();
    let stored = Credentials::load(&dir).unwrap();
    assert!(stored.joined_by(&key));
    assert!(!stored.joined_by("another"));
    assert!(stored.same_identity(&auth));
    let snap = c.config(&stored.bearer, None).await.unwrap().unwrap();
    assert_eq!(snap.users.len(), 2);
    assert!(c.config(&stored.bearer, Some(&snap.revision)).await.unwrap().is_none());
    c.report(&stored.bearer, &Report::decode(REPORT).unwrap())
        .await
        .unwrap();
    let (link, _) = c
        .links_with_budget(&stored.bearer, &LinkRequest::decode(LINK).unwrap(), || Some(()))
        .await
        .unwrap();
    assert_eq!(link.status, 200);
    let got = task.await.unwrap();
    assert_eq!(got[0].body["install_id"], dir.install_id().unwrap());
    assert_eq!(got[0].body["token"], key);
    assert!(got[0].authorization.is_none());
    for (index, path) in ["enroll", "config", "config?after=0b0f6f0e.42", "report", "links"]
        .iter()
        .enumerate()
    {
        let method = if path.starts_with("config") { "GET" } else { "POST" };
        assert_eq!(got[index].line, format!("{method} /base/api/node/v1/{path} HTTP/1.1"));
        if index > 0 {
            assert_eq!(
                got[index].authorization.as_deref(),
                Some(format!("Bearer {}", stored.bearer).as_str())
            );
        }
    }
    assert_eq!(got[3].body, serde_json::from_slice::<Value>(REPORT).unwrap());
    assert_eq!(got[4].body, serde_json::from_slice::<Value>(LINK).unwrap());
    dir.write("snapshot.json", CONFIG.as_bytes()).unwrap();
    auth.forget(&dir).unwrap();
    assert!(dir.read("credentials.json").unwrap().is_none());
    assert!(dir.read("snapshot.json").unwrap().is_none());
    assert!(dir.read("install_id").unwrap().is_some());
}

#[tokio::test]
async fn server_code_is_redeemed_without_logging_secrets() {
    let (url, task) = mock(vec![reply(200, SERVER_CODE), reply(200, MACHINE_TOKEN)]).await;
    let c = Client::new(&url).unwrap();
    let (_tmp, state) = dir();
    let credentials = tokio::time::timeout(
        Duration::from_secs(3),
        c.join(&state, "demo", "abyssd/1+dev", |code| {
            assert_eq!(code.user_code, "WDJBMJHT");
            assert!(code.verification_uri.ends_with("?code=WDJBMJHT"));
        }),
    )
    .await
    .expect("first poll must be immediate")
    .unwrap();
    let reqs = task.await.unwrap();
    assert_eq!(reqs[0].line, "POST /base/api/node/v1/enroll/code HTTP/1.1");
    assert_eq!(reqs[1].line, "POST /base/api/node/v1/enroll/token HTTP/1.1");
    let id = state.install_id().unwrap();
    let code: Value = serde_json::from_str(SERVER_CODE).unwrap();
    assert_eq!(
        reqs[0].body,
        json!({
            "client_id":"abyssd", "install_id":id, "hostname":"demo", "version":"abyssd/1+dev"
        })
    );
    assert_eq!(
        reqs[1].body,
        json!({
            "client_id":"abyssd", "install_id":id,
            "grant_type":"urn:ietf:params:oauth:grant-type:device_code", "device_code":code["device_code"]
        })
    );
    assert!(credentials.joined_by(code["device_code"].as_str().unwrap()));
    assert_eq!(
        credentials.bearer,
        serde_json::from_str::<Value>(MACHINE_TOKEN).unwrap()["access_token"]
    );
    assert_eq!(Credentials::load(&state).unwrap().bearer, credentials.bearer);
    assert!(matches!(
        c.join_device(&state, "demo", "v1", |_| {}).await,
        Err(Error::WrongRole)
    ));
}

#[tokio::test]
async fn token_errors_are_terminal_and_redacted() {
    let (_tmp, state) = dir();
    for (code, expected) in [
        ("expired_token", Error::Expired),
        ("access_denied", Error::Denied),
        ("invalid_grant", Error::Enrollment),
    ] {
        let body = json!({"error":code,"error_description":"SENSITIVE"});
        let (url, task) = mock(vec![reply(200, SERVER_CODE), reply(400, &body.to_string())]).await;
        let c = Client::new(&url).unwrap();
        let result = tokio::time::timeout(Duration::from_secs(3), c.join(&state, "demo", "v1", |_| {}))
            .await
            .expect("terminal OAuth error must stop polling");
        let error = result.err().unwrap();
        assert_eq!(error.to_string(), expected.to_string());
        assert!(!format!("{error:?}").contains("SENSITIVE"));
        assert_eq!(task.await.unwrap().len(), 2);
        assert!(state.read("credentials.json").unwrap().is_none());
    }
}

#[tokio::test]
async fn slow_down_cannot_extend_the_code_lifetime() {
    let mut pending = serde_json::from_str::<Value>(SERVER_CODE).unwrap();
    pending["expires_in"] = json!(1);
    pending["interval"] = json!(1);
    let (url, task) = mock(vec![
        reply(200, &pending.to_string()),
        reply(400, r#"{"error":"slow_down"}"#),
    ])
    .await;
    let c = Client::new(&url).unwrap();
    let (_tmp, state) = dir();
    let result = tokio::time::timeout(Duration::from_secs(3), c.join(&state, "demo", "v1", |_| {}))
        .await
        .expect("expiry must interrupt the extended wait");
    assert!(matches!(result, Err(Error::Expired)));
    assert_eq!(task.await.unwrap().len(), 2);
    assert!(state.read("credentials.json").unwrap().is_none());
}

#[tokio::test]
async fn oauth_rejects_bad_documents_before_display_or_storage() {
    let (_tmp, state) = dir();
    let mut code = serde_json::from_str::<Value>(SERVER_CODE).unwrap();
    code.as_object_mut().unwrap().remove("interval");
    for bad in [code.to_string(), SERVER_CODE.replace("https://", "https://SENSITIVE@")] {
        let (url, task) = mock(vec![reply(200, &bad)]).await;
        let c = Client::new(&url).unwrap();
        assert!(c.join(&state, "demo", "v1", |_| panic!("unsafe prompt")).await.is_err());
        assert_eq!(task.await.unwrap().len(), 1);
    }
    let mut mesh = serde_json::from_str::<Value>(DEVICE_CODE).unwrap();
    mesh["verification_uri_complete"] = json!("https://panel.example.com/device?code=WDJBMJHT");
    let (url, task) = mock(vec![reply(200, &mesh.to_string())]).await;
    let c = Client::new(&url).unwrap();
    assert!(
        c.join_device(&state, "demo", "v1", |_| panic!("unsafe mesh prompt"))
            .await
            .is_err()
    );
    assert_eq!(task.await.unwrap().len(), 1);
    for bad in [
        MACHINE_TOKEN.replace("Bearer", "bearer"),
        MACHINE_TOKEN.replace("\"v\": 1", "\"v\": 2"),
    ] {
        let (url, task) = mock(vec![reply(200, SERVER_CODE), reply(200, &bad)]).await;
        let c = Client::new(&url).unwrap();
        assert!(matches!(
            c.join(&state, "demo", "v1", |_| {}).await,
            Err(Error::Protocol(_))
        ));
        assert_eq!(task.await.unwrap().len(), 2);
        assert!(state.read("credentials.json").unwrap().is_none());
    }
}

#[tokio::test]
async fn oversized_token_responses_do_not_trigger_transport_retries() {
    let (_tmp, state) = dir();
    for response in [
        "HTTP/1.1 200 OK\r\nContent-Length: 65537\r\n\r\n".into(),
        format!(
            "HTTP/1.1 400 Invalid\r\nTransfer-Encoding: chunked\r\n\r\n10001\r\n{}\r\n0\r\n\r\n",
            "a".repeat(65537)
        ),
    ] {
        let (url, task) = mock(vec![reply(200, SERVER_CODE), response]).await;
        let c = Client::new(&url).unwrap();
        let result = tokio::time::timeout(Duration::from_secs(3), c.join(&state, "demo", "v1", |_| {})).await;
        assert!(matches!(result, Ok(Err(Error::TooLarge))));
        assert_eq!(task.await.unwrap().len(), 2);
        assert!(state.read("credentials.json").unwrap().is_none());
    }
}

#[tokio::test]
async fn device_key_and_installation_are_stable_across_pending_approval() {
    let (url, task) = mock(vec![
        reply(200, &DEVICE_CODE.replace("\"interval\": 5", "\"interval\": 1")),
        reply(400, r#"{"error":"authorization_pending"}"#),
        reply(200, DEVICE),
        reply(204, ""),
    ])
    .await;
    let c = Client::new(&url).unwrap();
    let (_tmp, state) = dir();
    let credentials = c
        .join_device(&state, "laptop", "v1", |code| {
            assert_eq!(code.verification_uri, "https://panel.example.com/device");
            assert!(Wireguard::load(&state).is_ok());
            assert!(state.read("install_id").unwrap().is_some());
        })
        .await
        .unwrap();
    let loaded = DeviceCredentials::load(&state).unwrap();
    assert!(credentials.same_identity(&loaded));
    assert!(c.device_map(&loaded.bearer, Some("r1"), "v1").await.unwrap().is_none());
    let key = Wireguard::load(&state).unwrap();
    let file = state.read("wireguard.json").unwrap().unwrap();
    let stored: Value = serde_json::from_slice(&file).unwrap();
    assert!(stored["private_key"] == URL_SAFE_NO_PAD.encode(key.private_key));
    assert_eq!(stored["listen_port"], key.listen_port);
    let requests = task.await.unwrap();
    assert_eq!(requests[0].line, "POST /base/api/node/v1/devices/code HTTP/1.1");
    let id = state.install_id().unwrap();
    let code: Value = serde_json::from_str(DEVICE_CODE).unwrap();
    assert_eq!(
        requests[0].body,
        json!({
            "client_id":"abyssd", "install_id":id, "hostname":"laptop", "version":"v1",
            "public_key":URL_SAFE_NO_PAD.encode(key.public_key())
        })
    );
    assert_eq!(requests[1].line, "POST /base/api/node/v1/devices/token HTTP/1.1");
    assert_eq!(
        requests[1].body,
        json!({
            "client_id":"abyssd", "install_id":id,
            "grant_type":"urn:ietf:params:oauth:grant-type:device_code", "device_code":code["device_code"]
        })
    );
    assert_eq!(requests[1].line, requests[2].line);
    assert_eq!(requests[1].body, requests[2].body);
    assert_eq!(
        requests[3].line,
        "GET /base/api/node/v1/devices/map?after=r1&version=v1 HTTP/1.1"
    );
    assert!(requests[..3].iter().all(|r| r.authorization.is_none()));
    assert!(matches!(
        c.join(&state, "demo", "v1", |_| {}).await,
        Err(Error::WrongRole)
    ));
}

#[test]
fn malformed_wireguard_keys_are_rejected() {
    let (_tmp, state) = dir();
    let valid = URL_SAFE_NO_PAD.encode([255; 32]);
    for key in [
        URL_SAFE_NO_PAD.encode([0; 32]),
        URL_SAFE_NO_PAD.encode([1; 31]),
        URL_SAFE_NO_PAD.encode([1; 33]),
        format!("{valid}="),
        valid.replace('_', "/"),
    ] {
        let file = json!({"private_key": key, "listen_port": 51820});
        state.write("wireguard.json", file.to_string().as_bytes()).unwrap();
        assert!(matches!(Wireguard::load(&state), Err(Error::Credentials)));
    }
}

#[tokio::test]
async fn bounded_errors_no_redirect_and_retry_after() {
    let (url, task) = mock(vec![
        "HTTP/1.1 307 Redirect\r\nLocation: /private\r\nContent-Length: 0\r\n\r\n".into(),
        "HTTP/1.1 429 Slow\r\nRetry-After: 120\r\nContent-Length: 0\r\n\r\n".into(),
        "HTTP/1.1 200 OK\r\nContent-Length: 67108865\r\n\r\n".into(),
        reply(200, "{\"v\":\"SENSITIVE\"}"),
        reply(401, "SENSITIVE"),
    ])
    .await;
    let c = Client::new(&url).unwrap();
    for expected in [Some(307), Some(429), None, None, Some(401)] {
        let err = c.config("SENSITIVE", None).await.unwrap_err();
        assert_eq!(err.status(), expected);
        assert!(!format!("{err:?} {err}").contains("SENSITIVE"));
        if expected == Some(429) {
            assert_eq!(err.retry_delay(1), Duration::from_secs(120));
        }
    }
    assert!(task.await.unwrap().iter().all(|r| r.line.contains("/config ")));
}

#[tokio::test]
async fn only_a_confirmed_deletion_is_terminal() {
    let auth: Value = serde_json::from_str(MACHINE).unwrap();
    let token = auth["bearer"].as_str().unwrap();
    let mut responses = vec![reply(410, ""); 3];
    for _ in 0..10 {
        responses.extend([reply(401, ""), reply(410, "")]);
    }
    let (url, task) = mock(responses).await;
    let c = Client::new(&url).unwrap();
    assert!(matches!(c.config(token, None).await, Err(Error::Unconfirmed)));
    assert!(matches!(c.config(token, None).await, Err(Error::Deleted)));
    let reqs = task.await.unwrap();
    for (i, r) in reqs[3..].iter().enumerate() {
        let sent = r.authorization.as_ref().unwrap().strip_prefix("Bearer ").unwrap();
        assert!(sent.starts_with(&token[..47]));
        assert_eq!(sent == token, i % 2 == 1);
    }
}

/// Accept one rejected TLS connection followed by an authenticated request.
async fn tls_panel() -> (String, String, JoinHandle<()>) {
    use std::sync::Arc;
    use tokio_rustls::{
        TlsAcceptor,
        rustls::{ServerConfig, crypto::ring, pki_types::PrivateKeyDer},
    };
    let identity = rcgen::generate_simple_self_signed(vec!["127.0.0.1".into()]).unwrap();
    let ca = identity.cert.pem();
    #[allow(deprecated)]
    let provider = ring::default_provider();
    let config = ServerConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![identity.cert.der().clone()],
            PrivateKeyDer::Pkcs8(identity.signing_key.serialize_der().into()),
        )
        .unwrap();
    let acceptor = TlsAcceptor::from(Arc::new(config));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = format!("https://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move {
        let (conn, _) = listener.accept().await.unwrap();
        assert!(acceptor.accept(conn).await.is_err());
        let (conn, _) = listener.accept().await.unwrap();
        let mut tls = acceptor.accept(conn).await.unwrap();
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            head.push(tls.read_u8().await.unwrap());
            assert!(head.len() < 16_384);
        }
        assert!(
            String::from_utf8(head)
                .unwrap()
                .starts_with("GET /api/node/v1/config HTTP/1.1")
        );
        tls.write_all(reply(200, CONFIG).as_bytes()).await.unwrap();
        tls.shutdown().await.unwrap();
    });
    (address, ca, server)
}

#[tokio::test]
async fn private_ca_is_required_before_an_https_request_can_leave() {
    let (address, ca, server) = tls_panel().await;
    let default = Client::new(&address).unwrap();
    assert!(matches!(default.config("secret", None).await, Err(Error::Transport)));
    let client = Client::configured(&address, Some(ca.as_bytes()), HttpPolicy::Loopback).unwrap();
    let snap = client.config("secret", None).await.unwrap().unwrap();
    assert_eq!(snap.generation, 42);
    server.await.unwrap();
}

#[cfg(unix)]
#[tokio::test]
async fn device_connector_keeps_both_tls_trust_and_the_panel_name() {
    use tokio::net::UnixListener;

    // The forwarder always connects to 127.0.0.1. A different name in
    // the URL must still fail even with the right CA in the client.
    for wrong_name in [false, true] {
        let (address, ca, server) = tls_panel().await;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("tls");
        let socket = UnixListener::bind(&path).unwrap();
        let endpoint = address.strip_prefix("https://").unwrap().to_owned();
        let forward = tokio::spawn(async move {
            for _ in 0..2 {
                let (mut local, _) = socket.accept().await.unwrap();
                let mut remote = TcpStream::connect(&endpoint).await.unwrap();
                let _ = tokio::io::copy_bidirectional(&mut local, &mut remote).await;
            }
        });
        let policy = HttpPolicy::HttpsOnly;
        assert!(Client::via_socket("http://127.0.0.1", None, policy, &path).is_err());
        let bad = if wrong_name {
            Client::via_socket("https://wrong.example", Some(ca.as_bytes()), policy, &path)
        } else {
            Client::via_socket(&address, None, policy, &path)
        }
        .unwrap();
        assert!(matches!(bad.config("test", None).await, Err(Error::Transport)));
        let good = Client::via_socket(&address, Some(ca.as_bytes()), policy, &path).unwrap();
        assert_eq!(good.config("test", None).await.unwrap().unwrap().generation, 42);
        server.await.unwrap();
        drop(good);
        forward.await.unwrap();
    }
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn system_trust_applies_until_a_panel_bundle_replaces_it() {
    const LAB: &str = "ABYSS_TEST_SYSTEM_TRUST";
    if let Ok(addr) = std::env::var(LAB) {
        let port: u16 = addr.parse().unwrap();
        let address = format!("https://127.0.0.1:{port}");
        let other = rcgen::generate_simple_self_signed(vec!["127.0.0.1".into()]).unwrap();
        let restricted = Client::configured(&address, Some(other.cert.pem().as_bytes()), HttpPolicy::Loopback).unwrap();
        assert!(matches!(restricted.config("test", None).await, Err(Error::Transport)));
        let default = Client::new(&address).unwrap();
        assert_eq!(default.config("test", None).await.unwrap().unwrap().generation, 42);
        return;
    }
    let (address, pem, server) = tls_panel().await;
    let dir = tempfile::tempdir().unwrap();
    let ca = dir.path().join("roots.pem");
    std::fs::write(&ca, pem).unwrap();
    // Only the child process sees the temporary system root.
    let result = tokio::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "system_trust_applies_until_a_panel_bundle_replaces_it"])
        .env(LAB, address.rsplit_once(':').unwrap().1)
        .env("SSL_CERT_FILE", ca)
        .env_remove("SSL_CERT_DIR")
        .output()
        .await
        .unwrap();
    assert!(result.status.success(), "{}", String::from_utf8_lossy(&result.stdout));
    server.await.unwrap();
}

#[tokio::test]
async fn a_previous_bearer_cannot_discard_a_rejoined_machine() {
    let mut next: Value = serde_json::from_str(MACHINE).unwrap();
    next["bearer"] = json!(format!(
        "abyss-mk1-{}-{}",
        next["machine_id"].as_str().unwrap(),
        "A".repeat(43)
    ));
    let (url, task) = mock(vec![reply(200, MACHINE), reply(200, &next.to_string())]).await;
    let (_tmp, dir) = dir();
    let client = Client::new(&url).unwrap();
    let token = join_key(&url);
    let first = client.enroll(&dir, &token, "node", "v1").await.unwrap();
    dir.write("snapshot.json", CONFIG.as_bytes()).unwrap();
    let fresh = client.enroll(&dir, &token, "node", "v1").await.unwrap();
    assert!(first.same_identity(&fresh));
    assert_ne!(first.bearer, fresh.bearer);
    assert!(matches!(first.forget(&dir), Err(Error::Changed)));
    assert_eq!(Credentials::load(&dir).unwrap().bearer, fresh.bearer);
    assert_eq!(dir.read("snapshot.json").unwrap().unwrap(), CONFIG.as_bytes());
    assert!(matches!(
        client
            .enroll(&dir, &join_key("https://unrelated.example.org"), "node", "v1")
            .await,
        Err(Error::JoinKey)
    ));
    task.await.unwrap();
}

#[test]
fn plaintext_is_opt_in_and_limited_to_literal_addresses() {
    use abyss_panel::HttpPolicy;
    for address in [
        "127.0.0.1",
        "[::1]",
        "192.168.1.1",
        "10.1.2.3",
        "172.31.5.4",
        "[fd00::1]",
        "[::ffff:10.1.2.3]",
    ] {
        let url = format!("http://{address}:4590/");
        assert!(HttpPolicy::HttpsOnly.normalize(&url).is_err());
        assert!(HttpPolicy::Private.normalize(&url).is_ok(), "{url}");
    }
    for address in [
        "localhost",
        "panel",
        "127.1",
        "[fe80::1]",
        "100.64.0.1",
        "169.254.169.254",
        "172.32.1.1",
        "8.8.8.8",
    ] {
        let url = format!("http://{address}:4590/");
        assert!(HttpPolicy::Private.normalize(&url).is_err(), "{url}");
    }
}

#[tokio::test]
async fn panel_clock_only_tracks_valid_http_dates_across_clones() {
    let date = httpdate::fmt_http_date(std::time::SystemTime::now() - Duration::from_secs(120));
    let (base, server) = mock(vec![
        format!("HTTP/1.1 204 OK\r\nDate: {date}\r\nConnection: close\r\n\r\n"),
        reply(204, ""),
    ])
    .await;
    let c = Client::new(&base).unwrap();
    assert_eq!(c.ahead_ms(), None);
    c.clone().config("unused", None).await.unwrap();
    let offset = c.ahead_ms().unwrap();
    assert!((120_000..130_000).contains(&offset));
    c.config("unused", None).await.unwrap();
    assert_eq!(c.ahead_ms(), Some(offset));
    server.await.unwrap();
}

#[tokio::test]
async fn calls_go_to_a_named_device_and_come_from_one() {
    let (from, sealed) = ("0f0aa2a5-8a3f-4d55-9f5e-9d9a3c1f4b21", vec![7; 96]);
    let text = URL_SAFE_NO_PAD.encode(&sealed);
    let calls = json!({"calls":[{"from":from,"call":text}]}).to_string();
    let (url, server) = mock(vec![
        reply(204, ""),
        reply(200, &calls),
        reply(204, ""),
        reply(200, r#"{"calls":[{"from":"somebody","call":"x"}]}"#),
        reply(404, ""),
    ])
    .await;
    let panel = Client::new(&url).unwrap();
    assert!(panel.device_calls("bearer", false).await.unwrap().is_empty());
    assert_eq!(
        panel.device_calls("bearer", true).await.unwrap(),
        [(from.to_owned(), sealed.clone())]
    );
    panel.device_call("bearer", from, &sealed).await.unwrap();
    assert!(panel.device_calls("bearer", true).await.is_err());
    let older = panel.device_calls("bearer", false).await.unwrap_err();
    assert_eq!(older.status(), Some(404));
    // Neither is sent: the panel would only refuse it.
    assert!(panel.device_call("bearer", "somebody", &sealed).await.is_err());
    assert!(panel.device_call("bearer", from, &[7; 400]).await.is_err());
    let requests = server.await.unwrap();
    let lines: Vec<_> = requests.iter().map(|r| &*r.line).collect();
    let path = "/base/api/node/v1/devices/calls";
    assert_eq!(
        lines,
        [
            format!("GET {path} HTTP/1.1"),
            format!("GET {path}?wait=25 HTTP/1.1"),
            format!("POST {path} HTTP/1.1"),
            format!("GET {path}?wait=25 HTTP/1.1"),
            format!("GET {path} HTTP/1.1"),
        ]
    );
    assert!(
        requests
            .iter()
            .all(|r| r.authorization.as_deref() == Some("Bearer bearer"))
    );
    assert_eq!(requests[2].body, json!({"to":from,"call":text}));
}

#[tokio::test]
async fn a_stopping_device_says_so_without_a_body_and_takes_any_answer() {
    let statuses = [204, 401, 404, 503];
    let (url, task) = mock(statuses.map(|status| reply(status, "")).into()).await;
    let c = Client::new(&url).unwrap();
    for _ in statuses {
        c.device_stopping("bearer").await.unwrap();
    }
    for request in task.await.unwrap() {
        assert_eq!(request.line, "POST /base/api/node/v1/devices/stopping HTTP/1.1");
        assert_eq!(request.authorization.as_deref(), Some("Bearer bearer"));
        assert_eq!(request.body, Value::Null);
    }
}

#[tokio::test]
async fn prompt_failure_stops_before_redeeming_a_code() {
    let (base, server) = mock(vec![reply(200, SERVER_CODE)]).await;
    let (_tmp, state) = dir();
    let client = Client::new(&base).unwrap();
    let answer = client.try_join(&state, "server", "v1", |_| Err(Error::Prompt)).await;
    assert!(matches!(answer, Err(Error::Prompt)));
    assert_eq!(server.await.unwrap().len(), 1);
    assert!(state.read("credentials.json").unwrap().is_none());
}

#[tokio::test]
async fn device_rejoins_with_a_fresh_key_only_after_signed_removal_and_approval() {
    let pending = DEVICE_CODE.replace("\"interval\": 5", "\"interval\": 1");
    let cases: Value = serde_json::from_slice(include_bytes!("../../../protocol/v1/testdata/map.signed.json")).unwrap();
    let removed = cases["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|case| case["taken"]["gone"] == true)
        .unwrap()["answer"]
        .clone();
    let mut invalid = removed.clone();
    invalid["signature"] = json!(URL_SAFE_NO_PAD.encode([1; 64]));
    let (base, api) = mock(vec![
        reply(200, &invalid.to_string()),
        reply(200, &removed.to_string()),
        reply(200, &pending),
        reply(403, ""),
        reply(200, &pending),
        reply(200, DEVICE),
    ])
    .await;
    let (_tmp, state) = dir();
    let device = &cases["device"];
    let credentials = json!({
        "url":base, "device_id":device["id"], "network_id":device["network_id"],
        "bearer":format!("abyss-dk1-{}-{}",device["id"].as_str().unwrap(),"x".repeat(43)),
        "signer":cases["signer"],"token_sha256":"a".repeat(64),
    });
    let wg = json!({"private_key":device["private_key"],"listen_port":25042});
    state
        .write("credentials.json", credentials.to_string().as_bytes())
        .unwrap();
    state.write("wireguard.json", wg.to_string().as_bytes()).unwrap();
    let client = Client::new(&base).unwrap();
    let old = DeviceCredentials::load(&state).unwrap();
    let key = Wireguard::load(&state).unwrap().public_key();
    client.learn_removal(&state, &old, "v1").await;
    assert!(!old.removed(&state));
    client.learn_removal(&state, &old, "v1").await;
    assert!(old.removed(&state));
    let response = client.join_device(&state, "laptop", "v1", |_| {}).await;
    assert!(matches!(response, Err(Error::Http { status: 403, .. })));
    assert_eq!(Wireguard::load(&state).unwrap().public_key(), key);
    assert!(old.removed(&state));
    let (next, info) = client
        .try_join_device(&state, "laptop", "v1", |_| Ok(()))
        .await
        .unwrap();
    assert_eq!(info.network, "home");
    assert_eq!(info.ipv4, "100.71.18.40");
    assert!(!next.removed(&state));
    let new_key = Wireguard::load(&state).unwrap().public_key();
    assert_ne!(key, new_key);
    let requests = api.await.unwrap();
    assert_eq!(requests[4].body["public_key"], URL_SAFE_NO_PAD.encode(new_key));
}

#[tokio::test]
async fn secret_device_codes_never_reach_the_approval_prompt() {
    let (_tmp, state) = dir();
    for (mesh, field) in [
        (false, "verification_uri"),
        (false, "verification_uri_complete"),
        (true, "verification_uri"),
    ] {
        let mut pending: Value = serde_json::from_str(if mesh { DEVICE_CODE } else { SERVER_CODE }).unwrap();
        let secret = pending["device_code"].as_str().unwrap().to_owned();
        pending[field] = json!(format!("https://panel.example.com/device?secret={secret}"));
        if mesh {
            pending["verification_uri_complete"] = pending[field].clone();
        }
        let (url, task) = mock(vec![reply(200, &pending.to_string())]).await;
        let client = Client::new(&url).unwrap();
        let failure = if mesh {
            client
                .join_device(&state, "demo", "v1", |_| panic!("unsafe prompt"))
                .await
                .err()
        } else {
            client
                .join(&state, "demo", "v1", |_| panic!("unsafe prompt"))
                .await
                .err()
        };
        assert!(matches!(failure, Some(Error::Enrollment)));
        assert_eq!(task.await.unwrap().len(), 1);
        assert!(state.read("credentials.json").unwrap().is_none());
    }
}

#[tokio::test]
async fn token_endpoint_retries_transient_responses_without_restarting_the_grant() {
    let (_tmp, state) = dir();
    let (url, task) = mock(vec![
        reply(200, &SERVER_CODE.replace("\"interval\": 5", "\"interval\": 1")),
        reply(429, "").replace("Content-Length:", "Retry-After: 2\r\nContent-Length:"),
        reply(503, ""),
        reply(200, MACHINE_TOKEN),
    ])
    .await;
    let client = Client::new(&url).unwrap();
    let start = tokio::time::Instant::now();
    let joined = tokio::time::timeout(Duration::from_secs(8), client.join(&state, "demo", "v1", |_| {})).await;
    assert!(matches!(joined, Ok(Ok(_))));
    assert!(start.elapsed() >= Duration::from_secs(3));
    let reqs = task.await.unwrap();
    assert_eq!(reqs.len(), 4);
    assert!(
        reqs[1..]
            .iter()
            .all(|r| r.line == reqs[1].line && r.body == reqs[1].body)
    );
}

#[tokio::test]
async fn token_retry_after_cannot_extend_mesh_approval() {
    let (_tmp, state) = dir();
    let mut pending = serde_json::from_str::<Value>(DEVICE_CODE).unwrap();
    pending["expires_in"] = json!(1);
    let (url, task) = mock(vec![
        reply(200, &pending.to_string()),
        reply(503, "").replace("Content-Length:", "Retry-After: 900\r\nContent-Length:"),
    ])
    .await;
    let client = Client::new(&url).unwrap();
    let result = tokio::time::timeout(Duration::from_secs(3), client.join_device(&state, "demo", "v1", |_| {})).await;
    assert!(matches!(result, Ok(Err(Error::Expired))));
    assert_eq!(task.await.unwrap().len(), 2);
    assert!(state.read("credentials.json").unwrap().is_none());
}

#[tokio::test]
async fn one_code_keeps_ownership_and_the_second_service_uses_its_own_credential() {
    for personal in [false, true] {
        let (url, requests) = mock(vec![
            reply(200, SERVER_CODE),
            reply(200, if personal { DEVICE } else { MACHINE_TOKEN }),
            reply(200, if personal { MACHINE } else { DEVICE }),
        ])
        .await;
        let c = Client::new(&url).unwrap();
        let (_tmp, state) = dir();
        let info = c
            .try_join_any(&state, "pc", "v1", |code| {
                assert!(!code.verification_uri.contains(&code.user_code));
                Ok(())
            })
            .await
            .unwrap();
        assert_eq!(info.is_some(), personal);
        let service = state.subdir("other").unwrap();
        let main = if personal {
            let device = DeviceCredentials::load(&state).unwrap();
            assert!(Credentials::load(&state).is_err());
            assert!(Wireguard::load(&state).is_ok());
            let functions = c.personal_functions(&service, &device).await.unwrap();
            assert!(functions.joined_by(&device.bearer));
            assert!(matches!(
                c.try_join_any(&state, "pc", "v1", |_| panic!()).await,
                Err(Error::WrongRole)
            ));
            device.bearer
        } else {
            let machine = Credentials::load(&state).unwrap();
            assert!(DeviceCredentials::load(&state).is_err());
            assert!(state.read("wireguard.json").unwrap().is_none());
            let mesh = c.network_mesh(&service, &machine).await.unwrap().unwrap();
            assert!(mesh.joined_by(&machine.bearer));
            assert!(Wireguard::load(&service).is_ok());
            machine.bearer
        };
        let log = requests.await.unwrap();
        assert!(log[0].line.contains("/enroll/code "));
        assert!(log[0].body["public_key"].as_str().is_some_and(|s| s.len() == 43));
        assert!(log[1].line.contains("/enroll/token "));
        assert!(log[2].line.contains(if personal {
            "/devices/functions "
        } else {
            "/devices/mesh "
        }));
        assert!(
            log[2]
                .authorization
                .as_ref()
                .is_some_and(|auth| auth == &format!("Bearer {main}"))
        );
        if personal {
            assert!(log[2].body.is_null());
        } else {
            assert_eq!(
                log[2].body["public_key"],
                URL_SAFE_NO_PAD.encode(Wireguard::load(&service).unwrap().public_key())
            );
        }
    }
}

#[tokio::test]
async fn network_without_mesh_never_creates_a_mesh_bearer() {
    let (url, requests) = mock(vec![reply(200, MACHINE), reply(204, "")]).await;
    let c = Client::new(&url).unwrap();
    let (_tmp, state) = dir();
    let main = c.enroll(&state, &join_key(&url), "office", "v1").await.unwrap();
    let mesh = state.subdir("mesh").unwrap();
    assert!(c.network_mesh(&mesh, &main).await.unwrap().is_none());
    assert!(DeviceCredentials::load(&mesh).is_err());
    assert!(Credentials::load(&state).unwrap().same_identity(&main));
    requests.await.unwrap();
}
