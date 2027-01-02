#![cfg(any(target_os = "linux", target_os = "android"))]
//! A device really enrolls, receives a signed map and sends an encrypted UDP
//! round trip via a REALITY relay to a second Mesh device. The same fixture
//! serves an emulator with adb reverse. Everything binds to loopback only.
mod common;

use abyss_device::{Device, public_key};
use abyss_jni::service::{Command, Service};
use abyss_protocol::DeviceMap;
use abyss_proxy::{Access, Accounts, Listener, Reality};
use abyss_relay::{Relay, Transport};
use anyhow::{Result, ensure};
use axum::{
    Form, Json, Router,
    extract::State,
    http::StatusCode,
    routing::{get, post},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use common::transfer;
use ed25519_dalek::{Signer, SigningKey};
use serde_json::{Value, json};
use std::{
    collections::HashMap,
    os::{fd::AsFd, unix::net::UnixDatagram},
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{
    net::{TcpListener, UdpSocket},
    sync::mpsc,
    task::JoinSet,
    time::{sleep, timeout},
};
use uuid::Uuid;

const CODE: &str = include_str!("../../../protocol/v1/testdata/device-join-code.laptop.json");
const GRANT: &str = include_str!("../../../protocol/v1/testdata/device-enrolled.laptop.json");
const MAP: &str = include_str!("../../../protocol/v1/testdata/map.plain.json");
const ECHO: [u8; 32] = [22; 32];

#[derive(Clone, Copy)]
enum Approval {
    Wait,
    Approve,
    Deny,
}

struct Lab {
    relay: Relay,
    map: Value,
    grant: Value,
    key: SigningKey,
    approval: Approval,
    tasks: JoinSet<()>,
    direct: bool,
}

type Shared = Arc<Mutex<Lab>>;

impl Lab {
    async fn start(port: u16, relay_port: u16) -> Result<(Shared, String)> {
        let relay = Relay::new(Transport::Reality, [33; 32], [44; 32], [public_key(ECHO)])?;
        let secret = abyss_proxy::new_key();
        let uuid = Uuid::new_v4();
        let mut listener = Listener::new(
            Reality {
                private: secret,
                names: vec!["test.example".into()],
                short_ids: vec!["aabb".into()],
                target: "127.0.0.1:1".into(),
                max_time_diff_sec: 120,
            },
            Accounts::new(Access::default())?,
        );
        let hub = relay.clone();
        listener.exit = false;
        listener.relay = Some((
            uuid,
            Arc::new(move |stream| {
                let hub = hub.clone();
                Box::pin(async move {
                    hub.serve(stream).await?;
                    Ok(())
                })
            }),
        ));
        let server = listener.bind(([127, 0, 0, 1], relay_port).into()).await?;
        let mut map: Value = serde_json::from_str(MAP)?;
        map["issued_at"] = json!(abyss_core::now());
        map["expires_at"] = json!(abyss_core::now() + 3600);
        map["self"]["name"] = json!("android");
        map["peers"].as_array_mut().unwrap().truncate(1);
        map["peers"][0]["key"] = json!(B64.encode(public_key(ECHO)));
        map["relays"][0] = json!({
            "id":map["relays"][0]["id"],"name":"relay", "path":2,
            "key":B64.encode(public_key([33;32])),"token":B64.encode([44;32]), "watch": map["relays"][0]["watch"],
            "reality":{"address":"127.0.0.1","port":server.local_addr().port(),
                "uuid":uuid.to_string(),"server_name":"test.example",
                "public_key": abyss_proxy::public_key(secret),"short_id":"aabb"}
        });
        let key = SigningKey::from_bytes(&[52; 32]);
        let mut grant: Value = serde_json::from_str(GRANT)?;
        grant["signer"] = json!(B64.encode(key.verifying_key().to_bytes()));
        grant["name"] = json!("android");
        let lab = Arc::new(Mutex::new(Self {
            relay,
            map,
            grant,
            key,
            approval: Approval::Wait,
            tasks: JoinSet::new(),
            direct: false,
        }));
        let socket = TcpListener::bind(("127.0.0.1", port)).await?;
        let url = format!("http://{}", socket.local_addr()?);
        let app = Router::new()
            .route("/api/node/v1/devices/code", post(code))
            .route("/api/node/v1/devices/token", post(token))
            .route("/api/node/v1/devices/map", get(map_response))
            .route(
                "/api/node/v1/devices/stopping",
                post(|| async { StatusCode::NO_CONTENT }),
            )
            .with_state(lab.clone());
        tokio::spawn(async move {
            let _server = server;
            let _ = axum::serve(socket, app).await;
        });
        Ok((lab, url))
    }

    fn register(&mut self, phone: &str, socket: UdpSocket) -> Result<()> {
        let key: [u8; 32] = B64
            .decode(phone)?
            .try_into()
            .map_err(|_| anyhow::anyhow!("invalid test device"))?;
        self.map["issued_at"] = json!(abyss_core::now());
        self.map["expires_at"] = json!(abyss_core::now() + 3600);
        self.map["self"]["key"] = json!(phone);
        self.relay.set_devices([public_key(ECHO), key]);
        self.tasks.abort_all();
        let mut peer = self.map.clone();
        peer["self"] = peer["peers"][0].take();
        peer["self"].as_object_mut().unwrap().remove("accepts");
        peer["peers"] = json!([self.map["self"]]);
        peer["peers"][0]["accepts"] = json!(["udp:7007"]);
        let map = serde_json::from_value::<DeviceMap>(peer)?;
        let device = Device::new(ECHO, &map)?;
        let handle = device.handle();
        if self.direct {
            // Force all subsequent packets onto the negotiated UDP path.
            // Waiting for a second sample avoids closing the lane before
            // the phone has received both authenticated probe responses.
            let hub = self.relay.clone();
            let monitor = handle.clone();
            self.tasks.spawn(async move {
                let mut ready = 0;
                while let Ok(state) = monitor.status().await {
                    ready = if state.direct > 0 { ready + 1 } else { 0 };
                    if ready == 5 {
                        hub.shutdown();
                        break;
                    }
                    sleep(Duration::from_millis(200)).await;
                }
            });
        }
        let (upload, outgoing) = mpsc::channel(8);
        let (input, mut received) = mpsc::channel(8);
        self.tasks.spawn(async move {
            let _ = device.run(socket, outgoing, input).await;
        });
        let (client, server) = tokio::io::duplex(64 * 1024);
        let hub = self.relay.clone();
        self.tasks.spawn(async move {
            let _ = hub.serve(server).await;
        });
        self.tasks.spawn(async move {
            let _ = handle.attach(2, client).await;
        });
        self.tasks.spawn(async move {
            while let Some(mut packet) = received.recv().await {
                if packet.len() < 28 || packet[0] != 0x45 || packet[9] != 17 {
                    continue;
                }
                for i in 12..16 {
                    packet.swap(i, i + 4);
                }
                for i in 20..22 {
                    packet.swap(i, i + 2);
                }
                // Swapping both endpoints leaves IP and UDP checksums unchanged.
                if upload.send(packet).await.is_err() {
                    break;
                }
            }
        });
        Ok(())
    }
}

async fn code(State(lab): State<Shared>, Form(form): Form<HashMap<String, String>>) -> Result<Json<Value>, StatusCode> {
    let socket = UdpSocket::bind("127.0.0.1:0")
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let key = form.get("public_key").ok_or(StatusCode::BAD_REQUEST)?;
    lab.lock()
        .unwrap()
        .register(key, socket)
        .map_err(|_| StatusCode::BAD_REQUEST)?;
    let mut code: Value = serde_json::from_str(CODE).unwrap();
    code["interval"] = json!(1);
    Ok(Json(code))
}

async fn token(State(lab): State<Shared>) -> (StatusCode, Json<Value>) {
    let lab = lab.lock().unwrap();
    match lab.approval {
        Approval::Wait => (StatusCode::BAD_REQUEST, Json(json!({"error":"authorization_pending"}))),
        Approval::Deny => (StatusCode::BAD_REQUEST, Json(json!({"error":"access_denied"}))),
        Approval::Approve => (StatusCode::OK, Json(lab.grant.clone())),
    }
}

async fn map_response(State(lab): State<Shared>) -> Json<Value> {
    sleep(Duration::from_millis(80)).await;
    let lab = lab.lock().unwrap();
    let map = lab.map.to_string();
    let sig = lab.key.sign(format!("abyss-map-v1\n{map}").as_bytes());
    Json(json!({"v":1,"map":map,"revision":"lab","signature":B64.encode(sig.to_bytes())}))
}

async fn wait(service: &mut Service, done: impl Fn(&Value) -> bool) -> Result<Value> {
    Ok(timeout(Duration::from_secs(12), async {
        loop {
            let s = service.command(Command::Status {}).await;
            let raw = s.to_string();
            for hidden in [
                "abyss-dd1-",
                "abyss-dk1-",
                "public_key",
                "private_key",
                "signer",
                "token_sha256",
                "reality",
            ] {
                assert!(!raw.contains(hidden));
            }
            if done(&s) {
                return s;
            }
            sleep(Duration::from_millis(25)).await;
        }
    })
    .await?)
}

#[tokio::test]
async fn denial_and_cancel_leave_no_credentials() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let dir = temp.path().join("agent");
    let mut service = Service::open(&dir).await?;
    let (lab, url) = Lab::start(0, 0).await?;
    let mut key = None;
    for cancel in [true, false] {
        service
            .command(Command::Join {
                url: url.clone(),
                name: "Phone".into(),
            })
            .await;
        let pending = wait(&mut service, |s| s["approval"].is_object()).await?;
        let expected: Value = serde_json::from_str(CODE)?;
        assert_eq!(pending["approval"]["code"], expected["user_code"]);
        assert_eq!(pending["approval"]["url"], expected["verification_uri"]);
        if cancel {
            assert!(service.command(Command::Cancel {}).await["problem"].is_null());
        } else {
            lab.lock().unwrap().approval = Approval::Deny;
        }
        let stopped = wait(&mut service, |s| s["joining"] == false).await?;
        assert!(stopped["approval"].is_null());
        assert_eq!(stopped["registered"], false);
        if !cancel {
            assert_eq!(stopped["problem"], "denied");
        }
        assert!(!dir.join("credentials.json").exists());
        // The first request reserves a local key before approval. It
        // must stay the same across retries, without a usable grant.
        let state = abyss_core::StateDir::open(&dir)?;
        let current = abyss_panel::Wireguard::load(&state)?.public_key();
        assert!(key.replace(current).is_none_or(|previous| previous == current));
    }
    service.close().await;
    Ok(())
}

#[tokio::test]
async fn approval_mesh_roundtrip_network_change_and_signed_removal() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let dir = temp.path().join("agent");
    let (lab, url) = Lab::start(0, 0).await?;
    lab.lock().unwrap().approval = Approval::Approve;
    let mut service = Service::open(&dir).await?;
    service
        .command(Command::Join {
            url,
            name: "Phone".into(),
        })
        .await;
    let joined = wait(&mut service, |s| s["joining"] == false).await?;
    assert!(joined["problem"].is_null(), "join failed: {}", joined["problem"]);
    assert_eq!(joined["registered"], true);
    assert_eq!(joined["profile"]["network"], "home");
    service.close().await;
    let mut service = Service::open(&dir).await?;
    assert_eq!(service.command(Command::Status {}).await["registered"], true);
    service
        .command(Command::Network {
            online: true,
            addresses: vec!["192.168.66.7/24".into()],
        })
        .await;
    service.command(Command::Connect {}).await;
    let signed = wait(&mut service, |s| s["desired"]["address"] == "100.71.18.40").await?;
    assert_eq!(signed["mesh_ready"], false);
    let (phone, tun) = UnixDatagram::pair()?;
    phone.set_nonblocking(true)?;
    tun.set_nonblocking(true)?;
    transfer(&dir, &[tun.as_fd()])?;
    let config = serde_json::from_value(signed["desired"].clone())?;
    service.command(Command::Attach { config }).await;
    let ready = wait(&mut service, |s| s["device"]["relays"][0]["connected"] == true).await?;
    assert_eq!(ready["device"]["peers"][0]["path"], "");
    service.command(Command::MapStatus {}).await;
    let active = wait(&mut service, |s| s["device"]["peers"][0]["path"] == "relay").await?;
    assert_eq!(active["mesh_ready"], true);
    assert_eq!(active["device"]["relays"][0]["connected"], true);
    assert_eq!(active["device"]["peers"][0]["relay"], "relay");
    let phone = tokio::net::UnixDatagram::from_std(phone)?;
    let mut packet = [
        0x45, 0, 0, 32, 0, 0, 0, 0, 64, 17, 0, 0, 100, 71, 18, 40, 100, 83, 4, 17, 0xc3, 0x50, 0x1b, 0x5f, 0, 12, 0, 0,
        1, 2, 3, 4,
    ];
    phone.send(&packet).await?;
    let mut answer = [0; 64];
    let n = timeout(Duration::from_secs(6), phone.recv(&mut answer)).await??;
    for i in 12..16 {
        packet.swap(i, i + 4);
    }
    for i in 20..22 {
        packet.swap(i, i + 2);
    }
    ensure!(packet == answer[..n], "wrong peer response");
    let offline = service
        .command(Command::Network {
            online: false,
            addresses: vec![],
        })
        .await;
    assert_eq!(offline["requested"], true);
    assert_eq!(offline["mesh_ready"], false);
    assert_eq!(offline["desired"], signed["desired"]);
    assert_eq!(offline["attached"], offline["desired"]);
    assert_eq!(offline["device"]["peers"], json!([]));
    service
        .command(Command::Network {
            online: true,
            addresses: vec!["192.168.66.7/24".into()],
        })
        .await;
    wait(&mut service, |s| s["mesh_ready"] == true).await?;
    {
        let mut hub = lab.lock().unwrap();
        hub.map = json!({"v":1, "issued_at":abyss_core::now(),"gone":true,
            "network":hub.map["network"],"self":{"id":hub.map["self"]["id"]}});
    }
    let removed = wait(&mut service, |s| s["removed"] == true).await?;
    assert_eq!(removed["registered"], false);
    assert_eq!(removed["requested"], false);
    assert!(removed["attached"].is_null());
    service.close().await;
    let mut service = Service::open(&dir).await?;
    assert_eq!(service.command(Command::Status {}).await["removed"], true);
    service.command(Command::Forget {}).await;
    service.close().await;
    for file in [
        "install_id",
        "credentials.json",
        "map.json",
        "wireguard.json",
        "display.json",
    ] {
        assert!(!dir.join(file).exists());
    }
    Ok(())
}

#[tokio::test]
#[ignore = "local lab for an Android emulator, see docs/android.md"]
async fn emulator_panel() -> Result<()> {
    let (lab, _) = Lab::start(18680, 18681).await?;
    lab.lock().unwrap().approval = Approval::Approve;
    eprintln!("Loopback panel and UDP echo peer ready");
    tokio::signal::ctrl_c().await?;
    Ok(())
}

#[tokio::test]
async fn missing_mesh_key_is_reported_before_vpn_consent() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let dir = temp.path().join("agent");
    let (lab, url) = Lab::start(0, 0).await?;
    lab.lock().unwrap().approval = Approval::Approve;
    let mut service = Service::open(&dir).await?;
    service
        .command(Command::Join {
            url,
            name: "Phone".into(),
        })
        .await;
    wait(&mut service, |s| s["registered"] == true).await?;
    service.close().await;
    std::fs::remove_file(dir.join("wireguard.json"))?;

    let mut service = Service::open(&dir).await?;
    let status = service.command(Command::Status {}).await;
    assert_eq!(status["registered"], false);
    assert_eq!(status["invalid_identity"], true);
    assert_eq!(status["problem"], "identity");
    assert_eq!(service.command(Command::Connect {}).await["requested"], false);
    assert_eq!(service.command(Command::Forget {}).await["invalid_identity"], false);
    service.close().await;
    Ok(())
}

/// Run both ends on Android loopback because adb reverse only carries TCP.
/// The second device is an ordinary userspace peer with its own UDP socket.
#[tokio::test]
#[ignore = "run with test-vpn.sh direct on an Android emulator"]
async fn emulator_direct_panel() -> Result<()> {
    let (lab, _) = Lab::start(18684, 18685).await?;
    let relay = lab.lock().unwrap().relay.clone();
    for _ in 0..30 {
        let from = UdpSocket::bind("127.0.0.1:0").await?.local_addr()?.port();
        let Some(to) = from.checked_add(5) else { continue };
        if relay.start_watch("127.0.0.1".parse()?, from, to, 16).await.is_err() {
            continue;
        }
        {
            let mut state = lab.lock().unwrap();
            state.map["relays"][0]["watch"] = json!({"from":from, "to":to});
            state.approval = Approval::Approve;
            state.direct = true;
        }
        eprintln!("Direct lab ready");
        tokio::select! {
            result = tokio::signal::ctrl_c() => result?,
            () = sleep(Duration::from_secs(120)) => {}
        }
        return Ok(());
    }
    anyhow::bail!("Cannot reserve UDP ports for the direct lab")
}
