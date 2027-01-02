use abyss_core::StateDir;
use abyss_device::{Device, DeviceHandle, public_key};
use abyss_panel::{Client, DeviceCredentials};
use abyss_protocol::{DeviceMap, DeviceMapAnswer, DeviceMapRelay};
use abyss_proxy::{Access, Accounts, Listener, Reality};
use abyss_relay::{Relay, Transport};
use abyssd::{
    cli::RuntimeStatus,
    computer,
    exit::{Action, Exit},
};
use anyhow::{Context, Result};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use ed25519_dalek::{Signer, SigningKey};
use serde_json::{Value, json};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    sync::mpsc,
    task::JoinSet,
    time::{Duration, Instant, sleep, timeout},
};
use uuid::Uuid;

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs()
}

async fn attach(handle: DeviceHandle, relay: DeviceMapRelay) {
    let settings = relay.reality.unwrap();
    let client = abyss_proxy::Client {
        server: settings.address,
        port: settings.port,
        name: settings.server_name,
        uuid: settings.uuid.parse().unwrap(),
        carrier: abyss_proxy::Carrier::Reality {
            public_key: abyss_proxy::decode_key(&settings.public_key).unwrap(),
            short_id: settings.short_id,
        },
    };
    let stream = client.relay().await.unwrap();
    let _ = handle.attach(relay.path, stream).await;
}

struct Pair {
    relay: Relay,
    server: abyss_proxy::Server,
    accounts: Accounts,
    secret: [u8; 32],
    uuid: Uuid,
}

impl Pair {
    async fn new() -> Result<Self> {
        let hub = Relay::new(
            Transport::Reality,
            [33; 32],
            [44; 32],
            [public_key([11; 32]), public_key([22; 32])],
        )?;
        let secret = abyss_proxy::new_key();
        let uuid = Uuid::new_v4();
        let reality = Reality {
            private: secret,
            names: vec!["test.example".into()],
            short_ids: vec!["aabb".into()],
            target: "127.0.0.1:1".into(),
            max_time_diff_sec: 120,
        };
        let accounts = Accounts::new(Access::default())?;
        let mut listener = Listener::new(reality, accounts.clone());
        listener.exit = false;
        let relay = hub.clone();
        listener.relay = Some((
            uuid,
            Arc::new(move |stream| {
                let hub = relay.clone();
                Box::pin(async move {
                    hub.serve(stream).await?;
                    Ok(())
                })
            }),
        ));
        let server = listener.bind("127.0.0.1:0".parse()?).await?;
        Ok(Self {
            relay: hub,
            server,
            accounts,
            secret,
            uuid,
        })
    }

    fn map(&self, me: u8, other: u8) -> Result<DeviceMap> {
        let mut map = serde_json::from_str::<DeviceMap>(include_str!("../../../protocol/v1/testdata/map.plain.json"))?;
        map.issued_at = now();
        map.expires_at = now() + 3600;
        map.this.ipv4 = format!("100.65.0.{me}");
        map.this.key = URL_SAFE_NO_PAD.encode(public_key([me; 32]));
        map.peers.truncate(1);
        map.peers[0].ipv4 = format!("100.65.0.{other}");
        map.peers[0].key = URL_SAFE_NO_PAD.encode(public_key([other; 32]));
        map.peers[0].accepts = vec!["udp:443".into()];
        let relay = &mut map.relays[0];
        relay.key = URL_SAFE_NO_PAD.encode(public_key([33; 32]));
        relay.token = URL_SAFE_NO_PAD.encode([44; 32]);
        let reality = relay.reality.as_mut().unwrap();
        reality.server_name = "test.example".into();
        reality.short_id = "aabb".into();
        reality.public_key = abyss_proxy::public_key(self.secret);
        reality.uuid = self.uuid.to_string();
        reality.address = "127.0.0.1".into();
        reality.port = self.server.local_addr().port();
        Ok(map)
    }
}

#[tokio::test]
async fn two_computers_over_reality_only() -> Result<()> {
    // No watch ports or manual direct path. Revocation must disconnect
    // the active relay lane without an Exit node usage record.
    let pair = Pair::new().await?;
    let hub = &pair.relay;
    let accounts = &pair.accounts;
    let mut tasks = JoinSet::new();
    let mut hosts = vec![];
    for (me, other) in [(11, 22), (22, 11)] {
        let map = pair.map(me, other)?;
        let device = Device::new([me; 32], &map)?;
        let handle = device.handle();
        let socket = UdpSocket::bind("127.0.0.1:0").await?;
        let (to_device, rx) = mpsc::channel(8);
        let (tx, from_device) = mpsc::channel(8);
        tasks.spawn(async move {
            device.run(socket, rx, tx).await.unwrap();
        });
        tasks.spawn(attach(handle.clone(), map.relays[0].clone()));
        hosts.push((handle, to_device, from_device));
    }
    timeout(Duration::from_secs(10), async {
        while hub.online() != 2
            || hosts[0].0.status().await.unwrap().relays != 1
            || hosts[1].0.status().await.unwrap().relays != 1
        {
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .context("native REALITY relay registration")?;

    // Exercise the live status socket before any TUN traffic. Ordinary
    // status reads leave provisional routes unconfirmed.
    let temp = tempfile::tempdir()?;
    let dir = temp.path().join("computer");
    let state = StateDir::open(&dir)?;
    let runtime = RuntimeStatus::default();
    let _endpoint = abyssd::cli::Server::start(&state, &dir, runtime.clone())?;
    runtime.set_info(json!({"kind":"device"}));
    runtime.set_mesh("100.65.0.11".parse()?, hosts[0].0.clone());
    let ipc = abyss_ipc::Client::at(dir.join("status.sock"))?;
    ipc.status().await?;
    let before = hosts[0].0.details().await?;
    assert_eq!(before.peers[0].paths[0].probes_sent, 0);
    assert_eq!(computer::peer_status(&before.peers[0], &before.relays)["path"], "");
    ipc.map_status().await?;
    let confirmed = timeout(Duration::from_secs(3), async {
        loop {
            let details = hosts[0].0.details().await.unwrap();
            if computer::peer_status(&details.peers[0], &details.relays)["path"] == "relay" {
                break details;
            }
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .context("no peer confirmation after opening the map")?;
    assert_eq!(confirmed.peers[0].paths[0].probes_sent, 1);
    assert_eq!(confirmed.peers[0].direct.state, "asleep");
    assert!(confirmed.peers[0].traffic.last_handshake.is_none());
    let packet = vec![
        0x45, 0, 0, 32, 0, 0, 0, 0, 64, 17, 0, 0, 100, 65, 0, 11, 100, 65, 0, 22, 0xc3, 0x50, 1, 0xbb, 0, 12, 0, 0,
        b't', b'e', b's', b't',
    ];
    hosts[0].1.send(packet.clone()).await?;
    assert_eq!(timeout(Duration::from_secs(4), hosts[1].2.recv()).await?, Some(packet));
    assert_eq!(hosts[0].0.status().await?.direct, 0);
    assert_eq!(accounts.online(), 0);
    assert!(accounts.take_usage().is_empty());
    assert!(hub.take_usage().up > 0);
    hub.set_devices([public_key([11; 32])]);
    timeout(Duration::from_secs(3), async {
        while hub.online() != 1 || hosts[1].0.status().await.unwrap().relays != 0 {
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .context("revocation did not close Mesh lane")?;
    tasks.shutdown().await;
    hub.shutdown();
    pair.server.shutdown().await;
    Ok(())
}

struct Panel {
    listener: TcpListener,
    signer: SigningKey,
    credentials: DeviceCredentials,
}

#[tokio::test]
async fn status_reports_only_usable_paths_and_explains_a_missing_direct_route() -> Result<()> {
    let pair = Pair::new().await?;
    let map = pair.map(11, 22)?;
    let device = Device::new([11; 32], &map)?;
    let handle = device.handle();
    let socket = UdpSocket::bind("127.0.0.1:0").await?;
    let (_to, rx) = mpsc::channel(1);
    let (tx, _from) = mpsc::channel(1);
    let mut tasks = JoinSet::new();
    tasks.spawn(async move { device.run(socket, rx, tx).await.unwrap() });
    tasks.spawn(attach(handle.clone(), map.relays[0].clone()));
    let (mut p, mut relays) = timeout(Duration::from_secs(5), async {
        loop {
            let mut details = handle.details().await.unwrap();
            if details.peers[0].path == "relay" && details.relays[0].entrance.is_some() {
                break (details.peers.remove(0), details.relays);
            }
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await?;
    tasks.shutdown().await;
    pair.relay.shutdown();
    pair.server.shutdown().await;
    let summary = computer::peer_status;
    // Without a Relay the direct path is all there is.
    assert_eq!(summary(&p, &[])["reason"], "asleep");
    let asleep = std::mem::take(&mut p.direct);
    assert_eq!(
        summary(&p, &[])["reason"],
        "no direct path and no relay in this network yet"
    );
    p.direct = asleep;
    // We are registered at the relay. The other device has never connected.
    assert_eq!(summary(&p, &relays)["path"], "");
    p.paths[0].down_reason = None;
    p.paths[0].last_pong = Some(Duration::from_secs(15));
    assert_eq!(summary(&p, &relays)["path"], "");
    p.paths[0].last_pong = Some(Duration::ZERO);
    assert_eq!(summary(&p, &relays)["reason"], "asleep");
    p.name = "desktop".into();
    p.delay = Duration::from_millis(64);
    p.traffic.last_rx = Some(Duration::ZERO);
    p.peer_rx = Some(Duration::from_millis(300));
    for (state, reason, expected) in [
        ("calling", None, "looking for a direct path"),
        ("punching", None, "looking for a direct path"),
        ("looking", None, "looking for a direct path"),
        ("waiting", Some("udp-closed"), "UDP is closed here"),
        ("waiting", Some("peer-udp-closed"), "UDP is closed at desktop"),
        ("waiting", Some("no-answer"), "desktop does not answer"),
        ("waiting", Some("no-way"), "the routers did not let it through"),
        ("waiting", None, "direct path lost 2 min ago"),
    ] {
        p.direct.state = state;
        p.direct.reason = reason;
        p.direct.lost = Some(Duration::from_secs(120));
        let view = summary(&p, &relays);
        assert_eq!(view["path"], "relay");
        assert_eq!(view["delay_ms"], 64.);
        assert_eq!(view["reason"], expected);
        assert!(view.get("wg_rx_age_ms").is_none() && view.get("peer_reported_rx_age_ms").is_none());
    }
    p.degraded = true;
    p.paths[0].blocked = Some((Duration::from_secs(47), "data-blocked"));
    let blocked = summary(&p, &relays);
    assert_eq!(blocked["path"], "");
    assert!(blocked.get("relay").is_none());
    assert_eq!(blocked["reason"], "no selectable path");
    assert_eq!(blocked["blocked_path"], format!("relay:{}", relays[0].name));
    assert_eq!(blocked["block_reason"], "data-blocked");
    assert_eq!(blocked["wg_rx_age_ms"], 0);
    assert_eq!(blocked["peer_reported_rx_age_ms"], 300);
    p.degraded = false;
    p.paths[0].blocked = None;
    // Local WELCOME is not evidence of a route to an absent peer.
    p.paths[0].down_reason = Some("peer-gone");
    let missing = summary(&p, &relays);
    assert_eq!(missing["path"], "");
    assert!(missing.get("relay").is_none());
    assert_eq!(missing["reason"], "no path");
    p.paths[0].down_reason = None;
    relays[0].entrance = None;
    let disconnected = summary(&p, &relays);
    assert_eq!(disconnected["path"], "");
    assert_eq!(disconnected["reason"], "no path");
    assert_eq!(disconnected["delay_ms"], 0.);
    p.path = "direct";
    p.relay = None;
    p.paths[0].id = 1;
    p.paths[0].last_pong = None;
    assert_eq!(summary(&p, &relays)["path"], "");
    p.paths[0].last_pong = Some(Duration::from_secs(15));
    assert_eq!(summary(&p, &relays)["path"], "");
    p.paths[0].last_pong = Some(Duration::ZERO);
    let direct = summary(&p, &relays);
    assert_eq!(direct["path"], "direct");
    assert!(direct.get("reason").is_none());
    Ok(())
}

impl Panel {
    async fn new(state: &StateDir, map: &DeviceMap) -> Result<Self> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let url = format!("http://{}", listener.local_addr()?);
        let signer = SigningKey::from_bytes(&[52; 32]);
        let credential = json!({
            "url":url,
            "device_id":map.this.id,
            "network_id":map.network.id,
            "bearer":format!("abyss-dk1-{}-{}",map.this.id,"x".repeat(43)),
            "signer":URL_SAFE_NO_PAD.encode(signer.verifying_key().to_bytes()),
            "token_sha256":"0".repeat(64),
        });
        state.write("credentials.json", &serde_json::to_vec(&credential)?)?;
        let port = UdpSocket::bind("127.0.0.1:0").await?.local_addr()?.port();
        let key = json!({"private_key":URL_SAFE_NO_PAD.encode([11;32]),"listen_port":port});
        state.write("wireguard.json", &serde_json::to_vec(&key)?)?;
        Ok(Self {
            listener,
            signer,
            credentials: DeviceCredentials::load(state)?,
        })
    }

    fn signed(&self, map: Value, revision: &str) -> Result<Vec<u8>> {
        let map = serde_json::to_string(&map)?;
        let signature = self.signer.sign(format!("abyss-map-v1\n{map}").as_bytes());
        Ok(DeviceMapAnswer {
            v: 1,
            map,
            revision: revision.into(),
            signature: URL_SAFE_NO_PAD.encode(signature.to_bytes()),
        }
        .encode()?)
    }

    async fn poll(&self) -> Result<TcpStream> {
        Ok(self.request().await?.0)
    }

    async fn request(&self) -> Result<(TcpStream, String)> {
        self.receive("GET /api/node/v1/devices/map?").await
    }

    /// The computer says that its agent stops.
    async fn stopping(&self) -> Result<(TcpStream, String)> {
        self.receive("POST /api/node/v1/devices/stopping HTTP/1.1\r\n").await
    }

    async fn receive(&self, line: &str) -> Result<(TcpStream, String)> {
        loop {
            let (mut conn, _) = self.listener.accept().await?;
            let mut header = Vec::new();
            while !header.ends_with(b"\r\n\r\n") {
                header.push(conn.read_u8().await?);
                assert!(header.len() < 16384);
            }
            let header = String::from_utf8(header)?;
            // A running tunnel asks for calls. This panel is an older one.
            if !line.contains("/devices/calls") && header.starts_with("GET /api/node/v1/devices/calls ") {
                conn.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    .await?;
                continue;
            }
            assert!(header.starts_with(line), "{line}");
            return Ok((conn, header));
        }
    }

    /// Nobody has connected since the last request.
    async fn is_left_alone(&self) -> bool {
        timeout(Duration::from_millis(100), self.listener.accept())
            .await
            .is_err()
    }

    fn gone(&self, issued: u64) -> Result<Vec<u8>> {
        self.signed(
            json!({
                "v":1, "issued_at":issued, "gone":true,
                "network":{"id":self.credentials.network_id},
                "self":{"id":self.credentials.device_id}
            }),
            "removed",
        )
    }

    async fn respond(mut conn: TcpStream, body: &[u8]) -> Result<()> {
        let head = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        conn.write_all(head.as_bytes()).await?;
        conn.write_all(body).await?;
        Ok(())
    }
}

#[tokio::test]
async fn signed_removal_stops_the_computer_and_persists_without_tun() -> Result<()> {
    let root = tempfile::tempdir()?;
    let state = StateDir::open(root.path().join("state"))?;
    let map: DeviceMap = serde_json::from_str(include_str!("../../../protocol/v1/testdata/map.plain.json"))?;
    let panel = Panel::new(&state, &map).await?;
    let answer = panel.signed(
        json!({
            "v":1,"issued_at":now(),"gone":true,
            "network":{"id":map.network.id},"self":{"id":map.this.id}
        }),
        "removed",
    )?;
    let daemon = computer::run(
        &state,
        Client::new(&panel.credentials.url)?,
        panel.credentials.clone(),
        RuntimeStatus::default(),
        std::future::pending(),
    );
    let send = async { Panel::respond(panel.poll().await?, &answer).await };
    let (stopped, completed) = timeout(Duration::from_secs(5), async { tokio::join!(daemon, send) }).await?;
    completed?;
    assert!(matches!(
        stopped.unwrap_err().downcast_ref::<abyss_panel::Error>(),
        Some(abyss_panel::Error::DeviceRemoved)
    ));
    assert!(panel.is_left_alone().await, "a removed computer has nothing to say");
    let stored = state.read("map.json")?.context("removal not saved")?;
    assert_eq!(DeviceMapAnswer::decode(&stored)?, DeviceMapAnswer::decode(&answer)?);
    Ok(())
}

#[cfg(target_os = "linux")]
async fn status(dir: &std::path::Path) -> Result<Value> {
    let data = reqwest::Client::builder()
        .no_proxy()
        .unix_socket(dir.join("status.sock"))
        .build()?
        .get("http://unix/v1/status")
        .send()
        .await?
        .error_for_status()?
        .bytes()
        .await?;
    Ok(serde_json::from_slice(&data)?)
}

/// What the resolver of the system says to any program that asks it.
#[cfg(any(target_os = "linux", windows))]
async fn lookup(name: &str) -> Option<String> {
    let mut found = tokio::net::lookup_host((name, 0)).await.ok()?;
    found.next().map(|address| address.ip().to_string())
}

/// The server of the network around this computer. It knows no name at all,
/// and remembers what it was asked for.
#[cfg(target_os = "linux")]
struct NetworkDns {
    asked: Arc<std::sync::Mutex<Vec<String>>>,
    _task: tokio_util::task::AbortOnDropHandle<()>,
}

#[cfg(target_os = "linux")]
impl NetworkDns {
    const ADDRESS: &str = "192.0.2.1";

    async fn new() -> Result<Self> {
        let asked = Arc::<std::sync::Mutex<Vec<String>>>::default();
        let (socket, log) = (UdpSocket::bind((Self::ADDRESS, 53)).await?, asked.clone());
        let task = tokio::spawn(async move {
            let mut packet = [0; 1500];
            while let Ok((len, from)) = socket.recv_from(&mut packet).await {
                let text = packet[12..len]
                    .iter()
                    .map(|b| if *b < 32 { '.' } else { char::from(*b) });
                log.lock().unwrap().push(text.collect());
                packet[2] |= 0x80;
                packet[3] = 0x83;
                let _ = socket.send_to(&packet[..len], from).await;
            }
        });
        Ok(Self {
            asked,
            _task: tokio_util::task::AbortOnDropHandle::new(task),
        })
    }

    /// For programs that ask the servers of the network themselves.
    fn is_the_only_one() -> Result<bool> {
        let text = std::fs::read_to_string("/run/systemd/resolve/resolv.conf")?;
        let mut servers = text.lines().filter_map(|line| line.strip_prefix("nameserver "));
        Ok(servers.next() == Some(Self::ADDRESS) && servers.next().is_none())
    }
}

/// On Linux see tests/resolved/names.sh. On Windows it takes an administrator
/// and wintun.dll next to the test.
#[cfg(any(target_os = "linux", windows))]
#[tokio::test]
#[ignore = "changes the DNS of this system, which ABYSS_TEST_RESOLVED=1 allows"]
async fn names_reach_other_programs() -> Result<()> {
    assert_eq!(std::env::var("ABYSS_TEST_RESOLVED").as_deref(), Ok("1"));
    let pair = Pair::new().await?;
    let root = tempfile::tempdir()?;
    let state = StateDir::open(root.path().join("computer"))?;
    let mut map = pair.map(11, 22)?;
    let panel = Panel::new(&state, &map).await?;
    state.write("map.json", &panel.signed(serde_json::to_value(&map)?, "first")?)?;
    let runtime = RuntimeStatus::default();
    let (stop, wait) = tokio::sync::oneshot::channel();
    let daemon = computer::run(
        &state,
        Client::new(&panel.credentials.url)?,
        panel.credentials.clone(),
        runtime.clone(),
        async {
            let _ = wait.await;
        },
    );
    #[cfg(target_os = "linux")]
    let network = NetworkDns::new().await?;
    let peer = Some("100.65.0.22".to_owned());
    let exercise = async {
        let pending = panel.poll().await?;
        while lookup("desktop.abyss.internal").await != peer {
            let names = runtime.device_status().await.names;
            let error = names.and_then(|names| names.error);
            anyhow::ensure!(error.is_none(), "{}", error.unwrap());
            sleep(Duration::from_millis(100)).await;
        }
        #[cfg(target_os = "linux")]
        network.asked.lock().unwrap().clear();
        assert_eq!(lookup("desktop").await, peer);
        assert_eq!(lookup("laptop.abyss.internal").await.as_deref(), Some("100.65.0.11"));
        assert_eq!(lookup("printer.abyss.internal").await, None);
        #[cfg(target_os = "linux")]
        {
            let out = tokio::process::Command::new("getent")
                .args(["hosts", "100.65.0.22"])
                .output()
                .await?;
            assert!(String::from_utf8(out.stdout)?.contains("desktop.abyss.internal"));
            // Other names go where they went before, and ours never do.
            assert!(NetworkDns::is_the_only_one()?);
            assert_eq!(lookup("www.example.org").await, None);
            let asked = network.asked.lock().unwrap().clone();
            let about = |part: &str| asked.iter().any(|name| name.contains(part));
            assert!(
                about("example") && !about("abyss") && !about("in-addr"),
                "the network was asked for {asked:?}"
            );
        }

        // A new name and a new suffix need no new interface.
        map.peers[0].name = "tower".into();
        let mut renamed = serde_json::to_value(&map)?;
        renamed["dns"] = json!({"suffix":"mesh.example.com"});
        Panel::respond(pending, &panel.signed(renamed, "renamed")?).await?;
        let _pending = panel.poll().await?;
        while lookup("tower.mesh.example.com").await != peer {
            sleep(Duration::from_millis(100)).await;
        }
        assert_eq!(lookup("tower").await, peer);
        let names = runtime.device_status().await.names.context("no names")?;
        assert_eq!(names.suffix, "mesh.example.com");
        stop.send(()).unwrap();
        Ok::<_, anyhow::Error>(())
    };
    timeout(Duration::from_secs(40), async { tokio::try_join!(daemon, exercise) }).await??;
    assert_eq!(lookup("tower.mesh.example.com").await, None);
    #[cfg(target_os = "linux")]
    assert!(NetworkDns::is_the_only_one()?);
    pair.relay.shutdown();
    pair.server.shutdown().await;
    Ok(())
}

/// A peer with a kernel of its own: the packets of its Mesh interface come and
/// go through a socket in `dir`, which network namespaces do not separate.
#[cfg(target_os = "linux")]
#[tokio::test]
#[ignore = "started by exposed_programs_reach_a_peer"]
async fn role_peer() -> Result<()> {
    let Ok(dir) = std::env::var("ABYSS_SERVE_PEER") else {
        return Ok(());
    };
    let dir = std::path::Path::new(&dir);
    let socket = tokio::net::UnixDatagram::bind(dir.join("peer"))?;
    let tun = computer::MeshTun::open("100.65.0.22".parse()?, 1280)?;
    let (to_mesh, mut sent) = mpsc::channel::<Vec<u8>>(4096);
    let (received, from_mesh) = mpsc::channel::<Vec<u8>>(4096);
    socket.connect(dir.join("mesh"))?;
    let out = async {
        while let Some(packet) = sent.recv().await {
            socket.send(&packet).await?;
        }
        Ok::<_, anyhow::Error>(())
    };
    let input = async {
        let mut packet = [0; 2048];
        loop {
            let len = socket.recv(&mut packet).await?;
            received.send(packet[..len].to_vec()).await?;
        }
        #[expect(unreachable_code)]
        Ok::<_, anyhow::Error>(())
    };
    tokio::try_join!(tun.run(to_mesh, from_mesh), out, input)?;
    Ok(())
}

/// Answers every request with what it has received, or with `size` bytes.
#[cfg(target_os = "linux")]
async fn website(listener: TcpListener, name: &'static str) {
    while let Ok((mut stream, _)) = listener.accept().await {
        tokio::spawn(async move {
            let mut request = Vec::new();
            while !request.ends_with(b"\r\n\r\n") {
                request.push(stream.read_u8().await?);
            }
            let request = String::from_utf8(request)?.to_ascii_lowercase();
            let body = match request.strip_prefix("get /large ") {
                Some(_) => "x".repeat(30 << 20),
                None => format!("{name}\n{request}"),
            };
            let head = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            stream.write_all(head.as_bytes()).await?;
            stream.write_all(body.as_bytes()).await?;
            Ok::<_, anyhow::Error>(())
        });
    }
}

#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs root in a new network namespace, and curl: see docs/mesh.md"]
async fn exposed_programs_reach_a_peer() -> Result<()> {
    use abyssd::expose::{ExposeChange, ExposeKind, Exposed, Service};
    use std::process::Stdio;
    assert_ne!(
        std::fs::read_link("/proc/self/ns/net")?,
        std::fs::read_link("/proc/1/ns/net")?,
        "use an isolated network namespace"
    );
    let pair = Pair::new().await?;
    let root = tempfile::tempdir()?;
    let state = StateDir::open(root.path().join("computer"))?;
    let mut map = pair.map(11, 22)?;
    map.peers[0].accepts = vec!["tcp:80".into(), "tcp:5432".into()];
    let panel = Panel::new(&state, &map).await?;
    state.write("map.json", &panel.signed(serde_json::to_value(&map)?, "first")?)?;
    let exposed = Exposed::load(&state)?;
    let runtime = RuntimeStatus::default();
    runtime.set_exposed(exposed.clone());

    // Another program has the port on every address of this computer.
    tokio::spawn(website(TcpListener::bind("0.0.0.0:80").await?, "other program"));
    let program = TcpListener::bind("127.0.0.1:0").await?;
    let target = program.local_addr()?.port();
    tokio::spawn(website(program, "exposed program"));

    let (stop, wait) = tokio::sync::oneshot::channel();
    let daemon = computer::run(
        &state,
        Client::new(&panel.credentials.url)?,
        panel.credentials.clone(),
        runtime.clone(),
        async {
            let _ = wait.await;
        },
    );
    let exercise = async {
        let pending = panel.poll().await?;
        let peer_map = {
            let mut map = pair.map(22, 11)?;
            map.peers[0].accepts.clear();
            map
        };
        let peer = Device::new([22; 32], &peer_map)?;
        let handle = peer.handle();
        let (to_peer, rx) = mpsc::channel::<Vec<u8>>(4096);
        let (tx, mut from_peer) = mpsc::channel::<Vec<u8>>(4096);
        let socket = UdpSocket::bind("127.0.0.1:0").await?;
        let mut tasks = JoinSet::new();
        tasks.spawn(async move {
            peer.run(socket, rx, tx).await.unwrap();
        });
        tasks.spawn(attach(handle.clone(), peer_map.relays[0].clone()));

        let bridge = Arc::new(tokio::net::UnixDatagram::bind(root.path().join("mesh"))?);
        let other = tokio::process::Command::new("unshare")
            .arg("-n")
            .arg(std::env::current_exe()?)
            .args(["--ignored", "--exact", "role_peer"])
            .env("ABYSS_SERVE_PEER", root.path())
            .stdout(Stdio::null())
            .kill_on_drop(true)
            .spawn()?;
        let pid = other.id().context("no peer")?.to_string();
        while bridge.connect(root.path().join("peer")).is_err() {
            sleep(Duration::from_millis(20)).await;
        }
        let sent = bridge.clone();
        tasks.spawn(async move {
            while let Some(packet) = from_peer.recv().await {
                let _ = sent.send(&packet).await;
            }
        });
        tasks.spawn(async move {
            let mut packet = [0; 2048];
            while let Ok(len) = bridge.recv(&mut packet).await {
                if to_peer.send(packet[..len].to_vec()).await.is_err() {
                    return;
                }
            }
        });
        while pair.relay.online() != 2 || handle.status().await?.relays != 1 {
            sleep(Duration::from_millis(20)).await;
        }

        // A program in the network of the peer.
        let curl = |args: &'static [&'static str]| {
            let mut command = tokio::process::Command::new("nsenter");
            command
                .args(["-t", &pid, "-n", "curl", "-sS", "--noproxy", "*", "-m", "10"])
                .args(args);
            async move {
                let out = command.output().await?;
                let text = [out.stdout, out.stderr].concat();
                Ok::<_, anyhow::Error>(String::from_utf8(text)?)
            }
        };
        const SITE: &[&str] = &["http://100.65.0.11/"];
        let answer = curl(SITE).await?;
        assert!(answer.starts_with("other program"), "{answer}");

        // To compare: both take the same way through the Mesh.
        let large = async || {
            let start = Instant::now();
            let size = curl(&[
                "-m",
                "50",
                "-o",
                "/dev/null",
                "-w",
                "%{size_download}",
                "http://100.65.0.11/large",
            ])
            .await?;
            assert_eq!(size, (30 << 20).to_string());
            Ok::<_, anyhow::Error>(start.elapsed().as_secs_f32())
        };
        eprintln!("30 MiB from a port of the kernel in {:.1} s", large().await?);

        let website = |target| Service {
            port: 80,
            kind: ExposeKind::Http,
            target,
        };
        exposed.change(ExposeChange::Open(website(target)))?;
        let answer = curl(&["-H", "Abyss-Device: admin", "http://100.65.0.11/a"]).await?;
        assert!(answer.starts_with("exposed program\nget /a http/1.1"), "{answer}");
        assert!(answer.contains("\nabyss-device: desktop\r"), "{answer}");
        assert!(answer.contains("\nx-forwarded-for: 100.65.0.22\r"), "{answer}");
        let strange = curl(&["-H", "Host: rebind.example", "http://100.65.0.11/"]).await?;
        assert!(strange.contains("not a name of this device"), "{strange}");

        eprintln!("30 MiB from the exposed program in {:.1} s", large().await?);

        // Another protocol, on a port that nobody else has. This computer can
        // open it as well.
        exposed.change(ExposeChange::Open(Service {
            port: 5432,
            kind: ExposeKind::Tcp,
            target,
        }))?;
        const OTHER: &[&str] = &["http://100.65.0.11:5432/b"];
        let answer = curl(OTHER).await?;
        assert!(answer.starts_with("exposed program\nget /b http/1.1"), "{answer}");
        assert!(!answer.contains("abyss-device"), "{answer}");
        let mut own = timeout(Duration::from_secs(2), async {
            loop {
                match TcpStream::connect("100.65.0.11:5432").await {
                    Ok(stream) => return stream,
                    Err(_) => sleep(Duration::from_millis(20)).await,
                }
            }
        })
        .await?;
        own.write_all(b"GET /own HTTP/1.1\r\n\r\n").await?;
        let mut answer = String::new();
        own.read_to_string(&mut answer).await?;
        assert!(answer.contains("exposed program"), "{answer}");

        // The rules of the panel count for an exposed port as for any other.
        map.peers[0].accepts = vec!["tcp:80".into()];
        Panel::respond(pending, &panel.signed(serde_json::to_value(&map)?, "fewer")?).await?;
        let _pending = panel.poll().await?;
        let refused = curl(&["-m", "2", "http://100.65.0.11:5432/"]).await?;
        assert!(refused.contains("curl:"), "{refused}");

        // The kernel gets the port back.
        exposed.change(ExposeChange::Close(None))?;
        sleep(Duration::from_millis(100)).await;
        let answer = curl(SITE).await?;
        assert!(answer.starts_with("other program"), "{answer}");
        stop.send(()).unwrap();
        tasks.shutdown().await;
        Ok::<_, anyhow::Error>(())
    };
    timeout(Duration::from_secs(60), async { tokio::try_join!(daemon, exercise) }).await??;
    pair.relay.shutdown();
    pair.server.shutdown().await;
    Ok(())
}

#[cfg(target_os = "linux")]
#[tokio::test]
#[ignore = "requires an isolated Linux network namespace with a TUN"]
async fn kernel_tun_through_reality_and_relay() -> Result<()> {
    assert_ne!(
        std::fs::read_link("/proc/self/ns/net")?,
        std::fs::read_link("/proc/1/ns/net")?,
        "use an isolated network namespace"
    );
    let pair = Pair::new().await?;
    let root = tempfile::tempdir()?;
    let dir = root.path().join("computer");
    let state = StateDir::open(&dir)?;
    let mut map = pair.map(11, 22)?;
    let panel = Panel::new(&state, &map).await?;
    state.write("map.json", &panel.signed(serde_json::to_value(&map)?, "first")?)?;
    let runtime = RuntimeStatus::default();
    let _endpoint = abyssd::cli::Server::start(&state, &dir, runtime.clone())?;
    let (stop, wait) = tokio::sync::oneshot::channel();
    let daemon = computer::run(
        &state,
        Client::new(&panel.credentials.url)?,
        panel.credentials.clone(),
        runtime,
        async {
            let _ = wait.await;
        },
    );
    let exercise = async {
        let pending = panel.poll().await?;
        let mut peer_map = pair.map(22, 11)?;
        let peer = Device::new([22; 32], &peer_map)?;
        let handle = peer.handle();
        let (to_peer, rx) = mpsc::channel(4);
        let (tx, mut from_peer) = mpsc::channel(4);
        let socket = UdpSocket::bind("127.0.0.1:0").await?;
        let mut tasks = JoinSet::new();
        tasks.spawn(async move {
            peer.run(socket, rx, tx).await.unwrap();
        });
        tasks.spawn(attach(handle.clone(), peer_map.relays[0].clone()));
        while pair.relay.online() != 2
            || handle.status().await?.relays != 1
            || status(&dir).await?["relays"][0]["connected"] != true
        {
            sleep(Duration::from_millis(20)).await;
        }
        // Idle peers sleep until there is traffic. This first application
        // packet must wake both ends without any extra probes from the test.
        let application = UdpSocket::bind("100.65.0.11:0").await?;
        application.send_to(b"native", "100.65.0.22:443").await?;
        let snapshot = timeout(Duration::from_secs(7), async {
            loop {
                let view = status(&dir).await?;
                // The first selected path is published after a short window
                // in which probes on other candidate paths can also arrive.
                if view["mesh"]["peers"][0]["paths"][0]["state"] == "up"
                    && view["mesh"]["events"]
                        .as_array()
                        .is_some_and(|events| events.iter().any(|e| e["type"] == "switch"))
                {
                    return Ok::<_, anyhow::Error>(view);
                }
                sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .context("the peer did not confirm a path through the Relay")??;
        assert_eq!(snapshot["map"]["source"], "disk");
        use base64::engine::general_purpose::STANDARD;
        use sha2::{Digest, Sha256};
        assert_eq!(snapshot["mesh"]["public_key"], STANDARD.encode(public_key([11; 32])));
        let short = format!("{:x}", Sha256::digest(public_key([22; 32])));
        assert_eq!(snapshot["mesh"]["peers"][0]["public_key"], &short[..8]);
        assert_eq!(snapshot["relays"][0]["delay_ms"], snapshot["mesh"]["router"]["rtt_ms"]);
        assert_eq!(snapshot["mesh"]["tun"]["mtu"], abyss_device::MTU);
        assert_eq!(snapshot["mesh"]["lanes"][0]["state"], "ready");
        assert_eq!(snapshot["mesh"]["lanes"][0]["extra"]["entrance_index"], 0);
        let extra = &snapshot["mesh"]["lanes"][0]["extra"];
        assert!(extra["tcp_mss"].as_u64().unwrap() > 0);
        assert!(extra["tcp_bytes_sent"].as_u64().unwrap() > 0);
        assert!(extra["tcp_notsent_bytes"].is_number());
        assert!(extra["writes"].as_u64().unwrap() > 0);
        assert!(extra["write_bytes"].as_u64().unwrap() > 0);
        assert!(extra["write_wait_us"].is_number());
        assert!(extra["queue_bytes"].as_u64().unwrap() <= 1 << 20);
        assert!(extra["queue_frames"].as_u64().unwrap() <= 1024);
        assert_eq!(snapshot["mesh"]["lanes"][0]["connects"], 1);
        assert!(snapshot["mesh"]["filter"]["rules"].as_u64().unwrap() > 0);
        assert!(snapshot["mesh"]["bind"]["probes_in"].is_number());
        assert!(snapshot.get("exit").is_none());
        assert!(snapshot.get("gateway").is_none());
        assert!(
            snapshot["mesh"]["events"]
                .as_array()
                .unwrap()
                .iter()
                .any(|e| e["type"] == "switch" && e["to"] == format!("relay:{}", map.relays[0].name))
        );
        assert_eq!(snapshot["mesh"]["peers"][0]["paths"][0]["id"], 2);
        assert!(snapshot["mesh"]["peers"][0]["paths"][0]["probes_sent"].is_number());
        let stats = &snapshot["mesh"]["peers"][0];
        assert!(stats["switches"].is_number());
        assert!(stats["direct"]["state"].is_string());
        assert!(stats["paths"][0]["cost_ms"].is_number());
        assert!(stats["paths"][0]["last_pong_ago_ms"].is_number());
        assert_eq!(snapshot["mesh"]["router"]["mapped"], false);
        assert_eq!(snapshot["relays"][0]["entrance_index"], 0);
        assert_eq!(snapshot["peers"][0]["address"], "100.65.0.22");
        for secret in [
            &URL_SAFE_NO_PAD.encode([11_u8; 32]),
            &map.peers[0].key,
            &map.relays[0].key,
            &map.relays[0].token,
            &map.relays[0].reality.as_ref().unwrap().uuid,
        ] {
            assert!(!snapshot.to_string().contains(secret));
        }
        let mut packet = timeout(Duration::from_secs(4), from_peer.recv())
            .await?
            .context("peer stopped")?;
        assert_eq!(&packet[28..], b"native");
        packet[12..20].rotate_left(4);
        packet[20..24].rotate_left(2);
        packet[26..28].fill(0);
        to_peer.send(packet).await?;
        let mut response = [0; 16];
        let (n, source) = timeout(Duration::from_secs(4), application.recv_from(&mut response)).await??;
        assert_eq!(&response[..n], b"native");
        assert_eq!(source, "100.65.0.22:443".parse()?);
        // Move the direct entrance to a closed loopback address. Traffic
        // should resume through the signed Forwarder, with the same TUN,
        // UDP application socket and peer AWG session.
        use abyss_node::forwarder::{ForwardConfig, Forwarder, Protocol};
        let mut config = ForwardConfig::new(
            Protocol::Tcp,
            "127.0.0.1:0".parse()?,
            "127.0.0.1",
            pair.server.local_addr().port(),
        );
        config.allow_private = true;
        let forwarder = Forwarder::start(config).await?;
        map.relays[0].reality.as_mut().unwrap().address = "127.0.0.2".into();
        map.relays[0].entrances = serde_json::from_value(json!([{
            "address":"127.0.0.1","port":forwarder.local_addr().port(),
        }]))?;
        let mut offered = serde_json::to_value(&map)?;
        offered["peers"]
            .as_array_mut()
            .unwrap()
            .push(json!({"key":"must stay out of status"}));
        let update = panel.signed(offered, "through-forwarder")?;
        Panel::respond(pending, &update).await?;
        let pending = panel.poll().await?;
        while status(&dir).await?["relays"][0]["entrance_index"] != 1 {
            sleep(Duration::from_millis(30)).await;
        }
        let updated = status(&dir).await?;
        assert_eq!(updated["map"]["source"], "panel");
        assert_eq!(updated["map"]["left_out"], 1);
        assert_eq!(updated["map"]["why_left_out"], json!(["peers[1]: it has another form"]));
        assert!(!updated.to_string().contains("must stay out of status"));
        assert!(updated["mesh"]["lanes"][0]["extra"]["tcp_mss"].as_u64().unwrap() > 0);
        assert_eq!(updated["mesh"]["tun"], snapshot["mesh"]["tun"]);
        assert_eq!(forwarder.online(), 1);
        application.send_to(b"forwarded", "100.65.0.22:443").await?;
        let packet = timeout(Duration::from_secs(4), from_peer.recv())
            .await?
            .context("peer stopped")?;
        assert_eq!(&packet[28..], b"forwarded");
        assert!(forwarder.take_usage().up > 0);

        // A signed change to our own IP must not tear down either the
        // kernel interface or the live REALITY lane through the Forwarder.
        let index = |view: &Value| -> Result<String> {
            let name = view["mesh"]["tun"]["name"].as_str().context("missing TUN")?;
            let result = std::process::Command::new("ip")
                .args(["-o", "link", "show", "dev", name])
                .output()?;
            assert!(result.status.success());
            let out = String::from_utf8(result.stdout)?;
            Ok(out.split_once(':').context("no interface index")?.0.to_owned())
        };
        let original_index = index(&updated)?;
        map.this.ipv4 = "100.65.0.33".into();
        let update = panel.signed(serde_json::to_value(&map)?, "moved")?;
        Panel::respond(pending, &update).await?;
        let pending = panel.poll().await?;
        let moved = status(&dir).await?;
        assert_eq!(moved["address"], map.this.ipv4);
        assert_eq!(moved["mesh"]["tun"]["addresses"], json!(["100.65.0.33/10"]));
        assert_eq!(index(&moved)?, original_index);
        assert_eq!(moved["mesh"]["lanes"][0]["since"], updated["mesh"]["lanes"][0]["since"]);
        assert_eq!(moved["mesh"]["filter"]["conntrack"], 0);
        assert_eq!(forwarder.online(), 1);
        assert!(UdpSocket::bind("100.65.0.11:0").await.is_err());
        peer_map.peers[0].ipv4.clone_from(&map.this.ipv4);
        handle.apply(peer_map).await?;
        let moved_app = UdpSocket::bind("100.65.0.33:0").await?;
        moved_app.send_to(b"moved", "100.65.0.22:443").await?;
        let packet = timeout(Duration::from_secs(4), from_peer.recv())
            .await?
            .context("peer stopped")?;
        assert_eq!(&packet[12..16], &[100, 65, 0, 33]);
        assert_eq!(&packet[28..], b"moved");

        map.peers.clear();
        let update = panel.signed(serde_json::to_value(&map)?, "without-peers")?;
        Panel::respond(pending, &update).await?;
        while status(&dir).await?["peers"] != json!([]) {
            sleep(Duration::from_millis(20)).await;
        }
        let cleared = status(&dir).await?;
        assert_eq!(cleared["map"]["left_out"], 0);
        assert!(cleared["map"].get("why_left_out").is_none());
        assert_eq!(pair.relay.online(), 2);
        assert_eq!(forwarder.online(), 1);
        stop.send(()).unwrap();
        tasks.shutdown().await;
        Ok::<_, anyhow::Error>(())
    };
    timeout(Duration::from_secs(20), async { tokio::try_join!(daemon, exercise) }).await??;
    pair.relay.shutdown();
    pair.server.shutdown().await;
    Ok(())
}

#[cfg(target_os = "linux")]
#[tokio::test]
#[ignore = "requires a TUN and an isolated dummy LAN as described in docs/mesh.md"]
async fn signed_removal_releases_the_mesh_socket_mapping() -> Result<()> {
    use std::net::Ipv4Addr;
    assert_ne!(
        std::fs::read_link("/proc/self/ns/net")?,
        std::fs::read_link("/proc/1/ns/net")?
    );
    let ip = Ipv4Addr::new(192, 168, 103, 1);
    let network = abyss_portmap::Network::current();
    assert_eq!(network.interface, "lan");
    assert_eq!(network.gateway, Some(ip));
    assert!(network.router().is_some());
    let gateway = UdpSocket::bind((ip, 5351)).await?;
    let pair = Pair::new().await?;
    let map = pair.map(11, 22)?;
    let root = tempfile::tempdir()?;
    let state = StateDir::open(root.path().join("computer"))?;
    let panel = Panel::new(&state, &map).await?;
    state.write("map.json", &panel.signed(serde_json::to_value(&map)?, "first")?)?;
    let port = abyss_panel::Wireguard::load(&state)?.listen_port;
    let daemon = computer::run(
        &state,
        Client::new(&panel.credentials.url)?,
        panel.credentials.clone(),
        RuntimeStatus::default(),
        std::future::pending(),
    );
    let exercise = async {
        let mut poll = Some(panel.poll().await?);
        let mut nonce = None;
        for (round, duration) in [3600_u32, 3600, 0].into_iter().enumerate() {
            let mut packet = [0; 128];
            let (n, from) = gateway.recv_from(&mut packet).await?;
            assert_eq!(n, 60);
            assert_eq!(&packet[..2], &[2, 1]);
            assert_eq!(&packet[4..8], &duration.to_be_bytes());
            assert_eq!(packet[36], 17);
            assert_eq!(&packet[40..42], &port.to_be_bytes());
            let id = packet[24..36].to_vec();
            if let Some(previous) = nonce.replace(id.clone()) {
                assert_eq!(previous, id);
            }
            packet[1] |= 128;
            packet[8..24].fill(0);
            packet[11] = 7;
            packet[44..60].copy_from_slice(&Ipv4Addr::new(1, 1, 1, 1).to_ipv6_mapped().octets());
            gateway.send_to(&packet[..n], from).await?;
            if round == 0 {
                // The local routes and gateway address stay unchanged.
                // A new authenticated lane must renew this exact PCP lease
                // now, without waiting for the twenty-minute timer.
                assert_eq!(pair.relay.online(), 1);
                pair.relay.set_devices([]);
                assert_eq!(pair.relay.online(), 0);
                pair.relay.set_devices([public_key([11; 32])]);
            } else if let Some(pending) = poll.take() {
                assert_eq!(pair.relay.online(), 1);
                let gone = panel.signed(
                    json!({
                        "v":1,"issued_at":now(),"gone":true,
                        "network":{"id":map.network.id},"self":{"id":map.this.id}
                    }),
                    "removed",
                )?;
                Panel::respond(pending, &gone).await?;
            }
        }
        Ok::<_, anyhow::Error>(())
    };
    let (stopped, completed) = timeout(Duration::from_secs(8), async { tokio::join!(daemon, exercise) }).await?;
    completed?;
    assert!(matches!(
        stopped.unwrap_err().downcast_ref::<abyss_panel::Error>(),
        Some(abyss_panel::Error::DeviceRemoved)
    ));
    UdpSocket::bind((Ipv4Addr::UNSPECIFIED, port)).await?;
    pair.relay.shutdown();
    pair.server.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn corrupt_unauthenticated_cache_can_be_repaired_by_signed_removal() -> Result<()> {
    let root = tempfile::tempdir()?;
    let state = StateDir::open(root.path().join("computer"))?;
    let map: DeviceMap = serde_json::from_str(include_str!("../../../protocol/v1/testdata/map.plain.json"))?;
    let panel = Panel::new(&state, &map).await?;
    state.write("map.json", br#"{"v":1,"revision":"damaged""#)?;
    let gone = panel.gone(now())?;
    let daemon = computer::run(
        &state,
        Client::new(&panel.credentials.url)?,
        panel.credentials.clone(),
        RuntimeStatus::default(),
        std::future::pending(),
    );
    let answer = async {
        let (connection, header) = panel.request().await?;
        assert!(!header.contains("after="));
        Panel::respond(connection, &gone).await
    };
    let (result, sent) = timeout(Duration::from_secs(5), async { tokio::join!(daemon, answer) }).await?;
    sent?;
    assert!(matches!(
        result.unwrap_err().downcast_ref::<abyss_panel::Error>(),
        Some(abyss_panel::Error::DeviceRemoved)
    ));
    assert!(panel.credentials.removed(&state));
    Ok(())
}

#[tokio::test]
async fn a_stored_removal_allows_only_one_request_even_with_a_bad_clock() -> Result<()> {
    let root = tempfile::tempdir()?;
    let state = StateDir::open(root.path().join("computer"))?;
    let map: DeviceMap = serde_json::from_str(include_str!("../../../protocol/v1/testdata/map.plain.json"))?;
    let panel = Panel::new(&state, &map).await?;
    let gone = panel.gone(now() + 3600)?;
    state.write("map.json", &gone)?;
    assert!(panel.credentials.removed(&state));
    let daemon = computer::run(
        &state,
        Client::new(&panel.credentials.url)?,
        panel.credentials.clone(),
        RuntimeStatus::default(),
        std::future::pending(),
    );
    let answer = async {
        let stale = panel.gone(now())?;
        Panel::respond(panel.poll().await?, &stale).await
    };
    let (result, sent) = timeout(Duration::from_secs(3), async { tokio::join!(daemon, answer) }).await?;
    sent?;
    assert!(matches!(
        result.unwrap_err().downcast_ref::<abyss_panel::Error>(),
        Some(abyss_panel::Error::DeviceRemoved)
    ));
    assert_eq!(state.read("map.json")?.unwrap(), gone);
    Ok(())
}

#[tokio::test]
async fn a_new_bearer_interrupts_local_backoff_without_polling_once_a_second() -> Result<()> {
    let root = tempfile::tempdir()?;
    let state = StateDir::open(root.path().join("computer"))?;
    let map: DeviceMap = serde_json::from_str(include_str!("../../../protocol/v1/testdata/map.plain.json"))?;
    let panel = Panel::new(&state, &map).await?;
    let daemon = computer::run(
        &state,
        Client::new(&panel.credentials.url)?,
        panel.credentials.clone(),
        RuntimeStatus::default(),
        std::future::pending(),
    );
    let answer = async {
        for _ in 0..3 {
            let (mut connection, header) = panel.request().await?;
            assert!(header.contains(&panel.credentials.bearer));
            connection
                .write_all(b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                .await?;
        }
        // Third backoff is 3.2..4.8 seconds. Changing only the token
        // should wake the local credential check before the deadline.
        assert!(timeout(Duration::from_millis(1350), panel.poll()).await.is_err());
        let mut credentials: Value = serde_json::from_slice(&state.read("credentials.json")?.unwrap())?;
        let new = format!("abyss-dk1-{}-{}", panel.credentials.device_id, "b".repeat(43));
        credentials["bearer"] = json!(new);
        state.write("credentials.json", &serde_json::to_vec(&credentials)?)?;
        let (connection, header) = timeout(Duration::from_millis(1500), panel.request()).await??;
        assert!(header.contains(&new));
        Panel::respond(connection, &panel.gone(now())?).await
    };
    let (result, sent) = timeout(Duration::from_secs(11), async { tokio::join!(daemon, answer) }).await?;
    sent?;
    assert!(matches!(
        result.unwrap_err().downcast_ref::<abyss_panel::Error>(),
        Some(abyss_panel::Error::DeviceRemoved)
    ));
    Ok(())
}

#[tokio::test]
async fn a_stopping_computer_tells_the_panel_once_and_waits_for_no_answer() -> Result<()> {
    let map: DeviceMap = serde_json::from_str(include_str!("../../../protocol/v1/testdata/map.plain.json"))?;
    // An older panel does not know the call, and a lost one says nothing.
    for answers in [true, false] {
        let root = tempfile::tempdir()?;
        let state = StateDir::open(root.path().join("computer"))?;
        let panel = Panel::new(&state, &map).await?;
        let exit = Exit::start(&state).await;
        let status = RuntimeStatus::default();
        status.set_exit(Some(exit.handle.clone()));
        let (stop, wait) = tokio::sync::oneshot::channel();
        let daemon = computer::run(
            &state,
            Client::new(&panel.credentials.url)?,
            panel.credentials.clone(),
            status,
            async {
                let _ = wait.await;
            },
        );
        let exercise = async {
            let _poll = panel.poll().await?;
            exit.handle.act(Action::Off).await?;
            let mut credentials: Value = serde_json::from_slice(&state.read("credentials.json")?.unwrap())?;
            let new = format!("abyss-dk1-{}-{}", panel.credentials.device_id, "b".repeat(43));
            credentials["bearer"] = json!(new);
            state.write("credentials.json", &serde_json::to_vec(&credentials)?)?;
            stop.send(()).unwrap();
            let (mut conn, header) = panel.stopping().await?;
            assert!(header.contains(&format!("Bearer {new}\r\n")));
            if answers {
                conn.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    .await?;
            }
            let said = Instant::now();
            // The exit and its kill switch end in the meantime.
            while exit.handle.act(Action::Off).await.is_ok() {
                sleep(Duration::from_millis(10)).await;
            }
            assert!(said.elapsed() < Duration::from_secs(1));
            Ok::<_, anyhow::Error>((conn, said))
        };
        let (_conn, said) = timeout(Duration::from_secs(5), async {
            let (stopped, said) = tokio::join!(daemon, exercise);
            stopped?;
            said
        })
        .await??;
        assert!(said.elapsed() < Duration::from_millis(if answers { 1500 } else { 2500 }));
        assert!(panel.is_left_alone().await);
    }
    Ok(())
}

#[tokio::test]
async fn a_removed_computer_does_not_say_that_it_stops() -> Result<()> {
    let root = tempfile::tempdir()?;
    let state = StateDir::open(root.path().join("computer"))?;
    let map: DeviceMap = serde_json::from_str(include_str!("../../../protocol/v1/testdata/map.plain.json"))?;
    let panel = Panel::new(&state, &map).await?;
    state.write("map.json", &panel.gone(now())?)?;
    let (stop, wait) = tokio::sync::oneshot::channel();
    let daemon = computer::run(
        &state,
        Client::new(&panel.credentials.url)?,
        panel.credentials.clone(),
        RuntimeStatus::default(),
        async {
            let _ = wait.await;
        },
    );
    let exercise = async {
        let poll = panel.poll().await?;
        stop.send(()).unwrap();
        Ok::<_, anyhow::Error>(poll)
    };
    let (stopped, poll) = timeout(Duration::from_secs(5), async { tokio::join!(daemon, exercise) }).await?;
    stopped?;
    let _poll = poll?;
    assert!(panel.is_left_alone().await);
    Ok(())
}

#[cfg(target_os = "linux")]
#[tokio::test]
#[ignore = "requires TUN and isolated Linux networking"]
async fn an_expired_map_leaves_the_same_tun_alone_until_renewal() -> Result<()> {
    assert_ne!(
        std::fs::read_link("/proc/self/ns/net")?,
        std::fs::read_link("/proc/1/ns/net")?
    );
    let pair = Pair::new().await?;
    let root = tempfile::tempdir()?;
    let dir = root.path().join("computer");
    let state = StateDir::open(&dir)?;
    let mut map = pair.map(11, 22)?;
    let panel = Panel::new(&state, &map).await?;
    map.expires_at = now() + 4;
    let mut signed = serde_json::to_value(&map)?;
    // A client ignores unknown fields of the panel without acting on them.
    signed["gateway"] = json!({"clients":[{}]});
    signed["internet"] = json!({"exits":[{}],"sites":[]});
    state.write("map.json", &panel.signed(signed, "cached")?)?;
    let runtime = RuntimeStatus::default();
    let _endpoint = abyssd::cli::Server::start(&state, &dir, runtime.clone())?;
    let (stop, wait) = tokio::sync::oneshot::channel();
    let daemon = computer::run(
        &state,
        Client::new(&panel.credentials.url)?,
        panel.credentials.clone(),
        runtime,
        async {
            let _ = wait.await;
        },
    );
    let exercise = async {
        let (mut pending, header) = panel.request().await?;
        assert!(header.contains("after=cached"));
        while pair.relay.online() != 1 || status(&dir).await?["relays"][0]["connected"] != true {
            sleep(Duration::from_millis(25)).await;
        }
        let before = status(&dir).await?;
        let application = UdpSocket::bind("100.65.0.11:0").await?;
        let tunnel = before["mesh"]["tun"].clone();
        assert_eq!(tunnel["addresses"], json!(["100.65.0.11/10"]));
        assert!(before.get("gateway").is_none() && before.get("internet").is_none());
        assert!(TcpListener::bind("100.65.0.11:1080").await.is_ok());
        while status(&dir).await?["map"]["ended"] != true || pair.relay.online() != 0 {
            sleep(Duration::from_millis(25)).await;
        }
        let ended = status(&dir).await?;
        assert_eq!(ended["mesh"]["tun"], tunnel);
        assert_eq!(ended["runtime"]["peers"], 0);
        assert_eq!(ended["peers"], json!([]));
        assert_eq!(ended["relays"], json!([]));
        assert_eq!(ended["mesh"]["filter"]["rules"], 0);
        application.send_to(b"no-grant", "100.65.0.22:443").await?;
        pending
            .write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
            .await?;
        let (pending, header) = panel.request().await?;
        assert!(!header.contains("after="));
        map.issued_at = now();
        map.expires_at = now() + 3600;
        Panel::respond(pending, &panel.signed(serde_json::to_value(&map)?, "renewed")?).await?;
        while pair.relay.online() != 1 || status(&dir).await?["relays"][0]["connected"] != true {
            sleep(Duration::from_millis(25)).await;
        }
        let resumed = status(&dir).await?;
        assert_eq!(resumed["mesh"]["tun"], tunnel);
        assert_eq!(resumed["runtime"]["peers"], 1);
        assert_eq!(resumed["map"]["ended"], false);
        application.send_to(b"back", "100.65.0.22:443").await?;
        stop.send(()).unwrap();
        Ok::<_, anyhow::Error>(())
    };
    timeout(Duration::from_secs(17), async { tokio::try_join!(daemon, exercise) }).await??;
    pair.relay.shutdown();
    pair.server.shutdown().await;
    Ok(())
}

#[cfg(target_os = "linux")]
#[tokio::test]
#[ignore = "needs root in a new network namespace: see docs/mesh.md"]
async fn another_vpn_carries_the_mesh_and_lets_it_pass() -> Result<()> {
    use std::process::{Command, Stdio};

    fn run(program: &str, script: &str) -> Result<String> {
        let mut child = Command::new(program)
            .args(if program == "ip" { ["-batch", "-"] } else { ["-f", "-"] })
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()?;
        std::io::Write::write_all(&mut child.stdin.take().unwrap(), script.as_bytes())?;
        let out = child.wait_with_output()?;
        anyhow::ensure!(out.status.success(), "{program} refused {script}");
        Ok(String::from_utf8(out.stdout)?)
    }
    /// The interfaces that the Mesh socket belongs to, or `*`.
    fn bound(port: u16) -> Result<String> {
        let out = Command::new("ss")
            .args(["-Huan", &format!("sport = {port}")])
            .output()?;
        Ok(String::from_utf8(out.stdout)?)
    }
    async fn until(what: &str, mut done: impl FnMut() -> Result<bool>) -> Result<()> {
        timeout(Duration::from_secs(15), async {
            while !done()? {
                sleep(Duration::from_millis(50)).await;
            }
            Ok(())
        })
        .await
        .with_context(|| what.to_owned())?
    }

    assert_ne!(
        std::fs::read_link("/proc/self/ns/net")?,
        std::fs::read_link("/proc/1/ns/net")?,
        "use an isolated network namespace"
    );
    run(
        "ip",
        "link set lo up
        link add eth0 type dummy
        addr add 192.168.1.2/24 dev eth0
        link set eth0 up
        route add default via 192.168.1.1
        tuntap add dev tun0 mode tun
        addr add 10.2.0.2/32 dev tun0
        link set tun0 up
        route add default dev tun0 table 51820
        rule add pref 101 not fwmark 51820 table 51820
        rule add pref 100 table main suppress_prefixlength 0",
    )?;
    let pair = Pair::new().await?;
    let root = tempfile::tempdir()?;
    let dir = root.path().join("computer");
    let state = StateDir::open(&dir)?;
    let map = pair.map(11, 22)?;
    let panel = Panel::new(&state, &map).await?;
    state.write("map.json", &panel.signed(serde_json::to_value(&map)?, "first")?)?;
    let key: Value = serde_json::from_slice(&state.read("wireguard.json")?.context("no key")?)?;
    let port = key["listen_port"].as_u64().unwrap() as u16;
    let runtime = RuntimeStatus::default();
    let _endpoint = abyssd::cli::Server::start(&state, &dir, runtime.clone())?;
    let (stop, wait) = tokio::sync::oneshot::channel();
    let daemon = computer::run(
        &state,
        Client::new(&panel.credentials.url)?,
        panel.credentials.clone(),
        runtime,
        async {
            let _ = wait.await;
        },
    );
    let exercise = async {
        let _pending = panel.poll().await?;
        until("the Mesh socket belongs to the VPN", || {
            Ok(bound(port)?.contains("%tun0:"))
        })
        .await?;
        let application = UdpSocket::bind("100.65.0.11:0").await?;
        let peer = |port: u16| std::net::SocketAddr::from(([100, 65, 0, 22], port));
        // A kill switch of wg-quick, then one that also looks at the
        // connection: neither lets anything pass without the mark.
        for (change, rule) in [
            ("rule show", "meta mark 51820"),
            (
                "rule add pref 102 not fwmark 0x6d6f6c65 table 51820
                rule del pref 101",
                "ct mark 0xf41 meta mark 0x6d6f6c65",
            ),
        ] {
            run("ip", change)?;
            run(
                "nft",
                &format!(
                    "add table inet vpn
                    delete table inet vpn
                    table inet vpn {{
                        chain out {{ type filter hook output priority 0; policy drop;
                            oifname {{ lo, tun0 }} accept
                            {rule} accept
                        }}
                        chain in {{ type filter hook input priority 0; policy drop;
                            iifname {{ lo, tun0 }} accept
                            {rule} accept
                        }}
                    }}"
                ),
            )?;
            // The agent looks at the rules again every five seconds.
            until("the kill switch lets the Mesh pass", || {
                Ok(application.try_send_to(b"inside", peer(443)).is_ok())
            })
            .await?;
            assert!(application.try_send_to(b"dns", peer(53)).is_err(), "DNS got past");
            let outside = UdpSocket::bind("192.168.1.2:0").await?;
            outside.connect("192.168.1.1:443").await?;
            assert!(outside.try_send(b"outside").is_err(), "the local network got past");
        }
        drop(application);

        // A firewall without such a mark. Only the user can change it.
        let notes = async || -> Result<String> { Ok(status(&dir).await?["notes"].to_string()) };
        assert_eq!(notes().await?, "[]");
        run("nft", "flush chain inet vpn out")?;
        let told = timeout(Duration::from_secs(15), async {
            while !notes()
                .await?
                .contains("the VPN on tun0 blocks connections to the Mesh")
            {
                sleep(Duration::from_millis(100)).await;
            }
            Ok::<_, anyhow::Error>(())
        });
        told.await.context("the status does not tell about the block")??;

        // The tunnel is gone and its kill switch stays: the agent tries, and
        // nothing gets out. Once the VPN is off as a whole, Mesh goes on
        // without a restart.
        let sent = || -> Result<u64> {
            let out = Command::new("ip").args(["-j", "-s", "link", "show", "eth0"]).output()?;
            let links: Value = serde_json::from_slice(&out.stdout)?;
            links[0]["stats64"]["tx"]["packets"].as_u64().context("no counter")
        };
        run("nft", "add rule inet vpn out oifname lo accept")?;
        run("ip", "link del tun0")?;
        until("the Mesh tries without the VPN", || {
            let sockets = bound(port)?;
            Ok(sockets.contains(&format!("0.0.0.0:{port}")) && !sockets.contains('%'))
        })
        .await?;
        let before = sent()?;
        sleep(Duration::from_secs(3)).await;
        assert_eq!(sent()?, before, "the Mesh got past the kill switch");
        run("nft", "delete table inet vpn")?;
        until("the Mesh uses the ordinary network", || Ok(sent()? > before)).await?;
        let marks = Command::new("nft")
            .args(["list", "table", "inet", "abyss_mesh"])
            .output()?;
        assert!(!marks.status.success(), "rules are left");
        assert_eq!(notes().await?, "[]");
        run(
            "ip",
            "tuntap add dev tun1 mode tun
            addr add 10.2.0.2/32 dev tun1
            link set tun1 up
            route add default dev tun1 table 51820",
        )?;
        until("the Mesh returns into the VPN", || Ok(bound(port)?.contains("%tun1:"))).await?;
        stop.send(()).unwrap();
        Ok::<_, anyhow::Error>(())
    };
    timeout(Duration::from_secs(60), async { tokio::try_join!(daemon, exercise) }).await??;
    let marks = Command::new("nft")
        .args(["list", "table", "inet", "abyss_mesh"])
        .output()?;
    assert!(!marks.status.success(), "rules are left");
    pair.relay.shutdown();
    pair.server.shutdown().await;
    Ok(())
}

/// Windows has no namespaces, so this VPN carries only a network that the
/// computer does not use.
#[cfg(windows)]
#[tokio::test]
#[ignore = "creates network interfaces: needs an administrator, and wintun.dll at ABYSS_WINTUN"]
async fn another_vpn_carries_the_mesh_on_windows() -> Result<()> {
    use route_manager::{Route, RouteManager};
    use wfp::{ActionType, FilterBuilder, FilterEngineBuilder, IpAddressConditionBuilder, Layer, Transaction};

    let driver = std::env::current_exe()?.with_file_name("wintun.dll");
    std::fs::copy(std::env::var_os("ABYSS_WINTUN").context("no driver")?, &driver)?;
    let vpn = async || -> Result<tun_rs::SyncDevice> {
        let device = tun_rs::DeviceBuilder::new()
            .wintun_file(driver.to_string_lossy().into())
            .name("Other VPN")
            .ipv4(std::net::Ipv4Addr::new(10, 2, 0, 2), 32, None)
            .build_sync()?;
        RouteManager::new()?.add(&Route::new([32, 0, 0, 0].into(), 8).with_if_index(device.if_index()?))?;
        Ok(device)
    };
    let root = tempfile::tempdir()?;
    let dir = root.path().join("computer");
    let state = StateDir::open(&dir)?;
    let pair = Pair::new().await?;
    let map = pair.map(11, 22)?;
    let panel = Panel::new(&state, &map).await?;
    state.write("map.json", &panel.signed(serde_json::to_value(&map)?, "first")?)?;
    let key: Value = serde_json::from_slice(&state.read("wireguard.json")?.context("no key")?)?;
    let port = key["listen_port"].as_u64().unwrap() as u16;
    // The Mesh socket excludes another one on the address that it has.
    let free = |address: &str, port: u16| std::net::UdpSocket::bind((address, port)).is_ok();
    let everywhere = || !free("0.0.0.0", port);
    let inside = || free("10.2.0.2", 0) && !free("10.2.0.2", port) && !everywhere();
    let until = async |what: &str, done: &dyn Fn() -> bool| -> Result<()> {
        timeout(Duration::from_secs(20), async {
            while !done() {
                sleep(Duration::from_millis(100)).await;
            }
        })
        .await
        .with_context(|| what.to_owned())
    };
    let runtime = RuntimeStatus::default();
    let pipe = std::path::PathBuf::from(format!(r"\\.\pipe\abyss-test-{}", Uuid::new_v4()));
    let _endpoint = abyssd::cli::Server::bind(&state, &pipe, runtime.clone())?;
    let http = reqwest::Client::builder().no_proxy().windows_named_pipe(pipe).build()?;
    let notes = async || -> Result<String> {
        let status = http.get("http://unix/v1/status").send().await?.bytes().await?;
        Ok(serde_json::from_slice::<Value>(&status)?["notes"].to_string())
    };
    let (stop, wait) = tokio::sync::oneshot::channel();
    let other = vpn().await?;
    let daemon = computer::run(
        &state,
        Client::new(&panel.credentials.url)?,
        panel.credentials.clone(),
        runtime.clone(),
        async {
            let _ = wait.await;
        },
    );
    let exercise = async {
        let _pending = panel.poll().await?;
        until("the Mesh socket belongs to the VPN", &inside).await?;
        assert_eq!(notes().await?, "[]");
        // The kill switch of another program.
        let mut engine = FilterEngineBuilder::default().dynamic().open()?;
        let change = Transaction::new(&mut engine)?;
        let range = IpAddressConditionBuilder::remote().subnet_v4([100, 64, 0, 0].into(), 10);
        FilterBuilder::default()
            .name("Abyss test")
            .description("")
            .layer(Layer::ConnectV4)
            .action(ActionType::Block)
            .condition(range.build())
            .add(&change)?;
        change.commit()?;
        assert!(
            notes()
                .await?
                .contains("the VPN on Other VPN blocks connections to the Mesh")
        );
        drop(engine);
        drop(other);
        until("the Mesh goes on without the VPN", &everywhere).await?;
        assert_eq!(notes().await?, "[]");
        let _other = vpn().await?;
        until("the Mesh returns into the VPN", &inside).await?;
        stop.send(()).unwrap();
        Ok::<_, anyhow::Error>(())
    };
    timeout(Duration::from_secs(90), async { tokio::try_join!(daemon, exercise) }).await??;
    pair.relay.shutdown();
    pair.server.shutdown().await;
    Ok(())
}

#[cfg(target_os = "linux")]
#[tokio::test]
#[ignore = "requires TUN and isolated Linux networking"]
async fn a_busy_udp_port_recovers_while_the_panel_holds_the_poll() -> Result<()> {
    assert_ne!(
        std::fs::read_link("/proc/self/ns/net")?,
        std::fs::read_link("/proc/1/ns/net")?
    );
    let pair = Pair::new().await?;
    let root = tempfile::tempdir()?;
    let dir = root.path().join("computer");
    let state = StateDir::open(&dir)?;
    let mut map = pair.map(11, 22)?;
    let panel = Panel::new(&state, &map).await?;
    map.issued_at = now() - 86_401;
    state.write("map.json", &panel.signed(serde_json::to_value(&map)?, "old")?)?;
    let port = abyss_panel::Wireguard::load(&state)?.listen_port;
    let busy = UdpSocket::bind(("0.0.0.0", port)).await?;
    let runtime = RuntimeStatus::default();
    let _endpoint = abyssd::cli::Server::start(&state, &dir, runtime.clone())?;
    let (stop, wait) = tokio::sync::oneshot::channel();
    let daemon = computer::run(
        &state,
        Client::new(&panel.credentials.url)?,
        panel.credentials.clone(),
        runtime,
        async {
            let _ = wait.await;
        },
    );
    let exercise = async {
        let (_pending, header) = panel.request().await?;
        assert!(!header.contains("after="));
        while !status(&dir).await?["map"]["error"].is_string() {
            sleep(Duration::from_millis(30)).await;
        }
        assert_eq!(status(&dir).await?["address"], map.this.ipv4);
        drop(busy);
        while pair.relay.online() != 1 || status(&dir).await?["relays"][0]["connected"] != true {
            sleep(Duration::from_millis(30)).await;
        }
        assert!(status(&dir).await?["map"]["error"].is_null());
        stop.send(()).unwrap();
        // It holds the last call as well, and the teardown does not wait.
        let _held = panel.stopping().await?;
        while pair.relay.online() != 0 || UdpSocket::bind(("0.0.0.0", port)).await.is_err() {
            sleep(Duration::from_millis(30)).await;
        }
        Ok::<_, anyhow::Error>(())
    };
    timeout(Duration::from_secs(14), async { tokio::try_join!(daemon, exercise) }).await??;
    pair.relay.shutdown();
    pair.server.shutdown().await;
    Ok(())
}
