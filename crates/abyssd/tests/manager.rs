#[allow(dead_code)]
mod panel;

use abyss_core::StateDir;
use abyss_device::{Device, DeviceHandle, public_key};
use abyss_protocol::{self as api, DeviceMap, Snapshot};
use abyss_proxy::{self as proxy, DomainList, decode_key};
use abyssd::{
    control::Runtime,
    manager::{Manager, Options},
};
use anyhow::{Result, bail};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use rustls::pki_types::{CertificateDer, pem::PemObject};
use sha2::{Digest, Sha256};
use std::sync::Arc;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    sync::mpsc,
    task::JoinSet,
    time::{Duration, sleep, timeout},
};
use uuid::Uuid;

const LOCAL: &str = "127.0.0.1:0";
const WAIT: Duration = Duration::from_secs(5);

fn options() -> Options {
    Options {
        listen: "127.0.0.1".parse().unwrap(),
        edge_port: 443,
        lab_private: true,
        monitor: false,
        acme_directory: None,
        status: Default::default(),
    }
}

fn manager() -> Result<(tempfile::TempDir, Manager)> {
    let dir = tempfile::tempdir()?;
    let state = StateDir::open(dir.path().join("node"))?;
    Ok((dir, Manager::new(state, options(), None)?))
}

async fn echo() -> Result<(u16, tokio::task::JoinHandle<()>)> {
    let listener = TcpListener::bind(LOCAL).await?;
    let port = listener.local_addr()?.port();
    let task = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let (mut read, mut write) = stream.split();
        let _ = tokio::io::copy(&mut read, &mut write).await;
    });
    Ok((port, task))
}

#[test]
fn local_snapshot_state_must_be_separate() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let state = StateDir::open(tmp.path().join("node"))?;
    let mut public = options();
    public.listen = "::".parse()?;
    assert!(Manager::new(state.clone(), public, None).is_err());
    state.write("credentials.json", b"{}")?;
    assert!(Manager::new(state.clone(), options(), None).is_err());
    Ok(())
}

#[tokio::test]
async fn revoke_disable_and_release_exit_identity() -> Result<()> {
    let (tmp, mut mgr) = manager()?;
    let state = StateDir::open(tmp.path().join("node"))?;
    let mut config = Snapshot::decode(include_bytes!("../../../protocol/v1/testdata/config.active.json"))?;
    let port = TcpListener::bind(LOCAL).await?.local_addr()?.port();
    config.users[0].expires_at = None;
    let inbound = config.node.as_mut().unwrap().inbound.as_mut().unwrap();
    inbound.port = port;
    let name = inbound.server_names[0].clone();
    let short_id = inbound.short_ids[0].clone();
    mgr.apply(&config).await?;
    let report = mgr.collect();
    assert!(report.inbound.listening);
    let key = report.inbound.public_key;
    let client = proxy::Client {
        server: "127.0.0.1".into(),
        port,
        name,
        uuid: config.users[0].uuid.parse()?,
        carrier: proxy::Carrier::Reality {
            public_key: decode_key(&key)?,
            short_id,
        },
    };
    let (origin, echo) = echo().await?;
    let mut conn = client
        .connect(proxy::Target {
            host: "127.0.0.1".into(),
            port: origin,
        })
        .await?;
    #[cfg(unix)]
    let (_endpoint, http) = {
        let socket = tmp.path().join("status.sock");
        let endpoint = abyssd::cli::Server::bind(&state, &socket, mgr.status().unwrap())?;
        let http = reqwest::Client::builder().unix_socket(socket).no_proxy().build()?;
        (endpoint, http)
    };
    let mut buf = [0; 5];
    for _round in 1..=2 {
        conn.write_all(b"hello").await?;
        conn.flush().await?;
        timeout(WAIT, conn.read_exact(&mut buf)).await??;
        assert_eq!(&buf, b"hello");
        let report = mgr.collect();
        assert_eq!(report.online, 1);
        assert_eq!(report.users.len(), 1);
        assert_eq!(report.users[0].id, config.users[0].id);
        assert_eq!((report.traffic.up, report.traffic.down), (5, 5));
        assert!(mgr.collect().users.is_empty());
        #[cfg(unix)]
        {
            let doc = http.get("http://unix/v1/status").send().await?.bytes().await?;
            let status: serde_json::Value = serde_json::from_slice(&doc)?;
            assert_eq!(status["up"], 5 * _round);
            assert_eq!(status["roles"][0]["down"], 5 * _round);
            assert_eq!(status["connections"], 1);
            assert_eq!(status["pending_users"], 0);
            let data = http.get("http://unix/v1/users").send().await?.text().await?;
            assert!(!data.contains(&config.users[0].uuid));
            let users: Vec<abyssd::cli::User> = serde_json::from_str(&data)?;
            let user = users.iter().find(|u| u.id == config.users[0].id).unwrap();
            assert_eq!((user.up, user.down, user.connections), (5 * _round, 5 * _round, 1));
        }
        // Adding a separate profile must preserve this established stream.
        let extra = Snapshot::decode(include_bytes!("../../../protocol/v1/testdata/config.profiles.json"))?;
        let mut profile = extra.node.unwrap().inbound.unwrap().profiles.remove(0);
        let node = config.node.as_mut().unwrap();
        node.status = "draining".into();
        profile.port = TcpListener::bind(LOCAL).await?.local_addr()?.port();
        node.inbound.as_mut().unwrap().profiles = vec![profile];
        config.users.truncate(1);
        mgr.apply(&config).await?;
    }
    config.users.clear();
    mgr.apply(&config).await?;
    assert!(matches!(timeout(WAIT, conn.read(&mut buf)).await?, Ok(0) | Err(_)));
    timeout(WAIT, echo).await??;
    assert!(mgr.collect().inbound.listening);
    config.node.as_mut().unwrap().status = "disabled".into();
    mgr.apply(&config).await?;
    let disabled = mgr.collect();
    assert!(!disabled.inbound.listening);
    assert_eq!(disabled.inbound.public_key, key);
    assert!(TcpStream::connect(("127.0.0.1", port)).await.is_err());
    config.node.as_mut().unwrap().status = "active".into();
    mgr.apply(&config).await?;
    assert_eq!(mgr.collect().inbound.public_key, key);
    let idle = Snapshot::decode(include_bytes!("../../../protocol/v1/testdata/config.idle.json"))?;
    mgr.apply(&idle).await?;
    assert!(state.read("reality.key")?.is_none());
    mgr.apply(&config).await?;
    assert_ne!(mgr.collect().inbound.public_key, key);
    mgr.shutdown().await;
    Ok(())
}

/// End TLS for `relay.example.com` in front of a port of this node.
async fn tls_server(origin: u16, tasks: &mut JoinSet<()>) -> Result<(u16, Vec<u8>)> {
    use tokio_rustls::{TlsAcceptor, rustls};
    let cert = rcgen::generate_simple_self_signed(["relay.example.com".to_owned()])?;
    let root = cert.cert.der().to_vec();
    let key = rustls::pki_types::PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der());
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(vec![cert.cert.into()], key.into())?;
    let tls = TlsAcceptor::from(Arc::new(config));
    let listener = TcpListener::bind(LOCAL).await?;
    let port = listener.local_addr()?.port();
    tasks.spawn(async move {
        let mut clients = JoinSet::new();
        while let Ok((socket, _)) = listener.accept().await {
            let tls = tls.clone();
            clients.spawn(async move {
                let mut client = tls.accept(socket).await.unwrap();
                let mut origin = TcpStream::connect(("127.0.0.1", origin)).await.unwrap();
                let _ = tokio::io::copy_bidirectional(&mut client, &mut origin).await;
            });
        }
    });
    Ok((port, root))
}

struct Computer {
    handle: DeviceHandle,
    input: mpsc::Sender<Vec<u8>>,
    output: mpsc::Receiver<Vec<u8>>,
}

impl Computer {
    async fn relays(&self, count: usize) -> Result<()> {
        timeout(WAIT, async {
            while self.handle.status().await?.relays != count {
                sleep(Duration::from_millis(20)).await;
            }
            Ok(())
        })
        .await?
    }
}

#[tokio::test]
async fn a_relay_over_websocket_does_not_depend_on_the_exit() -> Result<()> {
    let (_tmp, mut mgr) = manager()?;
    let mut config = Snapshot::decode(include_bytes!("../../../protocol/v1/testdata/config.active.json"))?;
    let websocket = Snapshot::decode(include_bytes!(
        "../../../protocol/v1/testdata/config.relay-websocket.json"
    ))?;
    let mut relay = websocket.node.unwrap().relay.unwrap();
    let port = TcpListener::bind(LOCAL).await?.local_addr()?.port();
    relay.port = port;
    relay.devices.truncate(2);
    for (device, key) in relay.devices.iter_mut().zip([11, 22]) {
        device.key = URL_SAFE_NO_PAD.encode(public_key([key; 32]));
    }
    let token = decode_key(&relay.token)?;
    let id: Uuid = relay.uuid.parse()?;

    // Alone it needs no REALITY key.
    let node = config.node.as_mut().unwrap();
    let mut inbound = node.inbound.take().unwrap();
    inbound.port = TcpListener::bind(LOCAL).await?.local_addr()?.port();
    let exit = inbound.port;
    let users = std::mem::take(&mut config.users);
    node.role = "relay".into();
    node.relay = Some(relay);
    mgr.apply(&config).await?;
    let report = mgr.collect();
    assert!(mgr.reportable() && report.inbound.listening && report.inbound.public_key.is_empty());
    let relay_key = report.inbound.link_key;

    let mut tasks = JoinSet::new();
    let (tls, root) = tls_server(port, &mut tasks).await?;
    let mut computers = Vec::new();
    for (me, other) in [(11, 22), (22, 11)] {
        let mut map: DeviceMap =
            serde_json::from_slice(include_bytes!("../../../protocol/v1/testdata/map.plain.json"))?;
        map.issued_at = abyss_core::now();
        map.expires_at = map.issued_at + 3600;
        map.this.ipv4 = format!("100.65.0.{me}");
        map.this.key = URL_SAFE_NO_PAD.encode(public_key([me; 32]));
        map.peers.truncate(1);
        map.peers[0].ipv4 = format!("100.65.0.{other}");
        map.peers[0].key = URL_SAFE_NO_PAD.encode(public_key([other; 32]));
        map.peers[0].accepts = vec!["udp:443".into()];
        map.relays[0] = api::DeviceMapRelay {
            key: relay_key.clone(),
            token: URL_SAFE_NO_PAD.encode(token),
            url: format!("wss://relay.example.com:{tls}/{id}"),
            reality: None,
            watch: None,
            ..map.relays[0].clone()
        };
        let device = Device::new([me; 32], &map)?;
        let handle = device.handle();
        let (input, from_host) = mpsc::channel(8);
        let (to_host, output) = mpsc::channel(8);
        let socket = UdpSocket::bind(LOCAL).await?;
        tasks.spawn(async move { device.run(socket, from_host, to_host).await.unwrap() });
        let (host, port, path) = map.relays[0].websocket().unwrap();
        let client = proxy::Client {
            server: "127.0.0.1".into(),
            port,
            name: host.into(),
            uuid: id,
            carrier: proxy::Carrier::WebSocket {
                path: path.into(),
                roots: vec![root.clone()],
            },
        };
        let (stream, _) = client.relay_monitored().await?;
        let link = handle.clone();
        tasks.spawn(async move { drop(link.attach(2, stream).await) });
        computers.push(Computer { handle, input, output });
    }
    let [a, b] = &mut computers[..] else { unreachable!() };
    a.relays(1).await?;
    b.relays(1).await?;
    let packet = [
        &[0x45, 0, 0, 32, 0, 0, 0, 0, 64, 17, 0, 0, 100, 65, 0, 11, 100, 65, 0, 22][..],
        &[0xc3, 0x50, 1, 0xbb, 0, 12, 0, 0, b't', b'e', b's', b't'],
    ]
    .concat();
    a.input.send(packet.clone()).await?;
    assert_eq!(timeout(WAIT, b.output.recv()).await?, Some(packet.clone()));

    // An exit appears, changes its settings and is paused next to the relay.
    let node = config.node.as_mut().unwrap();
    node.role.clear();
    node.roles = vec!["exit_node".into(), "relay".into()];
    node.inbound = Some(inbound);
    config.users = users;
    mgr.apply(&config).await?;
    let report = mgr.collect();
    assert!(report.inbound.listening && !report.inbound.public_key.is_empty());
    assert_eq!(report.inbound.link_key, relay_key);
    assert!(TcpStream::connect(("127.0.0.1", exit)).await.is_ok());
    let roles = report.by_role.unwrap();
    assert_eq!(roles.relay.as_ref().unwrap().online, 2);
    assert!(roles.relay.unwrap().traffic.up > 0);
    config.node.as_mut().unwrap().inbound.as_mut().unwrap().server_names = vec!["www.example.org".into()];
    mgr.apply(&config).await?;
    config.node.as_mut().unwrap().inbound.as_mut().unwrap().paused = true;
    config.protected_users = std::mem::take(&mut config.users);
    mgr.apply(&config).await?;
    assert!(mgr.collect().inbound.listening);
    assert!(TcpStream::connect(("127.0.0.1", exit)).await.is_err());
    a.input.send(packet.clone()).await?;
    assert_eq!(timeout(WAIT, b.output.recv()).await?, Some(packet));
    assert_eq!(a.handle.details().await?.relays[0].connects, 1);

    // Only the computer that is gone from the list loses its connection.
    config.node.as_mut().unwrap().relay.as_mut().unwrap().devices.remove(1);
    mgr.apply(&config).await?;
    b.relays(0).await?;
    a.relays(1).await?;
    // The port closes together with the role.
    let node = config.node.as_mut().unwrap();
    node.relay = None;
    node.roles.clear();
    node.role = "exit_node".into();
    mgr.apply(&config).await?;
    a.relays(0).await?;
    assert!(TcpStream::connect(("127.0.0.1", port)).await.is_err());
    assert!(mgr.collect().inbound.link_key.is_empty());
    mgr.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn an_exit_and_a_relay_behind_one_https_server() -> Result<()> {
    let (_tmp, mut mgr) = manager()?;
    let mut config = Snapshot::decode(include_bytes!("../../../protocol/v1/testdata/config.websocket.json"))?;
    let port = TcpListener::bind(LOCAL).await?.local_addr()?.port();
    let direct = TcpListener::bind(LOCAL).await?.local_addr()?.port();
    config.users.truncate(1);
    config.users[0].expires_at = None;
    let node = config.node.as_mut().unwrap();
    let relay: Uuid = node.relay.as_ref().unwrap().uuid.parse()?;
    node.relay.as_mut().unwrap().port = port;
    let inbound = node.inbound.as_mut().unwrap();
    inbound.port = port;
    inbound.profiles[0].port = direct;
    let path = inbound.transport.path.clone();

    let mut tasks = JoinSet::new();
    let (tls, root) = tls_server(port, &mut tasks).await?;
    let client = |uuid, path: String| proxy::Client {
        server: "127.0.0.1".into(),
        port: tls,
        name: "relay.example.com".into(),
        uuid,
        carrier: proxy::Carrier::WebSocket {
            path,
            roots: vec![root.clone()],
        },
    };
    let lane = client(relay, format!("/{relay}"));
    let exit = client(config.users[0].uuid.parse()?, path);
    let exit = &exit;
    let works = || async move {
        let (port, echo) = echo().await?;
        let host = "127.0.0.1".into();
        let mut conn = exit.connect(proxy::Target { host, port }).await?;
        conn.write_all(b"hello").await?;
        conn.flush().await?;
        let mut buf = [0; 5];
        let read = timeout(WAIT, conn.read_exact(&mut buf)).await?;
        echo.abort();
        anyhow::Ok(read.is_ok() && &buf == b"hello")
    };
    let ready = |mgr: &mut Manager| -> Vec<bool> { mgr.collect().inbounds.unwrap().iter().map(|p| p.ready).collect() };

    mgr.apply(&config).await?;
    assert!(mgr.collect().inbound.listening);
    assert_eq!(ready(&mut mgr), [true, true]);
    assert!(works().await?);

    // A pause leaves the lane of the relay alone.
    let mut open = lane.relay().await?;
    let inbound = config.node.as_mut().unwrap().inbound.as_mut().unwrap();
    inbound.paused = true;
    config.protected_users = std::mem::take(&mut config.users);
    mgr.apply(&config).await?;
    assert!(mgr.collect().inbound.listening);
    assert_eq!(ready(&mut mgr), [false, true]);
    assert!(!works().await?);
    assert!(timeout(Duration::from_millis(300), open.read_u8()).await.is_err());

    // The transports change places, then the relay goes.
    let inbound = config.node.as_mut().unwrap().inbound.as_mut().unwrap();
    inbound.paused = false;
    std::mem::swap(&mut inbound.port, &mut inbound.profiles[0].port);
    let own = std::mem::take(&mut inbound.transport);
    inbound.profiles[0].transport.kind = own.kind;
    inbound.profiles[0].transport.path = own.path;
    inbound.transport.kind = "tcp".into();
    config.users = std::mem::take(&mut config.protected_users);
    mgr.apply(&config).await?;
    assert_eq!(ready(&mut mgr), [true, true]);
    assert!(works().await?);
    let node = config.node.as_mut().unwrap();
    node.relay = None;
    node.role = "exit_node".into();
    node.roles.clear();
    mgr.apply(&config).await?;
    assert!(mgr.collect().inbound.listening);
    assert_eq!(ready(&mut mgr), [true, true]);
    assert!(works().await?);
    mgr.shutdown().await;
    Ok(())
}

async fn watch_range() -> Result<u16> {
    for _ in 0..128 {
        let udp = UdpSocket::bind(LOCAL).await?;
        let port = udp.local_addr()?.port();
        if port < 65534
            && UdpSocket::bind(("127.0.0.1", port + 1)).await.is_ok()
            && UdpSocket::bind(("127.0.0.1", port + 2)).await.is_ok()
        {
            return Ok(port);
        }
    }
    bail!("no three adjacent UDP ports")
}

#[tokio::test]
async fn busy_watch_keeps_relay_tcp_listening() -> Result<()> {
    let (_tmp, mut mgr) = manager()?;
    let mut config = Snapshot::decode(include_bytes!("../../../protocol/v1/testdata/config.relay.json"))?;
    let held = UdpSocket::bind(LOCAL).await?;
    let busy = held.local_addr()?.port();
    let relay = config.node.as_mut().unwrap().relay.as_mut().unwrap();
    let watch = relay.watch.as_mut().unwrap();
    watch.from = busy.saturating_sub(2).max(1);
    watch.to = watch.from + 2;
    let port = TcpListener::bind(LOCAL).await?.local_addr()?.port();
    relay.port = port;
    mgr.apply(&config).await?;
    assert!(mgr.collect().inbound.listening);
    let _tcp = TcpStream::connect(("127.0.0.1", port)).await?;
    drop(held);
    mgr.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn failed_forwarder_keeps_exit_and_relay_then_recovers() -> Result<()> {
    let (_tmp, mut mgr) = manager()?;
    let mut config = Snapshot::decode(include_bytes!("../../../protocol/v1/testdata/config.several.json"))?;
    let node = config.node.as_mut().unwrap();
    let (origin, echo) = echo().await?;
    let reservation = TcpListener::bind(LOCAL).await?;
    let primary = reservation.local_addr()?.port();
    let port = TcpListener::bind(LOCAL).await?.local_addr()?.port();
    let start = watch_range().await?;
    node.inbound.as_mut().unwrap().port = primary;
    let relay = node.relay.as_mut().unwrap();
    relay.port = primary;
    let watch = relay.watch.as_mut().unwrap();
    watch.from = start;
    watch.to = watch.from + 2;
    let Some(Some(f)) = &mut node.forward else {
        bail!("missing primary forward")
    };
    f.port = port;
    f.upstream.address = "127.0.0.1".into();
    f.upstream.port = origin;
    drop(reservation);
    mgr.apply(&config).await?;
    let mut stream = TcpStream::connect(("127.0.0.1", port)).await?;
    stream.write_all(b"forward").await?;
    let mut bytes = [0; 7];
    timeout(WAIT, stream.read_exact(&mut bytes)).await??;
    assert_eq!(&bytes, b"forward");
    let report = mgr.collect();
    assert!(report.inbound.listening);
    assert!(!report.inbound.link_key.is_empty());
    let profiles = report.inbounds.unwrap();
    assert_eq!(
        profiles.iter().map(|p| p.id.as_str()).collect::<Vec<_>>(),
        ["primary", "forward"]
    );
    assert!(profiles.iter().all(|p| p.ready));
    let roles = report.by_role.unwrap();
    assert!(roles.exit_node.is_some() && roles.relay.is_some());
    let f = roles.forwarder.unwrap();
    assert_eq!((f.online, f.traffic.up, f.traffic.down), (1, 7, 7));
    assert_eq!(report.online, 1);
    assert!(report.users.is_empty());
    assert_eq!(mgr.collect().traffic, api::Traffic::default());
    drop(stream);
    timeout(WAIT, echo).await??;
    let conflict = TcpListener::bind(LOCAL).await?;
    let Some(Some(f)) = &mut config.node.as_mut().unwrap().forward else {
        bail!("missing primary forward")
    };
    f.port = conflict.local_addr()?.port();
    assert!(mgr.apply(&config).await.is_err());
    let failed = mgr.collect();
    assert!(!failed.inbound.listening);
    assert!(mgr.reportable());
    let paths = failed.inbounds.unwrap();
    assert!(paths[0].ready && !paths[1].ready);
    assert!(TcpStream::connect(("127.0.0.1", primary)).await.is_ok());
    assert!(TcpStream::connect(("127.0.0.1", port)).await.is_err());
    drop(conflict);
    mgr.apply(&config).await?;
    assert!(mgr.collect().inbound.listening);
    config.node.as_mut().unwrap().inbound.as_mut().unwrap().paused = true;
    config.protected_users = std::mem::take(&mut config.users);
    mgr.apply(&config).await?;
    let paused = mgr.collect();
    assert!(paused.inbound.listening);
    assert!(!paused.inbounds.unwrap()[0].ready);
    assert_eq!(paused.inbound.link_key, report.inbound.link_key);
    assert!(TcpStream::connect(("127.0.0.1", primary)).await.is_ok());
    config.node.as_mut().unwrap().status = "disabled".into();
    mgr.apply(&config).await?;
    let disabled = mgr.collect();
    assert_eq!(disabled.inbound.link_key, report.inbound.link_key);
    assert!(!disabled.inbound.listening);
    assert!(TcpStream::connect(("127.0.0.1", primary)).await.is_err());
    Ok(())
}

#[tokio::test]
async fn paused_primary_does_not_hide_healthy_profiles() -> Result<()> {
    let (_tmp, mut mgr) = manager()?;
    let mut config = Snapshot::decode(include_bytes!("../../../protocol/v1/testdata/config.profiles.json"))?;
    let node = config.node.as_mut().unwrap();
    node.forward = None;
    node.forwards.clear();
    node.roles.clear();
    node.role = "exit_node".into();
    let inbound = node.inbound.as_mut().unwrap();
    inbound.paused = true;
    inbound.profiles.retain(|p| p.id == "own");
    inbound.profiles[0].port = UdpSocket::bind(LOCAL).await?.local_addr()?.port();
    mgr.apply(&config).await?;
    let report = mgr.collect();
    assert!(report.inbound.listening);
    let cert = report.inbound.certificate.unwrap();
    let profiles = report.inbounds.unwrap();
    assert_eq!(profiles.len(), 2);
    assert!(!profiles[0].ready && profiles[1].ready);
    mgr.shutdown().await;
    mgr.apply(&config).await?;
    assert_eq!(mgr.collect().inbound.certificate.unwrap().sha256, cert.sha256);
    mgr.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn machine_identity_survives_process_restart_and_rejects_corrupt_keys() -> Result<()> {
    let (tmp, mut first) = manager()?;
    let state = StateDir::open(tmp.path().join("node"))?;
    let mut config = Snapshot::decode(include_bytes!("../../../protocol/v1/testdata/config.active.json"))?;
    config.node.as_mut().unwrap().inbound.as_mut().unwrap().port = TcpListener::bind(LOCAL).await?.local_addr()?.port();
    first.apply(&config).await?;
    let key = first.collect().inbound.public_key;
    first.shutdown().await;
    let mut next = Manager::new(state.clone(), options(), None)?;
    next.apply(&config).await?;
    assert_eq!(next.collect().inbound.public_key, key);
    config.node.as_mut().unwrap().id = uuid::Uuid::new_v4().to_string();
    next.apply(&config).await?;
    assert_ne!(next.collect().inbound.public_key, key);
    next.shutdown().await;
    state.write("reality.key", b"{}")?;
    assert!(next.apply(&config).await.is_err());
    assert_eq!(state.read("reality.key")?.as_deref(), Some(b"{}".as_slice()));
    assert!(!next.collect().inbound.listening);
    Ok(())
}

#[test]
fn empty_or_shrunken_lists_do_not_replace_current_rules() {
    assert_eq!(DomainList::parse_update(b"! invalid", 4).err(), Some("empty"));
    assert_eq!(DomainList::parse_update(b"a.example\n", 4).err(), Some("shrunk"));
    assert_eq!(DomainList::parse_update(b"a.example\nb.example\n", 4).unwrap().len(), 2);
}

#[tokio::test]
async fn cache_is_loaded_and_non_https_or_literal_ip_sources_are_rejected() -> Result<()> {
    let (tmp, mut mgr) = manager()?;
    let state = StateDir::open(tmp.path().join("node"))?;
    let mut config = Snapshot::decode(include_bytes!("../../../protocol/v1/testdata/config.site-rules.json"))?;
    let inbound = config.node.as_mut().unwrap().inbound.as_mut().unwrap();
    inbound.port = TcpListener::bind(LOCAL).await?.local_addr()?.port();
    let url = "https://lists.example.org/list";
    let rules = &mut inbound.outbound.site_rules;
    rules.truncate(1);
    rules[0].lists = vec![url.into()];
    let file = format!("{}.txt", &format!("{:x}", Sha256::digest(url))[..32]);
    let cache = state.subdir("lists")?;
    cache.write(&file, b"{}\none.example\ntwo.example\n")?;
    let stamp = cache.modified(&file)?.duration_since(std::time::UNIX_EPOCH)?.as_secs();
    mgr.apply(&config).await?;
    let report = mgr.collect();
    assert_eq!(report.block_lists.len(), 1);
    assert_eq!(report.block_lists[0].names, 2);
    assert_eq!(report.block_lists[0].loaded, stamp);
    mgr.shutdown().await;
    for url in [
        "http://example.org/x",
        "https://127.0.0.1/x",
        "https://169.254.169.254/x",
        "https://[::1]/x",
    ] {
        config
            .node
            .as_mut()
            .unwrap()
            .inbound
            .as_mut()
            .unwrap()
            .outbound
            .site_rules[0]
            .lists = vec![url.into()];
        assert!(mgr.apply(&config).await.is_err());
    }
    Ok(())
}

#[tokio::test]
async fn the_list_cache_uses_mtime_and_only_removes_retired_sources() -> Result<()> {
    let (tmp, mut mgr) = manager()?;
    let state = StateDir::open(tmp.path().join("node"))?;
    let cache = state.subdir("lists")?;
    let mut snapshot = Snapshot::decode(include_bytes!("../../../protocol/v1/testdata/config.site-rules.json"))?;
    let inbound = snapshot.node.as_mut().unwrap().inbound.as_mut().unwrap();
    inbound.port = TcpListener::bind(LOCAL).await?.local_addr()?.port();
    let url = "https://lists.example.org/blocked";
    inbound.outbound.site_rules.truncate(1);
    inbound.outbound.site_rules[0].lists = vec![url.into()];
    let file = format!("{}.txt", &format!("{:x}", Sha256::digest(url))[..32]);
    let stale = "00000000000000000000000000000000.txt";
    cache.write(stale, b"obsolete")?;
    cache.write("notes", b"keep")?;
    cache.write(
        &file,
        b"{\"etag\":\"v1\",\"last_modified\":\"Wed, 30 Dec 2026 15:00:00 GMT\"}\nalpha.example\nbeta.example\n",
    )?;
    let expected = cache.modified(&file)?.duration_since(std::time::UNIX_EPOCH)?.as_secs();
    mgr.apply(&snapshot).await?;
    let report = mgr.collect();
    assert_eq!(report.block_lists.len(), 1);
    assert_eq!(report.block_lists[0].loaded, expected);
    assert_eq!(report.block_lists[0].names, 2);
    assert!(cache.read(stale)?.is_none());
    snapshot
        .node
        .as_mut()
        .unwrap()
        .inbound
        .as_mut()
        .unwrap()
        .outbound
        .site_rules
        .clear();
    mgr.apply(&snapshot).await?;
    assert!(mgr.collect().block_lists.is_empty());
    assert!(cache.read(&file)?.is_none());
    assert_eq!(cache.read("notes")?.unwrap(), b"keep");
    mgr.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn tcp_forwarders_can_swap_ports_and_a_null_primary_is_absent() -> Result<()> {
    let (_tmp, mut mgr) = manager()?;
    let mut snapshot = Snapshot::decode(include_bytes!("../../../protocol/v1/testdata/config.forwarder.json"))?;
    let a = TcpListener::bind(LOCAL).await?;
    let b = TcpListener::bind(LOCAL).await?;
    let one = a.local_addr()?.port();
    let two = b.local_addr()?.port();
    let target_a = TcpListener::bind(LOCAL).await?;
    let target_b = TcpListener::bind(LOCAL).await?;
    let node = snapshot.node.as_mut().unwrap();
    node.forward = Some(None);
    for (id, port, target) in [("one", one, &target_a), ("two", two, &target_b)] {
        node.forwards.push(api::ForwardPath {
            id: id.into(),
            network: "tcp".into(),
            port,
            upstream: api::Upstream {
                address: "127.0.0.1".into(),
                port: target.local_addr()?.port(),
            },
            ..Default::default()
        });
    }
    drop((a, b));
    for (pa, pb) in [(one, two), (two, one)] {
        let n = snapshot.node.as_mut().unwrap();
        n.forwards[0].port = pa;
        n.forwards[1].port = pb;
        mgr.apply(&snapshot).await?;
        let report = mgr.collect();
        assert!(report.inbound.listening);
        let profiles = report.inbounds.unwrap();
        assert_eq!(
            profiles.iter().map(|r| r.id.as_str()).collect::<Vec<_>>(),
            ["one", "two"]
        );
        for (port, listener) in [(pa, &target_a), (pb, &target_b)] {
            let mut c = TcpStream::connect(("127.0.0.1", port)).await?;
            c.write_all(b"hi").await?;
            let (mut origin, _) = timeout(WAIT, listener.accept()).await??;
            let mut buf = [0; 2];
            timeout(WAIT, origin.read_exact(&mut buf)).await??;
            assert_eq!(&buf, b"hi");
        }
    }
    mgr.shutdown().await;
    Ok(())
}

/// The first bytes of a browser that opens the site `name`.
fn client_hello(name: &str) -> Result<Vec<u8>> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_root_certificates(rustls::RootCertStore::empty())
        .with_no_client_auth();
    let mut tls = rustls::ClientConnection::new(Arc::new(config), name.to_owned().try_into()?)?;
    let mut bytes = Vec::new();
    tls.write_tls(&mut bytes)?;
    Ok(bytes)
}

/// Send `first` to a port in two pieces. Returns both ends of the connection
/// once `target` has all of it.
async fn arrives(port: u16, first: &[u8], target: &TcpListener) -> Result<(TcpStream, TcpStream)> {
    let mut client = TcpStream::connect(("127.0.0.1", port)).await?;
    client.set_nodelay(true)?;
    let (start, rest) = first.split_at(first.len() / 2);
    client.write_all(start).await?;
    sleep(Duration::from_millis(20)).await;
    client.write_all(rest).await?;
    let (mut origin, _) = timeout(WAIT, target.accept()).await??;
    let mut got = vec![0; first.len()];
    timeout(WAIT, origin.read_exact(&mut got)).await??;
    assert!(got == first);
    Ok((client, origin))
}

async fn free_port() -> Result<u16> {
    Ok(TcpListener::bind(LOCAL).await?.local_addr()?.port())
}

fn led_by_name(mgr: &mut Manager) -> Vec<(String, bool)> {
    let profiles = mgr.collect().inbounds.unwrap();
    assert!(profiles.iter().all(|p| p.ready));
    profiles.into_iter().map(|p| (p.id, p.shared)).collect()
}

#[tokio::test]
async fn destinations_share_the_https_port_by_name() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let state = StateDir::open(tmp.path().join("node"))?;
    let (main, de, home) = (
        TcpListener::bind(LOCAL).await?,
        TcpListener::bind(LOCAL).await?,
        TcpListener::bind(LOCAL).await?,
    );
    let mut opts = options();
    opts.edge_port = free_port().await?;
    let https = opts.edge_port;
    let ports = [free_port().await?, free_port().await?];
    let mut mgr = Manager::new(state, opts, None)?;
    let mut config = Snapshot::decode(include_bytes!(
        "../../../protocol/v1/testdata/config.forwarder-names.json"
    ))?;
    let node = config.node.as_mut().unwrap();
    let here = |target: &TcpListener| -> Result<api::Upstream> {
        Ok(api::Upstream {
            address: "127.0.0.1".into(),
            port: target.local_addr()?.port(),
        })
    };
    let first = node.forward.as_mut().unwrap().as_mut().unwrap();
    first.port = https;
    first.upstream = here(&main)?;
    node.forwards.truncate(2);
    for ((path, port), target) in node.forwards.iter_mut().zip(ports).zip([&de, &home]) {
        path.port = port;
        path.upstream = here(target)?;
    }
    mgr.apply(&config).await?;
    let told = |de, home| vec![("forward".into(), false), ("de".into(), de), ("home".into(), home)];
    assert_eq!(led_by_name(&mut mgr), told(true, true));

    let (mut client, mut origin) = arrives(https, &client_hello("www.Example.org")?, &de).await?;
    arrives(https, &client_hello("example.org")?, &de).await?;
    arrives(https, &client_hello("www.example.net")?, &home).await?;
    // Everything else stays with the path that has the port.
    arrives(https, &client_hello("www.example.com")?, &main).await?;
    arrives(https, b"no TLS at all", &main).await?;
    // On the port of a path no name matters.
    arrives(ports[0], &client_hello("www.example.net")?, &de).await?;

    // The names move to the other path, and the open connection stays.
    let forwards = &mut config.node.as_mut().unwrap().forwards;
    let names = std::mem::take(&mut forwards[0].server_names);
    forwards[1].server_names = names;
    mgr.apply(&config).await?;
    assert_eq!(led_by_name(&mut mgr), told(false, true));
    origin.write_all(b"a").await?;
    assert_eq!(timeout(WAIT, client.read_u8()).await??, b'a');
    client.write_all(b"b").await?;
    assert_eq!(timeout(WAIT, origin.read_u8()).await??, b'b');
    arrives(https, &client_hello("www.example.org")?, &home).await?;
    arrives(https, &client_hello("www.example.net")?, &main).await?;

    // Without a listener of its own the port is open for the names alone.
    config.node.as_mut().unwrap().forward = Some(None);
    mgr.apply(&config).await?;
    arrives(https, &client_hello("www.example.org")?, &home).await?;
    let mut stranger = TcpStream::connect(("127.0.0.1", https)).await?;
    stranger.write_all(&client_hello("www.example.com")?).await?;
    assert!(!matches!(timeout(WAIT, stranger.read(&mut [0])).await?, Ok(1..)));
    config.node.as_mut().unwrap().forwards[1].server_names.clear();
    mgr.apply(&config).await?;
    assert!(TcpStream::connect(("127.0.0.1", https)).await.is_err());
    arrives(ports[1], b"still here", &home).await?;
    mgr.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn apps_reach_two_exits_over_one_port_of_an_entrance() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let (mut front, mut nodes, mut apps) = (Vec::new(), Vec::new(), Vec::new());
    for site in ["www.example.org", "www.example.net"] {
        let state = StateDir::open(tmp.path().join(site))?;
        let mut exit = Manager::new(state, options(), None)?;
        let mut config = Snapshot::decode(include_bytes!("../../../protocol/v1/testdata/config.active.json"))?;
        let user = &mut config.users[0];
        user.expires_at = None;
        let uuid = user.uuid.parse()?;
        let inbound = config.node.as_mut().unwrap().inbound.as_mut().unwrap();
        inbound.port = free_port().await?;
        inbound.server_names = vec![site.into()];
        let (port, short_id) = (inbound.port, inbound.short_ids[0].clone());
        exit.apply(&config).await?;
        let public_key = decode_key(&exit.collect().inbound.public_key)?;
        front.push(api::ForwardPath {
            id: format!("path-{port}"),
            network: "tcp".into(),
            port: free_port().await?,
            upstream: api::Upstream {
                address: "127.0.0.1".into(),
                port,
            },
            server_names: vec![site.into()],
        });
        apps.push((site, uuid, proxy::Carrier::Reality { public_key, short_id }));
        nodes.push(exit);
    }
    let mut opts = options();
    opts.edge_port = free_port().await?;
    let port = opts.edge_port;
    let mut entrance = Manager::new(StateDir::open(tmp.path().join("entrance"))?, opts, None)?;
    let mut config = Snapshot::decode(include_bytes!(
        "../../../protocol/v1/testdata/config.forwarder-unset.json"
    ))?;
    config.node.as_mut().unwrap().forwards = front;
    entrance.apply(&config).await?;
    assert!(led_by_name(&mut entrance).iter().all(|(_, shared)| *shared));
    for ((site, uuid, carrier), exit) in apps.into_iter().zip(&mut nodes) {
        let client = proxy::Client {
            server: "127.0.0.1".into(),
            port,
            name: site.into(),
            uuid,
            carrier,
        };
        let (origin, echo) = echo().await?;
        let host = "127.0.0.1".into();
        let mut conn = client.connect(proxy::Target { host, port: origin }).await?;
        conn.write_all(b"hello").await?;
        conn.flush().await?;
        let mut buf = [0; 5];
        timeout(WAIT, conn.read_exact(&mut buf)).await??;
        assert_eq!(&buf, b"hello");
        assert_eq!(exit.collect().traffic, api::Traffic { up: 5, down: 5 });
        drop(conn);
        timeout(WAIT, echo).await??;
    }
    entrance.shutdown().await;
    for mut exit in nodes {
        exit.shutdown().await;
    }
    Ok(())
}

#[tokio::test]
async fn a_taken_https_port_leaves_the_paths_on_their_own() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let state = StateDir::open(tmp.path().join("node"))?;
    let other = TcpListener::bind(LOCAL).await?;
    let target = TcpListener::bind(LOCAL).await?;
    let mut opts = options();
    opts.edge_port = other.local_addr()?.port();
    let https = opts.edge_port;
    let mut mgr = Manager::new(state, opts, None)?;
    let mut config = Snapshot::decode(include_bytes!(
        "../../../protocol/v1/testdata/config.forwarder-names.json"
    ))?;
    let node = config.node.as_mut().unwrap();
    node.forward = Some(None);
    node.forwards.truncate(1);
    let port = free_port().await?;
    node.forwards[0].port = port;
    node.forwards[0].upstream = api::Upstream {
        address: "127.0.0.1".into(),
        port: target.local_addr()?.port(),
    };
    assert!(mgr.apply(&config).await.is_err());
    assert_eq!(led_by_name(&mut mgr), [("de".to_owned(), false)]);
    arrives(port, b"hello", &target).await?;
    // The agent tries again once the other program has gone.
    drop(other);
    mgr.apply(&config).await?;
    assert_eq!(led_by_name(&mut mgr), [("de".to_owned(), true)]);
    arrives(https, &client_hello("www.example.org")?, &target).await?;
    mgr.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn forwarder_starts_without_relay_keys_and_survives_retries() -> Result<()> {
    for file in ["reality.key", "link.key"] {
        let tmp = tempfile::tempdir()?;
        let state = StateDir::open(tmp.path().join("node"))?;
        state.write(file, b"broken")?;
        let (origin, echo) = echo().await?;
        let held = TcpListener::bind(LOCAL).await?;
        let primary = held.local_addr()?.port();
        let port = TcpListener::bind(LOCAL).await?.local_addr()?.port();
        let mut opts = options();
        opts.edge_port = primary;
        let mut mgr = Manager::new(state.clone(), opts, None)?;
        let mut config = Snapshot::decode(include_bytes!("../../../protocol/v1/testdata/config.several.json"))?;
        config.users.clear();
        let node = config.node.as_mut().unwrap();
        node.roles.retain(|role| role != "exit_node");
        node.inbound = None;
        let relay = node.relay.as_mut().unwrap();
        relay.port = primary;
        let watch = relay.watch.as_mut().unwrap();
        watch.from = watch_range().await?;
        watch.to = watch.from + 2;
        let forward = node.forward.as_mut().unwrap().as_mut().unwrap();
        forward.port = port;
        forward.upstream.address = "127.0.0.1".into();
        forward.upstream.port = origin;
        drop(held);
        assert!(mgr.apply(&config).await.is_err());
        assert!(!mgr.reportable());
        let report = mgr.collect();
        assert!(!report.inbound.listening);
        assert!(report.inbound.public_key.is_empty() && report.inbound.link_key.is_empty());
        assert!(report.inbounds.unwrap().iter().any(|p| p.id == "forward" && p.ready));
        assert!(TcpStream::connect(("127.0.0.1", primary)).await.is_err());
        let mut conn = TcpStream::connect(("127.0.0.1", port)).await?;
        conn.write_all(b"a").await?;
        assert_eq!(timeout(WAIT, conn.read_u8()).await??, b'a');
        assert!(mgr.apply(&config).await.is_err());
        assert!(!mgr.reportable());
        assert_eq!(state.read(file)?.unwrap(), b"broken");
        conn.write_all(b"b").await?;
        assert_eq!(timeout(WAIT, conn.read_u8()).await??, b'b');
        state.remove(file)?;
        mgr.apply(&config).await?;
        assert!(mgr.reportable());
        let report = mgr.collect();
        assert!(report.inbound.listening);
        assert!(!report.inbound.public_key.is_empty() && !report.inbound.link_key.is_empty());
        assert_eq!(report.traffic, api::Traffic { up: 2, down: 2 });
        conn.write_all(b"c").await?;
        assert_eq!(timeout(WAIT, conn.read_u8()).await??, b'c');
        mgr.shutdown().await;
        timeout(WAIT, echo).await??;
    }
    Ok(())
}

#[tokio::test]
async fn missing_relay_key_does_not_disconnect_an_existing_forwarder() -> Result<()> {
    let (tmp, mut mgr) = manager()?;
    let dir = StateDir::open(tmp.path().join("node"))?;
    let mut config = Snapshot::decode(include_bytes!("../../../protocol/v1/testdata/config.several.json"))?;
    let node = config.node.as_mut().unwrap();
    let (origin, echo) = echo().await?;
    let guard = TcpListener::bind(LOCAL).await?;
    let primary = guard.local_addr()?.port();
    let port = TcpListener::bind(LOCAL).await?.local_addr()?.port();
    node.inbound.as_mut().unwrap().port = primary;
    let forward = node.forward.as_mut().unwrap().as_mut().unwrap();
    forward.port = port;
    forward.upstream.address = "127.0.0.1".into();
    forward.upstream.port = origin;
    let mut relay = node.relay.take().unwrap();
    relay.port = primary;
    let watch = relay.watch.as_mut().unwrap();
    watch.from = watch_range().await?;
    watch.to = watch.from + 2;
    node.roles.retain(|r| r != "relay");
    drop(guard);
    mgr.apply(&config).await?;
    let key = mgr.collect().inbound.public_key;
    let mut conn = TcpStream::connect(("127.0.0.1", port)).await?;
    conn.write_all(b"a").await?;
    assert_eq!(timeout(WAIT, conn.read_u8()).await??, b'a');
    let node = config.node.as_mut().unwrap();
    node.roles.push("relay".into());
    node.relay = Some(relay);
    dir.write("link.key", b"broken")?;
    assert!(mgr.apply(&config).await.is_err());
    let report = mgr.collect();
    assert!(!report.inbound.listening && report.inbound.link_key.is_empty());
    assert_eq!(report.inbound.public_key, key);
    assert!(mgr.reportable());
    conn.write_all(b"b").await?;
    assert_eq!(timeout(WAIT, conn.read_u8()).await??, b'b');
    assert_eq!(dir.read("link.key")?.unwrap(), b"broken");
    dir.remove("link.key")?;
    mgr.apply(&config).await?;
    let report = mgr.collect();
    assert!(report.inbound.listening && !report.inbound.link_key.is_empty());
    conn.write_all(b"c").await?;
    assert_eq!(timeout(WAIT, conn.read_u8()).await??, b'c');
    mgr.quiesce().await;
    let final_delta = mgr.collect();
    assert_eq!(final_delta.inbound.public_key, key);
    assert_eq!(final_delta.traffic, api::Traffic { up: 1, down: 1 });
    timeout(WAIT, echo).await??;
    Ok(())
}

fn quic_client(cert: &[u8]) -> Result<quinn::Endpoint> {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(CertificateDer::from_pem_slice(cert)?)?;
    let mut tls = rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_root_certificates(roots)
        .with_no_client_auth();
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let mut endpoint = quinn::Endpoint::client(LOCAL.parse()?)?;
    let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls)?;
    endpoint.set_default_client_config(quinn::ClientConfig::new(Arc::new(crypto)));
    Ok(endpoint)
}

#[tokio::test]
async fn half_finished_renewal_keeps_the_named_hysteria_listener() -> Result<()> {
    let (tmp, mut mgr) = manager()?;
    let state = StateDir::open(tmp.path().join("node"))?;
    let mut config = Snapshot::decode(include_bytes!("../../../protocol/v1/testdata/config.profiles.json"))?;
    let node = config.node.as_mut().unwrap();
    node.forward = None;
    node.forwards.clear();
    let inbound = node.inbound.as_mut().unwrap();
    inbound.paused = true;
    inbound.profiles.retain(|p| p.id == "quic");
    let profile = &mut inbound.profiles[0];
    let name = profile.transport.server_name.clone();
    let addr = UdpSocket::bind(LOCAL).await?.local_addr()?;
    profile.port = addr.port();
    let (cert, key) = proxy::Hysteria::self_signed(&name)?;
    let (next_cert, next_key) = proxy::Hysteria::self_signed(&name)?;
    let (old, new) = (quic_client(&cert)?, quic_client(&next_cert)?);
    state.write("tls.pem", &cert)?;
    // A first start has nothing to fall back on.
    state.write("tls.key", &next_key)?;
    assert!(mgr.apply(&config).await.is_err());
    assert!(mgr.maintain().await.is_err());
    state.write("tls.key", &key)?;
    mgr.apply(&config).await?;
    let conn = timeout(WAIT, old.connect(addr, &name)?).await??;
    // The new certificate arrives before its key, then disappears for a while.
    for pem in [Some(&next_cert), None] {
        match pem {
            Some(pem) => state.write("tls.pem", pem)?,
            None => state.remove("tls.pem")?,
        }
        mgr.maintain().await?;
        assert!(mgr.collect().inbound.listening);
        timeout(WAIT, old.connect(addr, &name)?).await??;
        assert!(conn.close_reason().is_none());
    }
    state.write("tls.pem", &next_cert)?;
    state.write("tls.key", &next_key)?;
    mgr.maintain().await?;
    timeout(WAIT, new.connect(addr, &name)?).await??;
    assert!(timeout(WAIT, old.connect(addr, &name)?).await?.is_err());
    assert!(conn.close_reason().is_none());
    mgr.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn edge_serves_renewed_certificate_files() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let state = StateDir::open(tmp.path().join("node"))?;
    let url = "http://127.0.0.1:1";
    panel::credentials(&state, url);
    let mut opts = options();
    opts.edge_port = TcpListener::bind(LOCAL).await?.local_addr()?.port();
    let port = opts.edge_port;
    let mut config = Snapshot::decode(include_bytes!("../../../protocol/v1/testdata/config.edge.json"))?;
    let hosts = &mut config.node.as_mut().unwrap().edge.as_mut().unwrap().hosts;
    hosts.truncate(1);
    let name = hosts[0].clone();
    let (cert, key) = proxy::Hysteria::self_signed(&name)?;
    let (next_cert, next_key) = proxy::Hysteria::self_signed(&name)?;
    let get = async |trusted: &[u8]| {
        reqwest::Client::builder()
            .no_proxy()
            .add_root_certificate(reqwest::Certificate::from_pem(trusted)?)
            .resolve(&name, ([127, 0, 0, 1], port).into())
            .timeout(WAIT)
            .build()?
            .get(format!("https://{name}:{port}/not-a-link"))
            .send()
            .await
    };
    state.write("tls.pem", &cert)?;
    state.write("tls.key", &key)?;
    let mut mgr = Manager::new(state.clone(), opts, Some(abyss_panel::Client::new(url)?))?;
    mgr.apply(&config).await?;
    assert_eq!(get(&cert).await?.status(), 404);
    // The new certificate is not usable before its key arrives.
    state.write("tls.pem", &next_cert)?;
    mgr.maintain().await?;
    assert_eq!(get(&cert).await?.status(), 404);
    state.write("tls.key", &next_key)?;
    mgr.maintain().await?;
    assert_eq!(get(&next_cert).await?.status(), 404);
    assert!(get(&cert).await.is_err());

    // A name of the edge leads to no forwarding path, its other names do.
    let target = TcpListener::bind(LOCAL).await?;
    let node = config.node.as_mut().unwrap();
    node.role.clear();
    node.roles = vec!["edge".into(), "forwarder".into()];
    node.forwards = vec![api::ForwardPath {
        id: "de".into(),
        network: "tcp".into(),
        port: free_port().await?,
        upstream: api::Upstream {
            address: "127.0.0.1".into(),
            port: target.local_addr()?.port(),
        },
        server_names: vec![name.clone(), "www.example.org".into()],
    }];
    mgr.apply(&config).await?;
    assert_eq!(led_by_name(&mut mgr), [("de".to_owned(), false)]);
    assert_eq!(get(&next_cert).await?.status(), 404);
    arrives(port, &client_hello("www.example.org")?, &target).await?;
    mgr.shutdown().await;
    Ok(())
}
