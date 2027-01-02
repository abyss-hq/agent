//! Profiles on the HTTPS port of the primary listener, from a snapshot to the report.
use abyss_core::StateDir;
use abyss_protocol::{Inbound, Profile, ProfileTransport, Snapshot};
use abyss_proxy::{self as proxy, decode_key};
use abyssd::{
    control::Runtime,
    manager::{Manager, Options},
};
use anyhow::{Result, ensure};
use meow_transport::{
    Transport,
    grpc::{GrpcConfig, GrpcLayer},
    tls::{RealityConfig, TlsConfig, TlsLayer},
    xhttp::{XhttpConfig, XhttpLayer},
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    task::JoinSet,
    time::{Duration, timeout},
};
use uuid::Uuid;

const LOCAL: &str = "127.0.0.1:0";
const WAIT: Duration = Duration::from_secs(5);

trait Io: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Io for T {}

fn manager(https: u16) -> Result<(tempfile::TempDir, Manager)> {
    let dir = tempfile::tempdir()?;
    let options = Options {
        listen: "127.0.0.1".parse()?,
        edge_port: https,
        lab_private: true,
        monitor: false,
        acme_directory: None,
        status: Default::default(),
    };
    let state = StateDir::open(dir.path().join("node"))?;
    Ok((dir, Manager::new(state, options, None)?))
}

async fn free() -> Result<u16> {
    Ok(TcpListener::bind(LOCAL).await?.local_addr()?.port())
}

async fn profile(id: &str, kind: &str, name: &str) -> Result<Profile> {
    let mut transport = ProfileTransport {
        kind: kind.into(),
        ..Default::default()
    };
    match kind {
        "grpc" => transport.service_name = name.into(),
        _ => (transport.path, transport.mode) = (name.into(), "auto".into()),
    }
    Ok(Profile {
        id: id.into(),
        port: free().await?,
        transport,
        with_primary: true,
    })
}

/// What an app knows of the node, and an echo server to reach through it.
struct App {
    key: [u8; 32],
    short_id: String,
    name: String,
    id: Uuid,
    origin: u16,
    _tasks: JoinSet<()>,
}

impl App {
    async fn new(config: &Snapshot, public: &str) -> Result<Self> {
        let inbound = config.node.as_ref().unwrap().inbound.as_ref().unwrap();
        let listener = TcpListener::bind(LOCAL).await?;
        let origin = listener.local_addr()?.port();
        let mut tasks = JoinSet::new();
        tasks.spawn(async move {
            let mut clients = JoinSet::new();
            while let Ok((mut socket, _)) = listener.accept().await {
                clients.spawn(async move {
                    let (mut read, mut write) = socket.split();
                    let _ = tokio::io::copy(&mut read, &mut write).await;
                });
            }
        });
        Ok(Self {
            key: decode_key(public)?,
            short_id: inbound.short_ids[0].clone(),
            name: inbound.server_names[0].clone(),
            id: config.users_in_force()[0].uuid.parse()?,
            origin,
            _tasks: tasks,
        })
    }

    fn vision(&self, port: u16, uuid: Uuid) -> proxy::Client {
        proxy::Client {
            server: "127.0.0.1".into(),
            port,
            name: self.name.clone(),
            uuid,
            carrier: proxy::Carrier::Reality {
                public_key: self.key,
                short_id: self.short_id.clone(),
            },
        }
    }

    async fn open(&self, port: u16, by: Option<&Profile>) -> Result<Box<dyn Io>> {
        timeout(WAIT, async {
            let Some(profile) = by else {
                let host = "127.0.0.1".into();
                let port_ = self.origin;
                let client = self.vision(port, self.id);
                let mut stream: Box<dyn Io> = Box::new(client.connect(proxy::Target { host, port: port_ }).await?);
                ping(&mut stream).await?;
                return Ok(stream);
            };
            let mut short_id = [0; 8];
            for (byte, digits) in short_id.iter_mut().zip(self.short_id.as_bytes().chunks(2)) {
                *byte = u8::from_str_radix(std::str::from_utf8(digits)?, 16)?;
            }
            let mut tls = TlsConfig::new(&self.name);
            tls.fingerprint = Some("chrome".into());
            tls.reality = Some(RealityConfig {
                public_key: self.key,
                short_id,
                support_x25519_mlkem768: true,
                mldsa65_verify: None,
                protocol_clock: None,
            });
            let tcp = TcpStream::connect(("127.0.0.1", port)).await?;
            let inner = TlsLayer::new(&tls)?.connect(Box::new(tcp)).await?;
            let t = &profile.transport;
            let mut stream = if t.kind == "grpc" {
                let config = GrpcConfig {
                    service_name: t.service_name.clone(),
                    authority: self.name.clone(),
                };
                GrpcLayer::new(config).connect(inner).await?
            } else {
                let config = XhttpConfig {
                    path: t.path.clone(),
                    hosts: vec![self.name.clone()],
                    ..Default::default()
                };
                XhttpLayer::new(config).connect(inner).await?
            };
            let origin = self.origin.to_be_bytes();
            let request = [&[0][..], self.id.as_bytes(), &[0, 1], &origin, &[1, 127, 0, 0, 1]].concat();
            stream.write_all(&request).await?;
            stream.flush().await?;
            ensure!(stream.read_u16().await? == 0, "VLESS answer");
            let mut stream: Box<dyn Io> = Box::new(stream);
            ping(&mut stream).await?;
            Ok(stream)
        })
        .await?
    }
}

async fn ping(stream: &mut (impl Io + ?Sized)) -> Result<()> {
    stream.write_all(b"hello").await?;
    stream.flush().await?;
    let mut buf = [0; 5];
    timeout(WAIT, stream.read_exact(&mut buf)).await??;
    ensure!(&buf == b"hello", "echo");
    Ok(())
}

async fn is_closed(stream: &mut (impl Io + ?Sized)) -> bool {
    matches!(timeout(WAIT, stream.read(&mut [0])).await, Ok(Ok(0) | Err(_)))
}

fn inbound(config: &mut Snapshot) -> &mut Inbound {
    config.node.as_mut().unwrap().inbound.as_mut().unwrap()
}

/// The id of each listener with what the report says of it: ready, shared.
fn told(mgr: &mut Manager) -> Vec<(String, bool, bool)> {
    let profiles = mgr.collect().inbounds.unwrap();
    profiles.into_iter().map(|p| (p.id, p.ready, p.shared)).collect()
}

fn says(items: &[(&str, bool, bool)]) -> Vec<(String, bool, bool)> {
    let owned = |(id, ready, shared): &(&str, bool, bool)| ((*id).to_owned(), *ready, *shared);
    items.iter().map(owned).collect()
}

#[tokio::test]
async fn shared_profiles_come_and_go_without_disturbing_vision_or_mesh() -> Result<()> {
    let https = free().await?;
    let (_dir, mut mgr) = manager(https)?;
    let mut config = Snapshot::decode(include_bytes!("../../../protocol/v1/testdata/config.several.json"))?;
    let node = config.node.as_mut().unwrap();
    node.forward = None;
    node.roles.retain(|role| role != "forwarder");
    let relay = node.relay.as_mut().unwrap();
    relay.port = https;
    let lane: Uuid = relay.uuid.parse()?;
    inbound(&mut config).port = https;
    mgr.apply(&config).await?;
    let report = mgr.collect();
    let app = App::new(&config, &report.inbound.public_key).await?;
    let mut vision = app.open(https, None).await?;
    let mut mesh = app.vision(https, lane).relay().await?;

    // Each profile has its own port and the one of Vision.
    let web = profile("web", "xhttp", "/").await?;
    let feed = profile("feed", "grpc", "example.Feed").await?;
    inbound(&mut config).profiles = vec![web.clone()];
    mgr.apply(&config).await?;
    let mut first = app.open(https, Some(&web)).await?;
    let mut own = app.open(web.port, Some(&web)).await?;
    inbound(&mut config).profiles.push(feed.clone());
    mgr.apply(&config).await?;
    let mut second = app.open(https, Some(&feed)).await?;
    let report = mgr.collect();
    assert!(report.inbound.listening);
    // One device, wherever it has come in, and every byte of it once.
    let roles = report.by_role.as_ref().unwrap();
    assert_eq!(roles.exit_node.as_ref().unwrap().online, 1);
    let [user] = &report.users[..] else {
        panic!("one device, one way in")
    };
    assert_eq!((user.id.as_str(), user.via.as_str()), (config.users[0].id.as_str(), ""));
    assert_eq!((user.up, user.down), (20, 20));
    let all = says(&[("primary", true, false), ("web", true, true), ("feed", true, true)]);
    assert_eq!(told(&mut mgr), all);

    // Another path ends the connections of that profile alone, on both ports.
    inbound(&mut config).profiles[0].transport.path = "/other".into();
    mgr.apply(&config).await?;
    assert!(is_closed(&mut first).await && is_closed(&mut own).await);
    assert!(app.open(https, Some(&web)).await.is_err());
    let web = inbound(&mut config).profiles[0].clone();
    let mut first = app.open(https, Some(&web)).await?;
    for stream in [&mut vision, &mut second] {
        ping(stream).await?;
    }

    // A pause of the primary is one of Vision alone.
    inbound(&mut config).paused = true;
    config.protected_users = std::mem::take(&mut config.users);
    mgr.apply(&config).await?;
    assert!(is_closed(&mut vision).await);
    assert!(app.open(https, None).await.is_err());
    for stream in [&mut first, &mut second] {
        ping(stream).await?;
    }
    assert!(mgr.collect().inbound.listening);
    let paused = says(&[("primary", false, false), ("web", true, true), ("feed", true, true)]);
    assert_eq!(told(&mut mgr), paused);
    let mut read = [0];
    let silent = timeout(Duration::from_millis(200), mesh.read(&mut read)).await;
    assert!(silent.is_err(), "the lane of the mesh is open");
    inbound(&mut config).paused = false;
    config.users = std::mem::take(&mut config.protected_users);
    mgr.apply(&config).await?;
    let mut vision = app.open(https, None).await?;

    // A profile that leaves the port has its own one as before, and then it goes for good.
    let mut own = app.open(web.port, Some(&web)).await?;
    for shared in [false, true, false] {
        inbound(&mut config).profiles[0].with_primary = shared;
        mgr.apply(&config).await?;
        ping(&mut own).await?;
        assert_eq!(told(&mut mgr)[1], ("web".into(), true, shared));
        assert_eq!(app.open(https, Some(&web)).await.is_ok(), shared);
    }
    assert!(is_closed(&mut first).await);
    inbound(&mut config).profiles.remove(0);
    mgr.apply(&config).await?;
    for stream in [&mut vision, &mut second] {
        ping(stream).await?;
    }

    // Who may not come in directly may not by any of them.
    let device = config.users[0].id.clone();
    inbound(&mut config).direct_blocked = vec![device];
    config.protected_users = std::mem::take(&mut config.users);
    mgr.apply(&config).await?;
    for stream in [&mut vision, &mut second] {
        assert!(is_closed(stream).await);
    }
    assert!(app.open(https, Some(&feed)).await.is_err());
    assert!(app.open(feed.port, Some(&feed)).await.is_err());
    assert!(timeout(Duration::from_millis(200), mesh.read(&mut read)).await.is_err());
    mgr.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn a_paused_primary_keeps_the_https_port_for_its_guests_only() -> Result<()> {
    let https = free().await?;
    let (_dir, mut mgr) = manager(https)?;
    let mut config = Snapshot::decode(include_bytes!("../../../protocol/v1/testdata/config.active.json"))?;
    config.users[0].expires_at = None;
    config.protected_users = std::mem::take(&mut config.users);
    let feed = profile("feed", "grpc", "example.Feed").await?;
    let settings = inbound(&mut config);
    settings.port = https;
    settings.entries.clear();
    settings.paused = true;
    settings.profiles = vec![feed.clone()];
    mgr.apply(&config).await?;
    let report = mgr.collect();
    assert!(report.inbound.listening);
    let app = App::new(&config, &report.inbound.public_key).await?;
    assert!(app.open(https, None).await.is_err());
    let mut stream = app.open(https, Some(&feed)).await?;
    assert_eq!(told(&mut mgr), says(&[("primary", false, false), ("feed", true, true)]));

    // Somebody else has its own port: it cannot be used there, and is at 443.
    let taken = TcpListener::bind(LOCAL).await?;
    inbound(&mut config).profiles[0].port = taken.local_addr()?.port();
    assert!(mgr.apply(&config).await.is_err());
    ping(&mut stream).await?;
    assert_eq!(told(&mut mgr)[1], ("feed".into(), false, true));
    drop(taken);
    mgr.apply(&config).await?;
    assert_eq!(told(&mut mgr)[1], ("feed".into(), true, true));

    // Without a guest the port closes, and so it does for one without REALITY.
    inbound(&mut config).profiles[0].with_primary = false;
    mgr.apply(&config).await?;
    assert!(is_closed(&mut stream).await);
    assert!(TcpStream::connect(("127.0.0.1", https)).await.is_err());
    assert!(mgr.collect().inbound.listening);

    // Another port is nobody's but the primary's.
    let other = free().await?;
    let settings = inbound(&mut config);
    settings.port = other;
    settings.paused = false;
    settings.profiles[0].with_primary = true;
    config.users = std::mem::take(&mut config.protected_users);
    mgr.apply(&config).await?;
    assert_eq!(told(&mut mgr), says(&[("primary", true, false), ("feed", true, false)]));
    app.open(other, None).await?;
    assert!(app.open(other, Some(&feed)).await.is_err());
    mgr.shutdown().await;
    Ok(())
}
