//! Vision, XHTTP, gRPC and a mesh lane on one REALITY port.
use abyss_proxy::{
    Access, Accounts, Carrier, Client, Egress, Listener, Reality, Route, Server, Target, Traffic, Transport, User,
    decode_key, new_key, public_key,
};
use anyhow::{Context, Result, ensure};
use bytes::Bytes;
use meow_transport::{
    Stream, Transport as Layer,
    grpc::{GrpcConfig, GrpcLayer},
    tls::{RealityConfig, TlsConfig, TlsLayer},
    xhttp::{XhttpConfig, XhttpLayer},
};
use std::{net::SocketAddr, sync::Arc};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::mpsc,
    task::JoinSet,
    time::{Duration, timeout},
};
use uuid::Uuid;

const WAIT: Duration = Duration::from_secs(5);
const DEVICE: &str = "device";
const SERVICE: &str = "example.Feed";

trait Io: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Io for T {}

fn xhttp(path: &str) -> Transport {
    Transport::Xhttp {
        path: path.into(),
        mode: "auto".into(),
    }
}

fn grpc() -> Transport {
    Transport::Grpc {
        service: SERVICE.into(),
    }
}

/// A node with one device and an echo server behind it.
struct Node {
    id: Uuid,
    lane: Uuid,
    key: [u8; 32],
    accounts: Accounts,
    origin: u16,
    tasks: JoinSet<()>,
}

impl Node {
    async fn new() -> Result<Self> {
        let id = Uuid::new_v4();
        let accounts = Accounts::new(Self::access(id))?;
        let origin = TcpListener::bind("127.0.0.1:0").await?;
        let port = origin.local_addr()?.port();
        let mut tasks = JoinSet::new();
        tasks.spawn(async move {
            let mut clients = JoinSet::new();
            while let Ok((mut socket, _)) = origin.accept().await {
                clients.spawn(async move {
                    let (mut read, mut write) = socket.split();
                    let _ = tokio::io::copy(&mut read, &mut write).await;
                });
            }
        });
        Ok(Self {
            id,
            lane: Uuid::new_v4(),
            key: new_key(),
            accounts,
            origin: port,
            tasks,
        })
    }

    fn access(id: Uuid) -> Access {
        Access {
            users: vec![User {
                id: DEVICE.into(),
                uuid: id,
                password: None,
                expires_at: None,
            }],
            egress: Egress {
                allow_private: true,
                ..Default::default()
            },
            ..Default::default()
        }
    }

    fn listener(&self, target: SocketAddr) -> Listener {
        let reality = Reality {
            private: self.key,
            short_ids: vec!["12".into()],
            names: vec!["test.example".into()],
            target: target.to_string(),
            max_time_diff_sec: 120,
        };
        Listener::new(reality, self.accounts.clone())
    }

    fn vision(&self, server: SocketAddr, uuid: Uuid) -> Result<Client> {
        Ok(Client {
            server: server.ip().to_string(),
            port: server.port(),
            name: "test.example".into(),
            uuid,
            carrier: Carrier::Reality {
                public_key: decode_key(&public_key(self.key))?,
                short_id: "12".into(),
            },
        })
    }

    /// Only whoever has the key gets further than the site of the node.
    async fn reality(&self, server: SocketAddr, key: [u8; 32]) -> Result<Box<dyn Stream>> {
        let mut tls = TlsConfig::new("test.example");
        tls.fingerprint = Some("chrome".into());
        tls.reality = Some(RealityConfig {
            public_key: decode_key(&public_key(key))?,
            short_id: [0x12, 0, 0, 0, 0, 0, 0, 0],
            support_x25519_mlkem768: true,
            mldsa65_verify: None,
            protocol_clock: None,
        });
        let tcp = TcpStream::connect(server).await?;
        Ok(TlsLayer::new(&tls)?.connect(Box::new(tcp)).await?)
    }

    /// A tunnel to the echo server, which has answered once.
    async fn open(&self, server: SocketAddr, transport: &Transport) -> Result<Box<dyn Io>> {
        let target = Target {
            host: "127.0.0.1".into(),
            port: self.origin,
        };
        let run = async {
            let inner = match transport {
                Transport::Tcp => {
                    let mut stream: Box<dyn Io> = Box::new(self.vision(server, self.id)?.connect(target).await?);
                    ping(&mut stream).await?;
                    return Ok(stream);
                }
                _ => self.reality(server, self.key).await?,
            };
            let mut stream = match transport {
                Transport::Grpc { service } => {
                    let config = GrpcConfig {
                        service_name: service.clone(),
                        authority: "test.example".into(),
                    };
                    GrpcLayer::new(config).connect(inner).await?
                }
                Transport::Xhttp { path, .. } => {
                    let config = XhttpConfig {
                        path: path.clone(),
                        hosts: vec!["test.example".into()],
                        ..Default::default()
                    };
                    XhttpLayer::new(config).connect(inner).await?
                }
                _ => unreachable!(),
            };
            stream.write_all(&request(self.id, self.origin)).await?;
            stream.flush().await?;
            ensure!(stream.read_u16().await? == 0, "VLESS answer");
            let mut stream: Box<dyn Io> = Box::new(stream);
            ping(&mut stream).await?;
            anyhow::Ok(stream)
        };
        timeout(WAIT, run).await?
    }
}

fn request(id: Uuid, port: u16) -> Vec<u8> {
    let port = port.to_be_bytes();
    [&[0][..], id.as_bytes(), &[0, 1], &port, &[1, 127, 0, 0, 1]].concat()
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

fn with_lane(mut listener: Listener, lane: Uuid) -> Listener {
    let serve = |mut conn: Box<dyn Stream>| -> std::pin::Pin<Box<dyn Future<Output = Result<()>> + Send>> {
        Box::pin(async move {
            while let Ok(byte) = conn.read_u8().await {
                conn.write_u8(byte).await?;
                conn.flush().await?;
            }
            Ok(())
        })
    };
    listener.relay = Some((lane, Arc::new(serve)));
    listener
}

#[tokio::test]
async fn profiles_share_the_port_and_leave_each_other_alone() -> Result<()> {
    let node = Node::new().await?;
    // The path of XHTTP is above that of every gRPC method.
    let (web, feed) = (xhttp("/"), grpc());
    let mut listener = with_lane(node.listener("127.0.0.1:1".parse()?), node.lane);
    listener.profiles = vec![web.clone(), feed.clone()];
    let server = listener.bind("127.0.0.1:0".parse()?).await?;
    let addr = server.local_addr();

    let mut lane = node.vision(addr, node.lane)?.relay().await?;
    let mut vision = node.open(addr, &Transport::Tcp).await?;
    let mut first = node.open(addr, &web).await?;
    let mut second = node.open(addr, &feed).await?;
    ping(&mut lane).await?;
    // One device with three connections, and every byte of it once.
    assert_eq!(node.accounts.connections()[DEVICE], 3);
    assert_eq!(node.accounts.online(), 1);
    let route = Route {
        device: DEVICE.into(),
        via: String::new(),
    };
    let usage = node.accounts.take_usage();
    assert_eq!(usage.len(), 1);
    assert_eq!(usage[&route], Traffic { up: 15, down: 15 });

    // One profile goes and comes back.
    server.set_profiles(vec![web.clone()]);
    assert!(is_closed(&mut second).await);
    assert!(node.open(addr, &feed).await.is_err());
    server.set_profiles(vec![feed.clone(), web.clone()]);
    let mut second = node.open(addr, &feed).await?;
    for stream in [&mut vision, &mut first] {
        ping(stream).await?;
    }
    ping(&mut lane).await?;

    // Another path is another profile.
    server.set_profiles(vec![feed.clone(), xhttp("/other")]);
    assert!(is_closed(&mut first).await);
    assert!(node.open(addr, &web).await.is_err());
    let mut first = node.open(addr, &xhttp("/other")).await?;
    ping(&mut second).await?;

    // A pause is of Vision alone.
    server.set_exit(false);
    assert!(is_closed(&mut vision).await);
    assert!(node.open(addr, &Transport::Tcp).await.is_err());
    for stream in [&mut first, &mut second] {
        ping(stream).await?;
    }
    ping(&mut lane).await?;
    node.open(addr, &feed).await?;
    server.set_exit(true);
    let mut vision = node.open(addr, &Transport::Tcp).await?;

    // The access rules hold for each of them.
    let mut access = Node::access(node.id);
    access.direct_blocked.insert(DEVICE.into());
    node.accounts.replace(access)?;
    for stream in [&mut vision, &mut first, &mut second] {
        assert!(is_closed(stream).await);
    }
    for transport in [Transport::Tcp, xhttp("/other"), feed] {
        assert!(node.open(addr, &transport).await.is_err());
    }
    ping(&mut lane).await?;
    assert!(node.accounts.connections().is_empty());
    server.shutdown().await;
    assert!(is_closed(&mut lane).await);
    Ok(())
}

/// The sockets of a server as it has accepted them.
async fn watched(listener: Listener, tasks: &mut JoinSet<()>) -> Result<(Server, mpsc::Receiver<socket2::Socket>)> {
    let incoming = TcpListener::bind("127.0.0.1:0").await?;
    let (tx, rx) = mpsc::channel(8);
    let server = listener.serve_incoming(incoming.local_addr()?, rx)?;
    let (seen, sockets) = mpsc::channel(8);
    tasks.spawn(async move {
        while let Ok((socket, _)) = incoming.accept().await {
            let copy = socket2::SockRef::from(&socket).try_clone().unwrap();
            if seen.send(copy).await.is_err() || tx.send(socket).await.is_err() {
                break;
            }
        }
    });
    Ok((server, sockets))
}

#[tokio::test]
async fn a_stranger_sees_the_port_as_it_is_without_profiles() -> Result<()> {
    let mut node = Node::new().await?;
    let site = TcpListener::bind("127.0.0.1:0").await?;
    for profiles in [vec![], vec![xhttp("/feed"), grpc()]] {
        let shared = !profiles.is_empty();
        let mut listener = node.listener(site.local_addr()?);
        listener.profiles = profiles;
        let (server, mut sockets) = watched(listener, &mut node.tasks).await?;
        let addr = server.local_addr();

        // The site gets every byte and its answer comes back unchanged.
        for probe in [
            &b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"[..],
            b"GET /feed HTTP/1.1\r\n\r\n",
            &[0; 24],
        ] {
            let mut client = TcpStream::connect(addr).await?;
            client.write_all(probe).await?;
            let (mut origin, _) = timeout(WAIT, site.accept()).await??;
            let mut seen = vec![0; probe.len()];
            timeout(WAIT, origin.read_exact(&mut seen)).await??;
            assert_eq!(seen, probe);
            origin.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n").await?;
            let accepted = sockets.recv().await.context("accepted socket")?;
            assert!(!accepted.keepalive()?);
            drop((accepted, origin));
            let mut answer = Vec::new();
            timeout(WAIT, client.read_to_end(&mut answer)).await??;
            assert_eq!(answer, b"HTTP/1.1 400 Bad Request\r\n\r\n");
        }

        // So it gets the handshake of an app with another key.
        let hello = async {
            let (mut origin, _) = site.accept().await?;
            let mut head = [0; 6];
            origin.read_exact(&mut head).await?;
            anyhow::Ok(head)
        };
        let head = tokio::select! {
            head = timeout(WAIT, hello) => head??,
            _ = node.reality(addr, new_key()) => anyhow::bail!("the app was answered before the site"),
        };
        assert_eq!((head[0], head[5]), (22, 1), "a ClientHello");
        assert!(!sockets.recv().await.context("accepted socket")?.keepalive()?);

        // Vision is without probes, and HTTP/2 finds clients that have vanished.
        let _vision = node.open(addr, &Transport::Tcp).await?;
        assert!(!sockets.recv().await.context("accepted socket")?.keepalive()?);
        let mut app = node.reality(addr, node.key).await?;
        app.write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\0\0\0\x04\0\0\0\0\0")
            .await?;
        app.flush().await?;
        let accepted = sockets.recv().await.context("accepted socket")?;
        if shared {
            timeout(WAIT, app.read_u8()).await??;
            assert!(accepted.keepalive()?);
        }
        drop(accepted);
        assert!(shared || timeout(WAIT, app.read_u8()).await?.is_err());
        server.shutdown().await;
    }
    Ok(())
}

/// What a client with the keys of the node gets for a request.
async fn answer(client: &h2::client::SendRequest<Bytes>, path: &str, id: Uuid, port: u16) -> Result<String> {
    let mut tx = client.clone().ready().await?;
    let request = self::request(id, port);
    let head = http::Request::post(format!("https://test.example{path}")).body(())?;
    let (response, mut body) = tx.send_request(head, false)?;
    body.send_data(request.into(), false)?;
    let run = async {
        let response = match response.await {
            Ok(response) => response,
            Err(e) => return format!("{:?}", e.reason()),
        };
        let (parts, mut body) = response.into_parts();
        let data = body.data().await.map(|chunk| chunk.map_err(|e| e.reason()));
        format!("{:?} {data:?}", (parts.status, parts.headers))
    };
    Ok(timeout(WAIT, run).await?)
}

#[tokio::test]
async fn a_wrong_path_or_credential_gets_the_answer_of_a_port_of_its_own() -> Result<()> {
    let node = Node::new().await?;
    let mut answers = vec![];
    for shared in [false, true] {
        let mut listener = node.listener("127.0.0.1:1".parse()?);
        if shared {
            listener.profiles = vec![grpc(), xhttp("/feed")];
        } else {
            listener.transport = xhttp("/feed");
        }
        let server = listener.bind("127.0.0.1:0".parse()?).await?;
        let mut told = vec![];
        for wrong in [None, Some("/other"), Some("/feeds"), Some("/")] {
            let stream = node.reality(server.local_addr(), node.key).await?;
            let (client, driver) = h2::client::handshake(stream).await?;
            let driver = tokio::spawn(driver);
            if let Some(path) = wrong {
                told.push(answer(&client, path, node.id, node.origin).await?);
            }
            // The connection is as good as new.
            let right = answer(&client, "/feed", node.id, node.origin).await?;
            assert!(right.starts_with("(200"), "{right}");
            told.push(right);
            told.push(answer(&client, "/feed", Uuid::new_v4(), node.origin).await?);
            driver.abort();
        }
        answers.push(told);
        server.shutdown().await;
    }
    assert_eq!(answers[0], answers[1]);
    Ok(())
}

/// Uploads in packets have a request each, and can come by another connection
/// than the download.
#[tokio::test]
async fn split_uploads_find_their_download_on_a_shared_port() -> Result<()> {
    let node = Node::new().await?;
    let mut listener = node.listener("127.0.0.1:1".parse()?);
    listener.profiles = vec![xhttp("/"), grpc()];
    let server = listener.bind("127.0.0.1:0".parse()?).await?;
    let mut drivers = JoinSet::new();
    let mut clients = vec![];
    for _ in 0..2 {
        let stream = node.reality(server.local_addr(), node.key).await?;
        let (client, driver) = h2::client::handshake(stream).await?;
        drivers.spawn(driver);
        clients.push(client);
    }
    let session = Uuid::new_v4();
    let run = async {
        let packets = [request(node.id, node.origin), b"hel".to_vec(), b"lo".to_vec()];
        for (i, packet) in packets.into_iter().enumerate() {
            let mut tx = clients[0].clone().ready().await?;
            let head = http::Request::post(format!("https://test.example/{session}/{i}")).body(())?;
            let (response, mut body) = tx.send_request(head, false)?;
            body.send_data(packet.into(), true)?;
            ensure!(response.await?.status() == 200, "upload");
        }
        let mut tx = clients[1].clone().ready().await?;
        let head = http::Request::get(format!("https://test.example/{session}")).body(())?;
        let (response, _) = tx.send_request(head, true)?;
        let mut body = response.await?.into_body();
        let mut seen = vec![];
        while seen.len() < 7 {
            seen.extend_from_slice(&body.data().await.context("download")??);
        }
        anyhow::Ok(seen)
    };
    assert_eq!(timeout(WAIT, run).await??, b"\0\0hello");
    assert_eq!(node.accounts.online(), 1);
    drivers.shutdown().await;
    server.shutdown().await;
    Ok(())
}

/// An app keeps its connection over a refused stream. It has to find the
/// profile there as soon as that is back.
#[tokio::test]
async fn a_connection_waits_for_its_profile() -> Result<()> {
    let node = Node::new().await?;
    let mut listener = node.listener("127.0.0.1:1".parse()?);
    listener.profiles = vec![grpc()];
    let server = listener.bind("127.0.0.1:0".parse()?).await?;
    let stream = node.reality(server.local_addr(), node.key).await?;
    let (client, driver) = h2::client::handshake(stream).await?;
    let driver = tokio::spawn(driver);
    let refused = answer(&client, "/feed", node.id, node.origin).await?;
    assert!(refused.contains("CANCEL"), "{refused}");
    server.set_profiles(vec![grpc(), xhttp("/feed")]);
    let right = answer(&client, "/feed", node.id, node.origin).await?;
    assert!(right.starts_with("(200"), "{right}");
    driver.abort();
    server.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn only_reality_profiles_share_a_port() -> Result<()> {
    let node = Node::new().await?;
    let plain = Transport::WebSocket { path: "/feed".into() };
    let mut listener = node.listener("127.0.0.1:1".parse()?);
    listener.profiles = vec![grpc()];
    listener.validate()?;
    listener.profiles.push(plain);
    assert!(listener.validate().is_err());
    let mut listener = Listener::websocket("/feed".into(), node.accounts.clone());
    listener.validate()?;
    listener.profiles = vec![grpc()];
    assert!(listener.validate().is_err());
    Ok(())
}
