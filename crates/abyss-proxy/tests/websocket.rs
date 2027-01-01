//! A listener behind a server that ends TLS for it, as on a hosting platform.
#[path = "support/tls.rs"]
mod tls;

use abyss_proxy::*;
use anyhow::Result;
use std::{net::SocketAddr, sync::Arc};
use tls::{NAME, front};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, copy, split},
    net::{TcpListener, TcpStream, UdpSocket},
    task::JoinSet,
    time::{Duration, timeout},
};
use uuid::Uuid;

const LOCAL: &str = "127.0.0.1:0";
const WAIT: Duration = Duration::from_secs(5);

fn echo() -> RelayHandler {
    Arc::new(|stream| {
        Box::pin(async move {
            let (mut reader, mut writer) = split(stream);
            copy(&mut reader, &mut writer).await?;
            Ok(())
        })
    })
}

fn relay(path: &str, id: Uuid) -> Result<Listener> {
    let mut listener = Listener::websocket(path.into(), Accounts::new(Access::default())?);
    listener.relay = Some((id, echo()));
    listener.exit = false;
    Ok(listener)
}

fn access(id: Uuid) -> Access {
    Access {
        users: vec![User {
            id: "first".into(),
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

fn client(addr: SocketAddr, uuid: Uuid, path: &str, roots: Vec<Vec<u8>>) -> Client {
    Client {
        server: addr.ip().to_string(),
        port: addr.port(),
        name: NAME.into(),
        uuid,
        carrier: Carrier::WebSocket {
            path: path.into(),
            roots,
        },
    }
}

/// Send several megabytes through an echo, in both directions at once.
async fn mirrored(stream: impl AsyncRead + AsyncWrite) -> Result<()> {
    let (mut reader, mut writer) = split(stream);
    let data: Vec<u8> = (0..3_000_000u32).map(|n| (n % 251) as u8).collect();
    let mut back = vec![0; data.len()];
    timeout(WAIT, async {
        tokio::try_join!(
            async {
                writer.write_all(&data).await?;
                writer.flush().await
            },
            reader.read_exact(&mut back)
        )
    })
    .await??;
    assert!(data == back);
    Ok(())
}

async fn closed(stream: &mut (impl AsyncRead + Unpin)) -> Result<bool> {
    Ok(!matches!(timeout(WAIT, stream.read(&mut [0; 8])).await?, Ok(1..)))
}

#[tokio::test]
async fn a_relay_answers_its_credential_behind_a_tls_server() -> Result<()> {
    let id = Uuid::new_v4();
    let path = format!("/{id}");
    let server = relay(&path, id)?.bind(LOCAL.parse()?).await?;
    let mut tasks = JoinSet::new();
    let (addr, cert) = front(server.local_addr(), &mut tasks).await?;
    let root = vec![cert.der().to_vec()];
    mirrored(client(addr, id, &path, root.clone()).relay().await?).await?;

    // Another credential is not answered at all.
    let mut other = client(addr, Uuid::new_v4(), &path, root.clone()).relay().await?;
    other.write_all(b"hello").await?;
    other.flush().await?;
    assert!(closed(&mut other).await?);
    // Neither is another path, nor a server with an unknown certificate.
    assert!(client(addr, id, "/", root).relay().await.is_err());
    assert!(client(addr, id, &path, vec![]).relay().await.is_err());
    server.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn a_relay_never_retries_on_the_default_route_when_its_interface_disappears() -> Result<()> {
    use std::num::NonZeroU32;

    // Windows gives the first number to its loopback interface.
    #[cfg(unix)]
    let index = getifaddrs::if_nametoindex(if cfg!(target_os = "macos") { "lo0" } else { "lo" })?;
    #[cfg(windows)]
    let index = 1;
    let index = NonZeroU32::new(index).unwrap();
    let id = Uuid::new_v4();
    let path = format!("/{id}");
    for local in [LOCAL, "[::1]:0"] {
        let listener = TcpListener::bind(local).await?;
        let relay = client(listener.local_addr()?, id, &path, vec![]);
        // Even the TCP handshake must stay on the selected interface. The
        // listener deliberately never replies to TLS.
        tokio::select! {
            _ = listener.accept() => panic!("unbound relay connection"),
            result = relay.relay_monitored_on(NonZeroU32::MAX) => assert!(result.is_err()),
        }
        tokio::select! {
            accepted = timeout(WAIT, listener.accept()) => { accepted??; }
            _ = relay.relay_monitored_on(index) => panic!("loopback interface did not connect"),
        }
    }
    Ok(())
}

#[tokio::test]
async fn an_exit_shares_the_port_with_a_relay() -> Result<()> {
    let (device, relay) = (Uuid::new_v4(), Uuid::new_v4());
    let mut access = access(device);
    let accounts = Accounts::new(access.clone())?;
    let mut listener = Listener::websocket("/feed".into(), accounts.clone());
    listener.relay = Some((relay, echo()));
    let server = listener.bind(LOCAL.parse()?).await?;
    let mut tasks = JoinSet::new();
    let (addr, cert) = front(server.local_addr(), &mut tasks).await?;
    let root = vec![cert.der().to_vec()];
    let lane = client(addr, relay, &format!("/{relay}"), root.clone());
    let exit = client(addr, device, "/feed", root.clone());

    let origin = TcpListener::bind(LOCAL).await?;
    let port = origin.local_addr()?.port();
    let target = || Target {
        host: "127.0.0.1".into(),
        port,
    };
    tasks.spawn(async move {
        let mut peers = JoinSet::new();
        while let Ok((peer, _)) = origin.accept().await {
            peers.spawn(echo()(Box::new(peer)));
        }
    });
    mirrored(exit.connect(target()).await?).await?;
    let usage = accounts.take_usage();
    let bytes = Traffic {
        up: 3_000_000,
        down: 3_000_000,
    };
    assert_eq!(usage.values().collect::<Vec<_>>(), [&bytes]);

    // A server that speaks first is heard before anything is sent to it.
    let greeter = TcpListener::bind(LOCAL).await?;
    let mut stream = exit
        .connect(Target {
            host: "127.0.0.1".into(),
            port: greeter.local_addr()?.port(),
        })
        .await?;
    let (mut peer, _) = timeout(WAIT, greeter.accept()).await??;
    peer.write_all(b"220").await?;
    let mut greeting = [0; 3];
    timeout(WAIT, stream.read_exact(&mut greeting)).await??;
    assert_eq!(&greeting, b"220");

    // One local socket talks to two peers.
    let peers = [UdpSocket::bind(LOCAL).await?, UdpSocket::bind(LOCAL).await?];
    let channel = exit.udp(peers[0].local_addr()?).await?;
    for (peer, text) in peers.iter().zip([b"first", b"other"]) {
        let to = peer.local_addr()?;
        channel.write_packet(text, &to).await?;
        let mut packet = [0; 64];
        let (n, from) = timeout(WAIT, peer.recv_from(&mut packet)).await??;
        assert_eq!(&packet[..n], text);
        peer.send_to(b"answer", from).await?;
        let (n, from) = timeout(WAIT, channel.read_packet(&mut packet)).await??;
        assert_eq!((&packet[..n], from), (b"answer".as_slice(), to));
    }

    // A pause and a revocation close the exit alone.
    let mut link = lane.relay().await?;
    server.set_exit(false);
    let mut paused = exit.connect(target()).await?;
    paused.write_all(b"hello").await?;
    paused.flush().await?;
    assert!(closed(&mut paused).await?);
    server.set_exit(true);
    let mut stream = exit.connect(target()).await?;
    mirrored(&mut stream).await?;
    // Every client comes from the address of the server in front.
    access.direct_blocked.insert("first".into());
    accounts.replace(access)?;
    assert!(closed(&mut stream).await?);
    mirrored(&mut link).await?;
    server.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn everything_but_an_upgrade_at_the_path_is_not_found() -> Result<()> {
    let server = relay("/relay", Uuid::new_v4())?.bind(LOCAL.parse()?).await?;
    for request in [
        "GET / HTTP/1.1",
        "GET /relay HTTP/1.1",
        "POST /relay HTTP/1.1\r\nUpgrade: websocket\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==",
        "GET /relay2 HTTP/1.1\r\nUpgrade: websocket\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==",
    ] {
        let mut socket = TcpStream::connect(server.local_addr()).await?;
        let request = format!("{request}\r\nHost: relay.example.com\r\nConnection: close\r\n\r\n");
        socket.write_all(request.as_bytes()).await?;
        let mut answer = String::new();
        timeout(WAIT, socket.read_to_string(&mut answer)).await??;
        assert!(answer.starts_with("HTTP/1.1 404 "), "{answer}");
    }
    server.shutdown().await;
    Ok(())
}
