//! A relay behind a server that ends TLS for it, as on a hosting platform.
use abyss_proxy::{Listener, WebSocket};
use anyhow::Result;
use std::{net::SocketAddr, sync::Arc};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, copy, copy_bidirectional, split},
    net::{TcpListener, TcpStream},
    task::JoinSet,
    time::{Duration, timeout},
};
use tokio_rustls::{
    TlsAcceptor,
    rustls::{ServerConfig, crypto::aws_lc_rs, pki_types::PrivatePkcs8KeyDer, version::TLS13},
};
use uuid::Uuid;

const LOCAL: &str = "127.0.0.1:0";
const NAME: &str = "relay.example.com";
const WAIT: Duration = Duration::from_secs(5);

fn listener(path: &str, id: Uuid) -> Result<Listener> {
    let echo = Arc::new(|stream| {
        Box::pin(async move {
            let (mut reader, mut writer) = split(stream);
            copy(&mut reader, &mut writer).await?;
            Ok(())
        }) as _
    });
    Listener::websocket(path.into(), id, echo)
}

/// End TLS like nginx or a platform. Returns the address and the authority.
async fn front(origin: SocketAddr, tasks: &mut JoinSet<()>) -> Result<(SocketAddr, Vec<u8>)> {
    let cert = rcgen::generate_simple_self_signed([NAME.to_owned()])?;
    let root = cert.cert.der().to_vec();
    let key = PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der());
    let mut tls = ServerConfig::builder_with_provider(aws_lc_rs::default_provider().into())
        .with_protocol_versions(&[&TLS13])?
        .with_no_client_auth()
        .with_single_cert(vec![cert.cert.into()], key.into())?;
    tls.alpn_protocols = vec![b"h2".into(), b"http/1.1".into()];
    let tls = TlsAcceptor::from(Arc::new(tls));
    let listener = TcpListener::bind(LOCAL).await?;
    let addr = listener.local_addr()?;
    tasks.spawn(async move {
        let mut clients = JoinSet::new();
        while let Ok((socket, _)) = listener.accept().await {
            let tls = tls.clone();
            clients.spawn(async move {
                let Ok(mut client) = tls.accept(socket).await else {
                    return;
                };
                assert_eq!(client.get_ref().1.server_name(), Some(NAME));
                assert_eq!(client.get_ref().1.alpn_protocol(), Some(b"http/1.1".as_slice()));
                let mut origin = TcpStream::connect(origin).await.unwrap();
                let _ = copy_bidirectional(&mut client, &mut origin).await;
            });
        }
    });
    Ok((addr, root))
}

#[tokio::test]
async fn a_relay_answers_its_credential_behind_a_tls_server() -> Result<()> {
    let id = Uuid::new_v4();
    let path = format!("/{id}");
    let server = listener(&path, id)?.bind(LOCAL.parse()?).await?;
    let mut tasks = JoinSet::new();
    let (addr, root) = front(server.local_addr(), &mut tasks).await?;
    let client = |uuid, path: &str, roots| WebSocket {
        server: addr.ip().to_string(),
        port: addr.port(),
        name: NAME.into(),
        path: path.into(),
        uuid,
        roots,
    };

    let (stream, _) = client(id, &path, vec![root.clone()]).relay_monitored().await?;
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

    // Another credential is not answered at all.
    let (mut other, _) = client(Uuid::new_v4(), &path, vec![root.clone()])
        .relay_monitored()
        .await?;
    other.write_all(b"hello").await?;
    other.flush().await?;
    assert!(!matches!(timeout(WAIT, other.read(&mut [0; 8])).await?, Ok(1..)));
    // Neither is another path, nor a server with an unknown certificate.
    assert!(client(id, "/", vec![root]).relay_monitored().await.is_err());
    assert!(client(id, &path, vec![]).relay_monitored().await.is_err());
    server.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn everything_but_an_upgrade_at_the_path_is_not_found() -> Result<()> {
    let id = Uuid::new_v4();
    let server = listener("/relay", id)?.bind(LOCAL.parse()?).await?;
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
