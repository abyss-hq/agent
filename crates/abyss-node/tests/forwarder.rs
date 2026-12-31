use std::{
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use abyss_node::{
    Traffic,
    forwarder::{ForwardConfig, Forwarder, Protocol},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    time::{sleep, timeout},
};

const WAIT: Duration = Duration::from_secs(3);

fn path(protocol: Protocol, addr: SocketAddr) -> ForwardConfig {
    let mut cfg = ForwardConfig::new(
        protocol,
        "127.0.0.1:0".parse().unwrap(),
        addr.ip().to_string(),
        addr.port(),
    );
    cfg.allow_private = true;
    cfg
}

#[tokio::test]
#[cfg(target_os = "linux")]
async fn wildcard_tcp_and_udp_forwarders_share_a_port_across_both_families() -> anyhow::Result<()> {
    if std::net::UdpSocket::bind("[::1]:0").is_err() {
        return Ok(());
    }
    timeout(WAIT, async {
        let servers = TcpListener::bind("127.0.0.1:0").await?;
        let datagrams = UdpSocket::bind("127.0.0.1:0").await?;
        let mut cfg = path(Protocol::Tcp, servers.local_addr()?);
        cfg.listen = "0.0.0.0:0".parse()?;
        let tcp = Forwarder::start(cfg).await?;
        let port = tcp.local_addr().port();
        let mut cfg = path(Protocol::Udp, datagrams.local_addr()?);
        cfg.listen = ([0; 4], port).into();
        let udp = Forwarder::start(cfg).await?;
        for host in ["127.0.0.1", "::1"] {
            let addr = SocketAddr::new(host.parse()?, port);
            let mut client = TcpStream::connect(addr).await?;
            client.write_all(b"a").await?;
            let (mut origin, _) = servers.accept().await?;
            assert_eq!(origin.read_u8().await?, b'a');
            origin.write_all(b"b").await?;
            assert_eq!(client.read_u8().await?, b'b');
            let sender = UdpSocket::bind(SocketAddr::new(addr.ip(), 0)).await?;
            sender.connect(addr).await?;
            sender.send(b"udp").await?;
            let mut buf = [0; 8];
            let (n, src) = datagrams.recv_from(&mut buf).await?;
            datagrams.send_to(&buf[..n], src).await?;
            let n = sender.recv(&mut buf).await?;
            assert_eq!(&buf[..n], b"udp");
        }
        assert_eq!(tcp.shutdown().await?, Traffic { up: 2, down: 2 });
        assert_eq!(udp.shutdown().await?, Traffic { up: 6, down: 6 });
        Ok(())
    })
    .await?
}

#[tokio::test]
async fn blocks_local_destinations_by_default_even_after_lookup() {
    let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = "127.0.0.1:0".parse().unwrap();
    for host in ["localhost", "127.0.0.1", "::ffff:127.0.0.1"] {
        let cfg = ForwardConfig::new(Protocol::Tcp, addr, host, tcp.local_addr().unwrap().port());
        let server = Forwarder::start(cfg).await.unwrap();
        let mut connection = TcpStream::connect(server.local_addr()).await.unwrap();
        assert!(timeout(WAIT, connection.read_u8()).await.unwrap().is_err());
        assert!(timeout(Duration::from_millis(25), tcp.accept()).await.is_err());
        assert_eq!(server.shutdown().await.unwrap(), Traffic::default());
        let cfg = ForwardConfig::new(Protocol::Udp, addr, host, udp.local_addr().unwrap().port());
        let server = Forwarder::start(cfg).await.unwrap();
        let sender = UdpSocket::bind(addr).await.unwrap();
        sender.send_to(b"private", server.local_addr()).await.unwrap();
        assert!(
            timeout(Duration::from_millis(100), udp.recv_from(&mut [0; 8]))
                .await
                .is_err()
        );
        assert_eq!(server.shutdown().await.unwrap(), Traffic::default());
    }
    // The panel may still advertise the direct Relay address. A blocked
    // outbound does not mean this Forwarder has lost its listening port.
    for proto in [Protocol::Tcp, Protocol::Udp] {
        let server = Forwarder::start(ForwardConfig::new(proto, addr, "198.18.0.2", 443))
            .await
            .unwrap();
        assert!(!server.is_finished());
        assert_eq!(server.online(), 0);
        server.shutdown().await.unwrap();
    }
}

#[tokio::test]
async fn tcp_new_connections_recheck_dns_without_moving_an_open_stream() -> anyhow::Result<()> {
    let backend = TcpListener::bind("127.0.0.1:0").await?;
    let mut cfg = path(Protocol::Tcp, backend.local_addr()?);
    cfg.upstream_host = "exit.example.org".into();
    let calls = AtomicUsize::new(0);
    let server = Forwarder::start_with_resolver(cfg, move |name| {
        assert_eq!(name, "exit.example.org");
        let query = calls.fetch_add(1, Ordering::Relaxed);
        async move {
            let ip = if query == 0 { "127.0.0.1" } else { "169.254.169.254" };
            Ok(vec![ip.parse().unwrap()])
        }
    })
    .await?;
    let mut old = TcpStream::connect(server.local_addr()).await?;
    let (mut peer, _) = timeout(WAIT, backend.accept()).await??;
    sleep(Duration::from_millis(1050)).await;
    let mut new = TcpStream::connect(server.local_addr()).await?;
    assert!(timeout(WAIT, new.read_u8()).await?.is_err());
    old.write_all(b"a").await?;
    assert_eq!(timeout(WAIT, peer.read_u8()).await??, b'a');
    server.shutdown().await?;
    Ok(())
}

#[tokio::test]
async fn udp_lookup_in_progress_never_stalls_existing_associations() -> anyhow::Result<()> {
    let backend = UdpSocket::bind("127.0.0.1:0").await?;
    let mut cfg = path(Protocol::Udp, backend.local_addr()?);
    cfg.upstream_host = "exit.example.org".into();
    let calls = AtomicUsize::new(0);
    let in_progress = Arc::new(tokio::sync::Notify::new());
    let signal = in_progress.clone();
    let server = Forwarder::start_with_resolver(cfg, move |_| {
        let round = calls.fetch_add(1, Ordering::Relaxed);
        let signal = signal.clone();
        async move {
            if round != 0 {
                signal.notify_one();
                std::future::pending::<()>().await;
            }
            Ok(vec!["127.0.0.1".parse().unwrap()])
        }
    })
    .await?;
    let old = UdpSocket::bind("127.0.0.1:0").await?;
    let new = UdpSocket::bind("127.0.0.1:0").await?;
    let addr = server.local_addr();
    let mut buffer = [0; 8];
    old.send_to(b"one", addr).await?;
    let (_, upstream) = timeout(WAIT, backend.recv_from(&mut buffer)).await??;
    sleep(Duration::from_millis(1050)).await;
    new.send_to(b"pending", addr).await?;
    timeout(WAIT, in_progress.notified()).await?;
    old.send_to(b"two", addr).await?;
    assert_eq!(timeout(WAIT, backend.recv_from(&mut buffer)).await??, (3, upstream));
    assert_eq!(&buffer[..3], b"two");
    assert_eq!(timeout(WAIT, server.shutdown()).await??, Traffic { up: 6, down: 0 });
    Ok(())
}

#[tokio::test]
async fn tcp_live_usage_half_close_and_forced_shutdown() {
    timeout(WAIT, async {
        let backend = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let server = Forwarder::start(path(Protocol::Tcp, backend.local_addr().unwrap()))
            .await
            .unwrap();
        let addr = server.local_addr();
        assert_eq!(server.online(), 0);
        let mut client = TcpStream::connect(addr).await.unwrap();
        let (mut peer, _) = backend.accept().await.unwrap();
        let payload = vec![0x73; 32768];
        client.write_all(&payload).await.unwrap();
        let mut buf = vec![0_u8; payload.len()];
        peer.read_exact(&mut buf).await.unwrap();
        assert_eq!(buf, payload);
        assert_eq!(server.take_usage(), Traffic { up: 32768, down: 0 });
        assert_eq!(server.take_usage(), Traffic::default());
        assert_eq!(server.online(), 1);

        // The peer can send even after it saw the write half close.
        client.shutdown().await.unwrap();
        assert_eq!(peer.read(&mut buf).await.unwrap(), 0);
        assert_eq!(server.online(), 1);
        peer.write_all(b"ok").await.unwrap();
        client.read_exact(&mut buf[..2]).await.unwrap();
        assert_eq!(&buf[..2], b"ok");
        assert_eq!(server.shutdown().await.unwrap(), Traffic { up: 0, down: 2 });
        assert_eq!(client.read(&mut buf).await.unwrap(), 0);
        assert!(TcpStream::connect(addr).await.is_err());
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn udp_keeps_client_associations_separate_and_reuses_the_socket() {
    timeout(WAIT, async {
        let backend = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server = Forwarder::start(path(Protocol::Udp, backend.local_addr().unwrap()))
            .await
            .unwrap();
        let c1 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let c2 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = server.local_addr();
        let mut packet = [0; 128];
        c1.send_to(b"one", addr).await.unwrap();
        let (n, addr1) = backend.recv_from(&mut packet).await.unwrap();
        assert_eq!(&packet[..n], b"one");
        c2.send_to(b"two", addr).await.unwrap();
        let (n, addr2) = backend.recv_from(&mut packet).await.unwrap();
        assert_eq!(&packet[..n], b"two");
        assert_ne!(addr1, addr2);

        c1.send_to(b"1", addr).await.unwrap();
        assert_eq!(backend.recv_from(&mut packet).await.unwrap(), (1, addr1));
        backend.send_to(b"a", addr1).await.unwrap();
        backend.send_to(b"bb", addr2).await.unwrap();
        assert_eq!(c1.recv_from(&mut packet).await.unwrap(), (1, addr));
        assert_eq!(packet[0], b'a');
        assert_eq!(c2.recv_from(&mut packet).await.unwrap(), (2, addr));
        assert_eq!(&packet[..2], b"bb");
        assert_eq!(server.online(), 2);
        assert_eq!(server.shutdown().await.unwrap(), Traffic { up: 7, down: 3 });
        // The listener and reply loops released the port.
        UdpSocket::bind(addr).await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn udp_limits_and_reclaims_sessions() {
    timeout(WAIT, async {
        let backend = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut cfg = path(Protocol::Udp, backend.local_addr().unwrap());
        cfg.idle_timeout = Duration::from_millis(100);
        cfg.max_sessions = 1;
        let server = Forwarder::start(cfg).await.unwrap();
        let c1 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let c2 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = server.local_addr();
        let mut packet = [0; 32];
        c1.send_to(b"one", addr).await.unwrap();
        backend.recv_from(&mut packet).await.unwrap();
        c2.send_to(b"two", addr).await.unwrap();
        assert!(
            timeout(Duration::from_millis(30), backend.recv_from(&mut packet))
                .await
                .is_err()
        );
        assert_eq!(server.online(), 1);
        while server.online() != 0 {
            sleep(Duration::from_millis(10)).await;
        }
        c2.send_to(b"three", addr).await.unwrap();
        let (n, _) = backend.recv_from(&mut packet).await.unwrap();
        assert_eq!(&packet[..n], b"three");
        assert_eq!(server.online(), 1);
        server.shutdown().await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn shared_tcp_port_survives_forwarder_replacement() -> anyhow::Result<()> {
    timeout(WAIT, async {
        let upstream = TcpListener::bind("127.0.0.1:0").await?;
        let port = TcpListener::bind("127.0.0.1:0").await?;
        let addr = port.local_addr()?;
        let mut cfg = path(Protocol::Tcp, upstream.local_addr()?);
        cfg.listen = addr;
        for _ in 0..2 {
            let (tx, rx) = tokio::sync::mpsc::channel(2);
            let forwarder = Forwarder::start_incoming(cfg.clone(), rx).await?;
            assert_eq!(forwarder.local_addr(), addr);
            let mut connection = TcpStream::connect(addr).await?;
            tx.send(port.accept().await?.0).await?;
            connection.write_all(b"hello").await?;
            let (mut origin, _) = upstream.accept().await?;
            let mut data = [0; 5];
            origin.read_exact(&mut data).await?;
            assert_eq!(&data, b"hello");
            assert_eq!(forwarder.shutdown().await?, Traffic { up: 5, down: 0 });
            assert!(matches!(connection.read(&mut data).await, Ok(0) | Err(_)));
            assert!(tx.is_closed());
        }
        cfg.protocol = Protocol::Udp;
        let (_tx, rx) = tokio::sync::mpsc::channel(2);
        assert!(Forwarder::start_incoming(cfg, rx).await.is_err());
        Ok(())
    })
    .await?
}
