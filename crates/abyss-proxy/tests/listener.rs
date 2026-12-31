use abyss_proxy::{Access, Accounts, Listener, Reality, User, new_key};
use anyhow::Result;
use std::sync::{
    Arc,
    atomic::{AtomicBool, AtomicUsize, Ordering},
};
use tokio::{
    io::AsyncReadExt,
    net::TcpStream,
    time::{Duration, Instant, timeout},
};
use uuid::Uuid;

fn listener() -> Result<Listener> {
    let reality = Reality {
        private: new_key(),
        short_ids: vec!["12".into()],
        names: vec!["test.example".into()],
        target: "127.0.0.1:1".into(),
        max_time_diff_sec: 120,
    };
    Ok(Listener::new(reality, Accounts::new(Access::default())?))
}

#[test]
fn rejects_missing_keys_and_conflicting_relay_identity() -> Result<()> {
    let mut l = listener()?;
    let id = Uuid::new_v4();
    l.relay = Some((id, Arc::new(|_| Box::pin(async { Ok(()) }))));
    l.validate()?;
    l.accounts.replace(Access {
        users: vec![User {
            id: "device".into(),
            uuid: id,
            password: None,
            expires_at: None,
        }],
        ..Default::default()
    })?;
    assert!(l.validate().is_err());
    l.accounts.replace(Access::default())?;
    l.exit = false;
    l.validate()?;
    l.reality.as_mut().unwrap().private = [0; 32];
    assert!(l.validate().is_err());
    Ok(())
}

#[tokio::test]
async fn dedicated_relay_queues_excess_admissions_and_replenishes_per_source() -> Result<()> {
    let mut l = listener()?;
    l.exit = false;
    l.relay = Some((Uuid::new_v4(), Arc::new(|_| Box::pin(async { Ok(()) }))));
    let count = Arc::new(AtomicUsize::new(0));
    let admissions = count.clone();
    l.edge = Some(Arc::new(move |_| {
        admissions.fetch_add(1, Ordering::Relaxed);
        Box::pin(async { Ok(None) })
    }));
    let server = l.bind("127.0.0.1:0".parse()?).await?;
    let start = Instant::now();
    timeout(Duration::from_secs(8), async {
        // Allow a burst of 250 and 50 more admissions per second per source.
        // Count actual dispatches so a dropped connection never appears admitted.
        for _ in 0..275 {
            let mut conn = TcpStream::connect(server.local_addr()).await?;
            assert_eq!(conn.read(&mut [0]).await?, 0);
        }
        Ok::<_, anyhow::Error>(())
    })
    .await??;
    assert_eq!(count.load(Ordering::Relaxed), 275);
    assert!(start.elapsed() >= Duration::from_millis(490));
    server.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn shared_port_only_throttles_unknown_sources_and_tracks_entrance_changes() -> Result<()> {
    let mut l = listener()?;
    let accounts = l.accounts.clone();
    l.relay = Some((Uuid::new_v4(), Arc::new(|_| Box::pin(async { Ok(()) }))));
    let count = Arc::new(AtomicUsize::new(0));
    let admissions = count.clone();
    l.edge = Some(Arc::new(move |_| {
        admissions.fetch_add(1, Ordering::Relaxed);
        Box::pin(async { Ok(None) })
    }));
    let server = l.bind("127.0.0.1:0".parse()?).await?;
    tokio::time::pause();
    for (round, entrance) in [false, true, false].into_iter().enumerate() {
        let mut access = Access::default();
        if entrance {
            access.entries.push(abyss_proxy::Entry {
                via: "forward".into(),
                sources: vec!["127.0.0.1".parse()?],
                ..Default::default()
            });
        }
        accounts.replace(access)?;
        let start = Instant::now();
        for _ in 0..275 {
            let mut socket = TcpStream::connect(server.local_addr()).await?;
            assert_eq!(socket.read(&mut [0]).await?, 0);
        }
        assert_eq!(count.load(Ordering::Relaxed), (round + 1) * 275);
        if entrance {
            assert_eq!(start.elapsed(), Duration::ZERO);
        } else {
            assert!(start.elapsed() >= Duration::from_millis(490));
        }
    }
    tokio::time::resume();
    server.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn a_panicking_connection_does_not_stop_the_listener() -> Result<()> {
    let first = Arc::new(AtomicBool::new(true));
    let mut listener = listener()?;
    listener.edge = Some(Arc::new(move |_| {
        let panic_now = first.swap(false, Ordering::Relaxed);
        Box::pin(async move {
            assert!(!panic_now, "intentional connection panic");
            Ok(None)
        })
    }));
    let server = listener.bind("127.0.0.1:0".parse()?).await?;
    timeout(Duration::from_secs(3), async {
        for _ in 0..2 {
            let mut conn = TcpStream::connect(server.local_addr()).await?;
            assert_eq!(conn.read(&mut [0]).await?, 0);
            tokio::task::yield_now().await;
        }
        Ok::<_, anyhow::Error>(())
    })
    .await??;
    assert!(server.is_running());
    server.shutdown().await;
    Ok(())
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[tokio::test]
async fn multiplexed_sockets_detect_disappearing_clients_between_requests() -> Result<()> {
    use abyss_proxy::Transport;
    use socket2::SockRef;
    use tokio::{net::TcpListener, sync::mpsc};

    for transport in [
        Transport::Grpc { service: "test".into() },
        Transport::Xhttp {
            path: "/test".into(),
            mode: "auto".into(),
        },
    ] {
        let mut listener = listener()?;
        listener.transport = transport;
        let incoming = TcpListener::bind("127.0.0.1:0").await?;
        let (tx, rx) = mpsc::channel(1);
        let server = listener.serve_incoming(incoming.local_addr()?, rx)?;
        let _client = TcpStream::connect(server.local_addr()).await?;
        let (accepted, _) = incoming.accept().await?;
        let socket = accepted.into_std()?;
        tx.send(TcpStream::from_std(socket.try_clone()?)?).await?;
        let options = SockRef::from(&socket);
        timeout(Duration::from_secs(2), async {
            while !options.keepalive()? {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            Ok::<_, anyhow::Error>(())
        })
        .await??;
        assert_eq!(options.tcp_keepalive_time()?, Duration::from_secs(300));
        assert_eq!(options.tcp_keepalive_interval()?, Duration::from_secs(15));
        assert_eq!(options.tcp_keepalive_retries()?, 9);
        server.shutdown().await;
    }
    Ok(())
}

#[test]
fn key_encodings_are_read_without_printing_secret_data() -> Result<()> {
    use abyss_proxy::decode_key;
    use base64::{
        Engine,
        engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
    };
    let bytes = [0xfb; 32];
    for key in [
        hex::encode_upper(bytes),
        hex::encode(bytes),
        STANDARD.encode(bytes),
        URL_SAFE_NO_PAD.encode(bytes),
    ] {
        assert!(decode_key(&format!("  {key}\n"))? == bytes);
    }
    for bad in ["!x".repeat(32), "&".repeat(43), "a".repeat(44), "secret".to_owned()] {
        assert_eq!(decode_key(&bad).unwrap_err().to_string(), "expected 32-byte key");
    }
    Ok(())
}

#[test]
fn listener_checks_server_names_and_requires_an_unambiguous_port() -> Result<()> {
    let mut l = listener()?;
    for target in ["127.0.0.1:443", "[::1]:443", "server.example:443"] {
        l.reality.as_mut().unwrap().target = target.into();
        l.validate()?;
    }
    l.reality.as_mut().unwrap().names.push(String::new());
    assert!(l.validate().is_err());
    l.reality.as_mut().unwrap().names.pop();
    for target in ["::1:443", ":443", "host:other:443", "server.example:0", "[::1]:65536"] {
        l.reality.as_mut().unwrap().target = target.into();
        assert!(l.validate().is_err(), "{target}");
    }
    Ok(())
}
