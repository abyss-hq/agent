//! Hysteria 2 wire tests against loopback TCP and UDP services.
mod support;
use abyss_proxy::{Access, Accounts, Egress, Hysteria, Site, Traffic, User};
use anyhow::Result;
use bytes::{BufMut, Bytes, BytesMut};
use quinn::VarInt;
use quinn_proto::coding::Codec;
use support::trusted_client;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, UdpSocket},
    time::{Duration, timeout},
};
use uuid::Uuid;

#[tokio::test]
async fn identity_checks_key_sni_and_two_different_fingerprints() -> Result<()> {
    let (cert, key) = Hysteria::self_signed("test.example")?;
    let (hash, spki) = Hysteria::fingerprints(&cert)?;
    assert_eq!(hash.len(), 64);
    assert_eq!(spki.len(), 64);
    assert_ne!(hash, spki);
    let addr = "127.0.0.1:0".parse()?;
    let table = Accounts::new(Access::default())?;
    assert!(
        Hysteria::bind_named(addr, table.clone(), cert.clone(), key, "other.example")
            .await
            .is_err()
    );
    let (_, wrong) = Hysteria::self_signed("test.example")?;
    assert!(Hysteria::bind(addr, table, cert, wrong).await.is_err());
    Ok(())
}

#[tokio::test]
async fn authenticated_tcp_and_udp_share_revocation() -> Result<()> {
    timeout(Duration::from_secs(8), interop(false)).await?
}

#[tokio::test]
async fn a_forwarded_carrier_survives_certificate_renewal_and_enforces_revocation() -> Result<()> {
    timeout(Duration::from_secs(8), interop(true)).await?
}

fn fragment(address: &str, index: u8, body: &[u8]) -> Bytes {
    let mut packet = BytesMut::new();
    packet.put_u32(7);
    packet.put_u16(42);
    packet.put_u8(index);
    packet.put_u8(2);
    packet.put_u8(address.len() as u8);
    packet.put_slice(address.as_bytes());
    packet.put_slice(body);
    packet.freeze()
}

async fn udp_interop(conn: &quinn::Connection) -> Result<()> {
    let udp = UdpSocket::bind("127.0.0.1:0").await?;
    let second = UdpSocket::bind("127.0.0.1:0").await?;
    let a = udp.local_addr()?.to_string();
    let b = second.local_addr()?.to_string();
    let last = fragment(&a, 1, &[0x55; 750]);
    let mut malformed = last.to_vec();
    malformed[7] = 0;
    for packet in [
        last.slice(..5),
        malformed.into(),
        last.clone(),
        last,
        fragment(&b, 0, b"start"),
        fragment(&a, 0, &[0x44; 750]),
        fragment(&b, 1, b"end"),
    ] {
        conn.send_datagram(packet)?;
    }
    let mut buf = [0; 2048];
    let (n, _) = second.recv_from(&mut buf).await?;
    assert_eq!(&buf[..n], b"startend");
    let (n, from) = udp.recv_from(&mut buf).await?;
    assert_eq!(n, 1500);
    assert_eq!(buf[..750], [0x44; 750]);
    assert_eq!(buf[750..n], [0x55; 750]);
    udp.send_to(&buf[..n], from).await?;
    let mut parts = [conn.read_datagram().await?, conn.read_datagram().await?];
    parts.sort_by_key(|part| part[6]);
    assert_eq!(parts[0][..6], parts[1][..6]);
    let mut reply = Vec::new();
    for (index, packet) in parts.iter().enumerate() {
        assert_eq!(packet[..4], 7_u32.to_be_bytes());
        assert_eq!(packet[6..8], [index as u8, 2]);
        let end = 9 + packet[8] as usize;
        assert_eq!(&packet[9..end], a.as_bytes());
        reply.extend_from_slice(&packet[end..]);
    }
    assert_eq!(reply, buf[..n]);
    Ok(())
}

async fn malformed_streams(conn: &quinn::Connection) -> Result<()> {
    for data in [
        &[0x44, 1, 0x7f, 0xff][..],
        b"\x44\x01\x0blocalhost:0\x00",
        b"\x44\x01\x0b[::1]:65536\x00",
        b"\x44\x01\x0b127.0.0.1:1\x50\x01",
    ] {
        let (mut send, mut recv) = conn.open_bi().await?;
        send.write_all(data).await?;
        send.finish()?;
        assert!(recv.read_u8().await.is_err());
    }
    Ok(())
}

async fn interop(forwarded: bool) -> Result<()> {
    let (cert, key) = Hysteria::self_signed("test.example")?;
    let mut access = Access {
        users: vec![User {
            id: "device".into(),
            uuid: Uuid::new_v4(),
            password: Some("example".into()),
            expires_at: None,
        }],
        egress: Egress {
            allow_private: true,
            ..Default::default()
        },
        ..Default::default()
    };
    if forwarded {
        access.entries.push(abyss_proxy::Entry {
            via: "front".into(),
            sources: vec!["127.0.0.1".parse()?],
            ..Default::default()
        });
        access.direct_blocked.insert("device".into());
    }
    let table = Accounts::new(access.clone())?;
    let endpoint = trusted_client(&cert)?;
    let server = Hysteria::bind_named("127.0.0.1:0".parse()?, table.clone(), cert, key, "test.example").await?;
    let conn = endpoint.connect(server.local_addr(), "test.example")?.await?;
    let (mut driver, mut client) = h3::client::new(h3_quinn::Connection::new(conn.clone())).await?;
    let driver = tokio::spawn(async move { driver.wait_idle().await });
    for (password, status) in [("wrong", 404), ("example", 233)] {
        let req = http::Request::post("https://hysteria/auth")
            .header("Hysteria-Auth", password)
            .body(())?;
        let mut stream = client.send_request(req).await?;
        stream.finish().await?;
        let resp = stream.recv_response().await?;
        assert_eq!(resp.status().as_u16(), status);
        if status == 404 {
            assert_eq!(table.online(), 0);
        } else {
            assert_eq!(resp.headers()["hysteria-udp"], "true");
        }
    }

    let (renewed, secret) = Hysteria::self_signed("test.example")?;
    assert!(server.replace_named(&renewed, &secret, "wrong.example").is_err());
    server.replace_named(&renewed, &secret, "test.example")?;
    let updated = trusted_client(&renewed)?;
    let second = updated.connect(server.local_addr(), "test.example")?.await?;
    second.close(0u32.into(), b"");
    malformed_streams(&conn).await?;

    // The original, authenticated connection must survive a renewal.
    let origin = TcpListener::bind("127.0.0.1:0").await?;
    let addr = origin.local_addr()?.to_string();
    let mut msg = vec![0x44, 1];
    VarInt::from_u32(addr.len() as u32).encode(&mut msg);
    msg.extend_from_slice(addr.as_bytes());
    msg.extend_from_slice(b"\0hello");
    let (mut send, mut recv) = conn.open_bi().await?;
    send.write_all(&msg).await?;
    assert_eq!(recv.read_u8().await?, 0);
    assert_eq!(recv.read_u8().await?, 0);
    let pad = recv.read_u16().await? & 0x3fff;
    assert!((128..1024).contains(&pad));
    recv.read_exact(&mut vec![0; pad as usize]).await?;
    let (mut tcp, _) = origin.accept().await?;
    let mut buf = [0; 5];
    tcp.read_exact(&mut buf).await?;
    assert_eq!(&buf, b"hello");
    tcp.write_all(b"world").await?;
    recv.read_exact(&mut buf).await?;
    assert_eq!(&buf, b"world");

    // A single write can only use the stream credit already advertised.
    // A 200 Mbit/s upload at 100 ms RTT needs 2.5 MB in flight.
    let upload = vec![0x73; 3 << 20];
    assert_eq!(send.write(&upload).await?, upload.len());
    let mut received = vec![0; upload.len()];
    tcp.read_exact(&mut received).await?;
    assert!(received == upload);

    // A VLESS rotation cannot invalidate an independent HY2 password.
    access.users[0].uuid = Uuid::new_v4();
    access.users[0].expires_at = Some(std::time::UNIX_EPOCH.elapsed()?.as_secs() + 300);
    table.replace(access.clone())?;
    udp_interop(&conn).await?;
    assert_eq!(table.connections()["device"], 1);
    let usage = table.take_usage();
    let (route, bytes) = usage.first_key_value().unwrap();
    assert_eq!(route.via, if forwarded { "front" } else { "" });
    assert_eq!(
        *bytes,
        Traffic {
            up: 1513 + upload.len() as u64,
            down: 1505
        }
    );

    // A site update affects subsequent streams of the same authenticated
    // connection. An earlier stream keeps passing data until access changes.
    access.users[0].expires_at = None;
    access.egress.sites.push(Site {
        refuse: true,
        names: ["example.org".into()].into(),
        ..Default::default()
    });
    table.replace(access.clone())?;
    let mut request = msg[..msg.len() - 5].to_vec();
    request.extend_from_slice(b"GET / HTTP/1.1\r\nHost: news.example.org:443\r\n\r\n");
    let (mut denied, mut response) = conn.open_bi().await?;
    denied.write_all(&request).await?;
    denied.finish()?;
    let _ = response.read_to_end(4096).await;
    assert!(timeout(Duration::from_millis(100), origin.accept()).await.is_err());
    tcp.write_all(b"still").await?;
    recv.read_exact(&mut buf).await?;
    assert_eq!(&buf, b"still");

    access.egress.sites.clear();
    table.replace(access.clone())?;
    let (mut allowed, _response) = conn.open_bi().await?;
    allowed.write_all(&request).await?;
    let (mut new_tcp, _) = origin.accept().await?;
    new_tcp.read_exact(&mut buf).await?;
    assert_eq!(&buf, b"GET /");
    access.egress.block_mail = true;
    table.replace(access)?;
    let _ = conn.closed().await;
    assert!(tcp.read_u8().await.is_err());
    driver.abort();
    server.shutdown().await;
    Ok(())
}

/// Linux maps the entire 127/8 block to loopback. A wildcard listener on
/// a host with multiple addresses must reply from the one the client chose.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn wildcard_listener_replies_from_the_address_the_client_dialed() -> Result<()> {
    timeout(Duration::from_secs(5), async {
        let (cert, key) = Hysteria::self_signed("test.example")?;
        let endpoint = trusted_client(&cert)?;
        let accounts = Accounts::new(Access {
            entries: vec![abyss_proxy::Entry {
                via: "front".into(),
                sources: vec!["127.0.0.1".parse()?, "::1".parse()?],
                ..Default::default()
            }],
            ..Default::default()
        })?;
        let server = Hysteria::bind_named("0.0.0.0:0".parse()?, accounts, cert.clone(), key, "test.example").await?;
        for ip in ["127.0.0.1", "127.0.0.3"] {
            let addr = std::net::SocketAddr::new(ip.parse()?, server.local_addr().port());
            let conn = endpoint.connect(addr, "test.example")?.await?;
            assert_eq!(conn.remote_address(), addr);
            conn.close(0u32.into(), b"");
        }
        if std::net::UdpSocket::bind("[::1]:0").is_ok() {
            let endpoint = support::trusted_client_on(&cert, "[::1]:0")?;
            let addr = std::net::SocketAddr::new("::1".parse()?, server.local_addr().port());
            let conn = endpoint.connect(addr, "test.example")?.await?;
            assert_eq!(conn.remote_address(), addr);
            conn.close(0u32.into(), b"");
        }
        server.shutdown().await;
        Ok(())
    })
    .await?
}

// Rebind the real QUIC client while the same Hysteria login is carrying
// traffic. Both a NAT's new port and a second unlisted address are valid.
// A move between a Forwarder and Direct must start a fresh connection.
#[tokio::test]
async fn port_rebinding_keeps_the_same_entrance_and_a_new_path_requires_login() -> Result<()> {
    for forwarded in [false, true] {
        timeout(Duration::from_secs(7), rebind(forwarded)).await??;
    }
    Ok(())
}

async fn rebind(forwarded: bool) -> Result<()> {
    let (cert, key) = Hysteria::self_signed("test.example")?;
    let first = if forwarded { "127.0.0.1" } else { "127.0.0.2" };
    let mut access = Access {
        users: vec![User {
            id: "device".into(),
            uuid: Uuid::new_v4(),
            password: Some("test-password".into()),
            expires_at: None,
        }],
        entries: vec![abyss_proxy::Entry {
            via: "forward".to_owned(),
            sources: vec![first.parse()?],
            ..Default::default()
        }],
        egress: Egress {
            allow_private: true,
            ..Default::default()
        },
        ..Default::default()
    };
    if forwarded {
        access.direct_blocked.insert("device".to_owned());
    } else {
        access.entries[0].blocked.insert("device".to_owned());
    }
    let table = Accounts::new(access)?;
    let server = Hysteria::bind("127.0.0.1:0".parse()?, table.clone(), cert.clone(), key).await?;
    let endpoint = trusted_client(&cert)?;
    let conn = endpoint.connect(server.local_addr(), "test.example")?.await?;
    let (mut driver, mut client) = h3::client::new(h3_quinn::Connection::new(conn.clone())).await?;
    let driver = tokio::spawn(async move { driver.wait_idle().await });
    let request = http::Request::post("https://hysteria/auth")
        .header("Hysteria-Auth", "test-password")
        .body(())?;
    let mut login = client.send_request(request).await?;
    login.finish().await?;
    assert_eq!(login.recv_response().await?.status().as_u16(), 233);
    let origin = UdpSocket::bind("127.0.0.1:0").await?;
    let addr = origin.local_addr()?.to_string();
    let exchange = async |seq: u8| -> Result<()> {
        let mut frame = fragment(&addr, 0, &[seq]).to_vec();
        frame[7] = 1;
        conn.send_datagram(frame.into())?;
        let mut packet = [0; 10];
        let (n, src) = origin.recv_from(&mut packet).await?;
        assert_eq!(&packet[..n], &[seq]);
        origin.send_to(&packet[..n], src).await?;
        assert_eq!(conn.read_datagram().await?.last(), Some(&seq));
        Ok(())
    };
    exchange(1).await?;
    let old = endpoint.local_addr()?;
    endpoint.rebind(std::net::UdpSocket::bind("127.0.0.1:0")?)?;
    assert_ne!(old.port(), endpoint.local_addr()?.port());
    timeout(Duration::from_secs(2), exchange(2))
        .await
        .expect("the same address changed its port")?;
    let served = 2;
    #[cfg(target_os = "linux")]
    let served = {
        let mut served = served;
        if !forwarded {
            endpoint.rebind(std::net::UdpSocket::bind("127.0.0.3:0")?)?;
            timeout(Duration::from_secs(2), exchange(3))
                .await
                .expect("two direct addresses")?;
            served += 1;
        }
        endpoint.rebind(std::net::UdpSocket::bind("127.0.0.2:0")?)?;
        let mut frame = fragment(&addr, 0, b"x").to_vec();
        frame[7] = 1;
        conn.send_datagram(frame.into())?;
        assert!(
            timeout(Duration::from_millis(400), origin.recv(&mut [0; 8]))
                .await
                .is_err()
        );
        served
    };
    let metered = table.take_usage();
    assert_eq!(metered.len(), 1);
    let (route, bytes) = metered.first_key_value().unwrap();
    assert_eq!(route.via, if forwarded { "forward" } else { "" });
    assert_eq!(
        *bytes,
        Traffic {
            up: served,
            down: served
        }
    );
    driver.abort();
    server.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn an_idle_login_cannot_survive_reassignment_of_its_address() -> Result<()> {
    timeout(Duration::from_secs(10), async {
        let (cert, key) = Hysteria::self_signed("test.example")?;
        let mut access = Access {
            users: vec![User {
                id: "device".into(),
                uuid: Uuid::new_v4(),
                password: Some("test-password".into()),
                expires_at: None,
            }],
            ..Default::default()
        };
        let table = Accounts::new(access.clone())?;
        let server = Hysteria::bind("127.0.0.1:0".parse()?, table.clone(), cert.clone(), key).await?;
        let addr = server.local_addr();
        for next in ["front", "other", ""] {
            let endpoint = trusted_client(&cert)?;
            let conn = endpoint.connect(addr, "test.example")?.await?;
            let (mut driver, mut client) = h3::client::new(h3_quinn::Connection::new(conn.clone())).await?;
            let driver = tokio::spawn(async move { driver.wait_idle().await });
            let request = http::Request::post("https://hysteria/auth")
                .header("Hysteria-Auth", "test-password")
                .body(())?;
            let mut login = client.send_request(request).await?;
            login.finish().await?;
            assert_eq!(login.recv_response().await?.status().as_u16(), 233);
            assert_eq!(table.online(), 1);
            access.entries.clear();
            if !next.is_empty() {
                access.entries.push(abyss_proxy::Entry {
                    via: next.into(),
                    sources: vec!["127.0.0.1".parse()?],
                    ..Default::default()
                });
            }
            table.replace(access.clone())?;
            assert_eq!(table.online(), 0);
            assert!(timeout(Duration::from_secs(2), conn.closed()).await.is_ok());
            driver.abort();
        }
        assert!(table.take_usage().is_empty());
        server.shutdown().await;
        let _reused = std::net::UdpSocket::bind(addr)?;
        Ok::<_, anyhow::Error>(())
    })
    .await?
}
