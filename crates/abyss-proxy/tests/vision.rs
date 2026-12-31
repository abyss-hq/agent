use abyss_proxy::*;
use anyhow::Result;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
    time::{Duration, timeout},
};
use uuid::Uuid;

async fn fixture(egress: Egress) -> Result<(Server, Accounts, Access, Client)> {
    let secret = new_key();
    let user = Uuid::new_v4();
    let cfg = Reality {
        names: vec!["test.example".into()],
        private: secret,
        short_ids: vec!["aa01".into()],
        target: "127.0.0.1:1".into(),
        max_time_diff_sec: 120,
    };
    let access = Access {
        users: vec![User {
            id: "a".into(),
            uuid: user,
            password: None,
            expires_at: None,
        }],
        egress,
        ..Default::default()
    };
    let accounts = Accounts::new(access.clone())?;
    let server = Listener::new(cfg, accounts.clone())
        .bind("127.0.0.1:0".parse()?)
        .await?;
    let client = Client {
        server: "127.0.0.1".into(),
        port: server.local_addr().port(),
        name: "test.example".into(),
        uuid: user,
        carrier: Carrier::Reality {
            public_key: decode_key(&public_key(secret))?,
            short_id: "aa01".into(),
        },
    };
    Ok((server, accounts, access, client))
}

#[tokio::test]
async fn native_vision_accounting_revoke() -> Result<()> {
    let (server, accounts, mut access, client) = fixture(Egress {
        allow_private: true,
        ..Default::default()
    })
    .await?;
    let origin = TcpListener::bind("127.0.0.1:0").await?;
    let port = origin.local_addr()?.port();
    let echo = tokio::spawn(async move {
        let (mut c, _) = origin.accept().await.unwrap();
        let (mut r, mut w) = c.split();
        let _ = tokio::io::copy(&mut r, &mut w).await;
    });
    let mut conn = client
        .connect(Target {
            host: "127.0.0.1".into(),
            port,
        })
        .await?;
    conn.write_all(b"hello").await?;
    conn.flush().await?;
    let mut response = [0; 5];
    timeout(Duration::from_secs(5), conn.read_exact(&mut response)).await??;
    assert_eq!(&response, b"hello");
    assert_eq!(accounts.online(), 1);
    assert_eq!(accounts.take_usage().values().next(), Some(&Traffic { up: 5, down: 5 }));
    assert!(accounts.take_usage().is_empty());

    access.egress.sites.push(Site {
        refuse: true,
        names: ["example.org".into()].into(),
        ..Default::default()
    });
    accounts.replace(access.clone())?;
    let mut denied = client
        .connect(Target {
            host: "127.0.0.1".into(),
            port,
        })
        .await?;
    denied
        .write_all(b"GET / HTTP/1.1\r\nHost: news.example.org:443\r\n\r\n")
        .await?;
    denied.flush().await?;
    assert!(matches!(
        timeout(Duration::from_secs(2), denied.read(&mut response)).await?,
        Ok(0) | Err(_)
    ));
    conn.write_all(b"alive").await?;
    conn.flush().await?;
    timeout(Duration::from_secs(2), conn.read_exact(&mut response)).await??;
    assert_eq!(&response, b"alive");

    access.direct_blocked.insert("a".into());
    accounts.replace(access)?;
    assert!(matches!(
        timeout(Duration::from_secs(2), conn.read(&mut response)).await?,
        Ok(0) | Err(_)
    ));
    timeout(Duration::from_secs(2), echo).await??;
    assert_eq!(accounts.take_usage().values().next(), Some(&Traffic { up: 5, down: 5 }));
    assert!(accounts.take_usage().is_empty());
    server.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn private_targets_are_unreachable_by_default() -> Result<()> {
    let (server, table, _, client) = fixture(Egress::default()).await?;
    let origin = TcpListener::bind("127.0.0.1:0").await?;
    for host in ["127.0.0.1", "::ffff:127.0.0.1", "localhost"] {
        let mut stream = client
            .connect(Target {
                host: host.into(),
                port: origin.local_addr()?.port(),
            })
            .await?;
        stream.write_all(b"request").await?;
        stream.flush().await?;
        assert!(matches!(
            timeout(Duration::from_secs(2), stream.read(&mut [0])).await?,
            Ok(0) | Err(_)
        ));
    }
    assert!(timeout(Duration::from_millis(100), origin.accept()).await.is_err());
    assert!(table.take_usage().is_empty());
    server.shutdown().await;
    Ok(())
}

#[tokio::test]
#[ignore = "requires binding loopback UDP and TCP port 53 and IPv6"]
async fn configured_dns_checks_cname_question_and_id_over_udp_and_tcp() -> Result<()> {
    use hickory_proto::{
        op::{Message, MessageType},
        rr::{
            Name, RData, Record, RecordType,
            rdata::{A, AAAA, CNAME},
        },
    };
    use tokio::net::UdpSocket;
    let resolver = UdpSocket::bind("127.0.0.1:53").await?;
    let stream = TcpListener::bind(resolver.local_addr()?).await?;
    let (server, table, mut access, client) = fixture(Egress {
        allow_private: true,
        dns: vec![resolver.local_addr()?.ip().to_string()],
        ..Default::default()
    })
    .await?;
    let dns = async {
        for _ in 0..6 {
            let mut raw = [0; 512];
            let (n, peer) = resolver.recv_from(&mut raw).await?;
            let mut reply = Message::from_vec(&raw[..n])?;
            let query = reply.queries[0].clone();
            let owner = query.name.clone();
            let alias = Name::from_ascii("alias.example.org.")?;
            let mut tcp = None;
            let data = match query.query_type {
                RecordType::A => RData::A(A("127.0.0.1".parse()?)),
                RecordType::AAAA => {
                    let mut truncated = reply.clone();
                    truncated.metadata.message_type = MessageType::Response;
                    truncated.metadata.truncation = true;
                    resolver.send_to(&truncated.to_vec()?, peer).await?;
                    let (mut client, _) = stream.accept().await?;
                    let len = usize::from(client.read_u16().await?);
                    client.read_exact(&mut raw[..len]).await?;
                    assert_eq!(Message::from_vec(&raw[..len])?, reply);
                    tcp = Some(client);
                    RData::AAAA(AAAA("::1".parse()?))
                }
                ty => panic!("unexpected question {ty}"),
            };
            reply.metadata.message_type = MessageType::Response;
            reply.add_answer(Record::from_rdata(
                owner.clone(),
                60,
                RData::CNAME(CNAME(alias.clone())),
            ));
            reply.add_answer(Record::from_rdata(alias, 60, data));
            if owner == Name::from_ascii("invalid.example.org.")? {
                if tcp.is_some() {
                    reply.queries[0].name = Name::from_ascii("different.example.org.")?;
                } else {
                    reply.metadata.id = reply.id.wrapping_add(1);
                }
            }
            let wire = reply.to_vec()?;
            if tcp.is_none() {
                // A forged reply that arrives first must not end the lookup.
                let mut forged = reply.clone();
                forged.metadata.id = reply.id.wrapping_add(1);
                resolver.send_to(&forged.to_vec()?, peer).await?;
                resolver.send_to(b"garbage", peer).await?;
            }
            if let Some(mut tcp) = tcp {
                tcp.write_u16(wire.len() as u16).await?;
                tcp.write_all(&wire).await?;
            } else {
                resolver.send_to(&wire, peer).await?;
            }
        }
        Ok::<_, anyhow::Error>(())
    };
    let requests = async {
        for (host, bind) in [
            ("Example.org", "127.0.0.1:0"),
            ("example.org.", "[::1]:0"),
            ("invalid.example.org", "127.0.0.1:0"),
        ] {
            let origin = TcpListener::bind(bind).await?;
            let mut conn = client
                .connect(Target {
                    host: host.into(),
                    port: origin.local_addr()?.port(),
                })
                .await?;
            conn.write_all(b"ok").await?;
            conn.flush().await?;
            if host.starts_with("invalid") {
                assert!(matches!(conn.read(&mut [0]).await, Ok(0) | Err(_)));
                assert!(timeout(Duration::from_millis(100), origin.accept()).await.is_err());
            } else {
                let (mut upstream, _) = origin.accept().await?;
                let mut buf = [0; 2];
                upstream.read_exact(&mut buf).await?;
                assert_eq!(&buf, b"ok");
            }
        }
        Ok::<_, anyhow::Error>(())
    };
    timeout(Duration::from_secs(8), async { tokio::try_join!(dns, requests) }).await??;
    assert_eq!(table.take_usage().values().next(), Some(&Traffic { up: 4, down: 0 }));

    // Changing the address family while the listener is up must also
    // change the outgoing DNS questions. No system DNS fallback is used.
    access.egress.dns = vec!["::ffff:127.0.0.1".into()];
    for (mode, ty, bind, data) in [
        ("ipv4", RecordType::A, "127.0.0.1:0", RData::A(A("127.0.0.1".parse()?))),
        ("ipv6", RecordType::AAAA, "[::1]:0", RData::AAAA(AAAA("::1".parse()?))),
    ] {
        access.egress.ip_version = mode.into();
        table.replace(access.clone())?;
        let origin = TcpListener::bind(bind).await?;
        let mut conn = client
            .connect(Target {
                host: "strict.example.org".into(),
                port: origin.local_addr()?.port(),
            })
            .await?;
        conn.write_all(b"ok").await?;
        conn.flush().await?;
        let mut raw = [0; 512];
        let (n, peer) = timeout(Duration::from_secs(2), resolver.recv_from(&mut raw)).await??;
        let mut reply = Message::from_vec(&raw[..n])?;
        assert_eq!(reply.queries[0].query_type, ty);
        let owner = Name::from_ascii("strict.example.org.")?;
        assert_eq!(reply.queries[0].name, owner);
        reply.metadata.message_type = MessageType::Response;
        reply.add_answer(Record::from_rdata(owner, 60, data));
        resolver.send_to(&reply.to_vec()?, peer).await?;
        let (mut upstream, _) = timeout(Duration::from_secs(2), origin.accept()).await??;
        assert_eq!(
            timeout(Duration::from_secs(2), upstream.read_u16()).await??,
            u16::from_be_bytes(*b"ok")
        );
        assert!(
            timeout(Duration::from_millis(70), resolver.recv_from(&mut raw))
                .await
                .is_err()
        );
    }
    assert_eq!(table.take_usage().values().next(), Some(&Traffic { up: 4, down: 0 }));
    server.shutdown().await;
    Ok(())
}

fn tls_records(host: &str) -> Result<Vec<u8>> {
    let provider = rustls::crypto::aws_lc_rs::default_provider();
    let mut tls = rustls::ClientConfig::builder_with_provider(provider.into())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_root_certificates(rustls::RootCertStore::empty())
        .with_no_client_auth();
    tls.max_fragment_size = Some(512);
    let mut client = rustls::ClientConnection::new(tls.into(), host.to_owned().try_into()?)?;
    let mut records = Vec::new();
    while client.wants_write() {
        client.write_tls(&mut records)?;
    }
    assert!(records.len() > 512);
    Ok(records)
}

#[tokio::test]
async fn tls_rule_reads_a_split_client_hello_and_forwards_original_records() -> Result<()> {
    timeout(Duration::from_secs(5), async {
        let (server, accounts, _, client) = fixture(Egress {
            allow_private: true,
            sites: vec![Site {
                refuse: true,
                names: ["blocked.example".into()].into(),
                ..Default::default()
            }],
            ..Default::default()
        })
        .await?;
        let origin = TcpListener::bind("127.0.0.1:0").await?;
        for host in ["blocked.example", "open.example"] {
            let mut stream = client
                .connect(Target {
                    host: "127.0.0.1".into(),
                    port: origin.local_addr()?.port(),
                })
                .await?;
            let records = tls_records(host)?;
            let first = 5 + u16::from_be_bytes([records[3], records[4]]) as usize;
            assert!(first < records.len());
            stream.write_all(&records[..first]).await?;
            stream.flush().await?;
            assert!(timeout(Duration::from_millis(40), origin.accept()).await.is_err());
            stream.write_all(&records[first..]).await?;
            stream.flush().await?;
            if host == "blocked.example" {
                assert!(matches!(stream.read(&mut [0]).await, Ok(0) | Err(_)));
                assert!(accounts.take_usage().is_empty());
            } else {
                let (mut upstream, _) = origin.accept().await?;
                let mut actual = vec![0; records.len()];
                upstream.read_exact(&mut actual).await?;
                assert_eq!(actual, records);
            }
        }
        server.shutdown().await;
        Ok(())
    })
    .await?
}

#[tokio::test]
async fn entry_movement_preserves_tcp_billing_and_reapplies_both_old_and_new_restrictions() -> Result<()> {
    timeout(Duration::from_secs(8), async {
        let (server, accounts, mut access, client) = fixture(Egress {
            allow_private: true,
            ..Default::default()
        })
        .await?;
        let origin = TcpListener::bind("127.0.0.1:0").await?;
        let dst = Target {
            host: "127.0.0.1".into(),
            port: origin.local_addr()?.port(),
        };
        let mut direct = client.connect(dst.clone()).await?;
        direct.write_all(b"a").await?;
        direct.flush().await?;
        let (mut original, _) = origin.accept().await?;
        assert_eq!(original.read_u8().await?, b'a');

        // A listener now sees this IP as an entrance. Its password change
        // belongs only to HY2, and the original Vision connection stays direct.
        access.users[0].password = Some("changed".into());
        access.entries = vec![
            Entry {
                via: "first".into(),
                sources: vec!["::ffff:127.0.0.1".parse()?],
                ..Default::default()
            },
            Entry {
                via: "also".into(),
                sources: vec!["127.0.0.1".parse()?],
                ..Default::default()
            },
        ];
        accounts.replace(access.clone())?;
        direct.write_all(b"b").await?;
        direct.flush().await?;
        assert_eq!(original.read_u8().await?, b'b');
        let mut forwarded = client.connect(dst.clone()).await?;
        forwarded.write_all(b"c").await?;
        forwarded.flush().await?;
        let (mut next, _) = origin.accept().await?;
        assert_eq!(next.read_u8().await?, b'c');
        assert_eq!(accounts.connections()["a"], 2);
        let direct_route = Route {
            device: "a".into(),
            via: String::new(),
        };
        let forward_route = Route {
            device: "a".into(),
            via: "first".into(),
        };
        let totals = accounts.pending_usage();
        assert_eq!(totals.len(), 2);
        assert_eq!(totals[&direct_route], Traffic { up: 2, down: 0 });
        assert_eq!(totals[&forward_route], Traffic { up: 1, down: 0 });
        assert_eq!(accounts.pending_usage(), totals);
        assert_eq!(accounts.take_usage(), totals);
        assert!(accounts.pending_usage().is_empty());

        // The ACL on the former route cuts only the original direct stream.
        access.direct_blocked.insert("a".into());
        accounts.replace(access.clone())?;
        assert!(matches!(original.read(&mut [0]).await, Ok(0) | Err(_)));
        assert_eq!(accounts.connections()["a"], 1);
        forwarded.write_all(b"d").await?;
        forwarded.flush().await?;
        assert_eq!(next.read_u8().await?, b'd');
        // One blocked entrance suffices even though billing uses the first.
        access.entries[1].blocked.insert("a".into());
        accounts.replace(access)?;
        assert!(matches!(next.read(&mut [0]).await, Ok(0) | Err(_)));
        assert!(accounts.connections().is_empty());
        server.shutdown().await;
        assert_eq!(accounts.take_usage()[&forward_route], Traffic { up: 1, down: 0 });
        Ok(())
    })
    .await?
}

#[tokio::test]
async fn shared_listener_pauses_only_exit_and_drains_its_own_streams() -> Result<()> {
    timeout(Duration::from_secs(8), async {
        let incoming = TcpListener::bind("127.0.0.1:0").await?;
        let addr = incoming.local_addr()?;
        let (tx, rx) = tokio::sync::mpsc::channel(8);
        let accept = tokio::spawn(async move {
            while let Ok((socket, _)) = incoming.accept().await {
                if tx.send(socket).await.is_err() {
                    break;
                }
            }
        });
        let (id, relay) = (Uuid::new_v4(), Uuid::new_v4());
        let access = Access {
            users: vec![User {
                id: "user".into(),
                uuid: id,
                password: None,
                expires_at: None,
            }],
            egress: Egress {
                allow_private: true,
                ..Default::default()
            },
            ..Default::default()
        };
        let accounts = Accounts::new(access)?;
        let private = new_key();
        let mut listener = Listener::new(
            Reality {
                private,
                short_ids: vec!["12".into()],
                names: vec!["test.example".into()],
                target: "127.0.0.1:1".into(),
                max_time_diff_sec: 120,
            },
            accounts.clone(),
        );
        listener.relay = Some((
            relay,
            std::sync::Arc::new(|mut conn| {
                Box::pin(async move {
                    while let Ok(byte) = conn.read_u8().await {
                        conn.write_u8(byte).await?;
                        conn.flush().await?;
                    }
                    Ok(())
                })
            }),
        ));
        let server = listener.serve_incoming(addr, rx)?;
        let key = decode_key(&public_key(private))?;
        let client = |uuid| Client {
            server: "127.0.0.1".into(),
            port: addr.port(),
            name: "test.example".into(),
            uuid,
            carrier: Carrier::Reality {
                public_key: key,
                short_id: "12".into(),
            },
        };
        let mut lane = client(relay).relay().await?;
        lane.write_u8(1).await?;
        lane.flush().await?;
        assert_eq!(lane.read_u8().await?, 1);
        let origin = TcpListener::bind("127.0.0.1:0").await?;
        let target = Target {
            host: "127.0.0.1".into(),
            port: origin.local_addr()?.port(),
        };
        let mut first = client(id).connect(target.clone()).await?;
        first.write_u8(2).await?;
        first.flush().await?;
        let (mut previous, _) = origin.accept().await?;
        assert_eq!(previous.read_u8().await?, 2);
        server.set_exit(false);
        assert!(matches!(previous.read(&mut [0]).await, Ok(0) | Err(_)));
        lane.write_u8(3).await?;
        lane.flush().await?;
        assert_eq!(lane.read_u8().await?, 3);
        if let Ok(mut paused) = client(id).connect(target.clone()).await {
            let _ = paused.write_u8(4).await;
            let _ = paused.flush().await;
            assert!(matches!(paused.read(&mut [0]).await, Ok(0) | Err(_)));
        }
        assert!(timeout(Duration::from_millis(50), origin.accept()).await.is_err());
        server.set_exit(true);
        let mut second = client(id).connect(target).await?;
        second.write_u8(5).await?;
        second.flush().await?;
        let (mut current, _) = origin.accept().await?;
        assert_eq!(current.read_u8().await?, 5);
        assert_eq!(accounts.connections()["user"], 1);
        server.shutdown().await;
        assert!(accounts.connections().is_empty());
        assert_eq!(accounts.take_usage().values().next(), Some(&Traffic { up: 2, down: 0 }));
        assert!(matches!(current.read(&mut [0]).await, Ok(0) | Err(_)));
        assert!(matches!(lane.read(&mut [0]).await, Ok(0) | Err(_)));
        accept.abort();
        Ok(())
    })
    .await?
}

/// Only this child trusts the ephemeral HTTPS identity. All DNS traffic,
/// including a failed resolver and the retry, stays on loopback.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn doh_falls_back_in_order_without_following_redirects() -> Result<()> {
    use hickory_proto::{
        op::{Message, MessageType},
        rr::{Name, RData, Record, RecordType, rdata::A},
    };
    use rustls::{
        ServerConfig,
        pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
    };
    use std::{env, fs, path::PathBuf, process::Command, sync::Arc};
    use tokio_rustls::TlsAcceptor;

    let Some(dir) = env::var_os("ABYSS_PROXY_DOH_TEST_DIR") else {
        let temp = tempfile::tempdir()?;
        let dir = temp.path();
        let tls = rcgen::generate_simple_self_signed(vec!["127.0.0.1".into()])?;
        fs::write(dir.join("cert.pem"), tls.cert.pem())?;
        fs::write(dir.join("key.pem"), tls.signing_key.serialize_pem())?;
        let output = Command::new(env::current_exe()?)
            .args([
                "--exact",
                "doh_falls_back_in_order_without_following_redirects",
                "--nocapture",
            ])
            .env("ABYSS_PROXY_DOH_TEST_DIR", dir)
            .env("SSL_CERT_FILE", dir.join("cert.pem"))
            .output()?;
        assert!(
            output.status.success() && dir.join("done").exists(),
            "DoH child failed\n{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        return Ok(());
    };

    let dir = PathBuf::from(dir);
    let config = ServerConfig::builder_with_provider(Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(
            vec![CertificateDer::from_pem_file(dir.join("cert.pem"))?],
            PrivateKeyDer::from_pem_file(dir.join("key.pem"))?,
        )?;
    let tls = TlsAcceptor::from(Arc::new(config));
    let resolver = TcpListener::bind("127.0.0.1:0").await?;
    let base = format!("https://{}", resolver.local_addr()?);
    let (server, table, _, client) = fixture(Egress {
        allow_private: true,
        dns: vec![format!("{base}/redirect"), format!("{base}/stale"), base.clone()],
        ip_version: "ipv4".into(),
        ..Default::default()
    })
    .await?;
    let dns = async {
        // Later queries and a second lookup must not dial again.
        let (socket, _) = resolver.accept().await?;
        let mut socket = tls.accept(socket).await?;
        for path in ["/redirect", "/stale", "/dns-query"].repeat(2) {
            let mut raw = vec![];
            while !raw.ends_with(b"\r\n\r\n") {
                assert!(raw.len() < 8192);
                raw.push(socket.read_u8().await?);
            }
            let headers = String::from_utf8(raw)?.to_ascii_lowercase();
            assert!(headers.starts_with(&format!("post {path} http/1.1\r\n")));
            assert!(headers.contains("accept: application/dns-message\r\n"));
            assert!(headers.contains("content-type: application/dns-message\r\n"));
            let len = headers
                .lines()
                .find_map(|s| s.strip_prefix("content-length: "))
                .unwrap()
                .parse::<usize>()?;
            assert!(len <= 512);
            let mut body = vec![0; len];
            socket.read_exact(&mut body).await?;
            let mut reply = Message::from_vec(&body)?;
            let name = Name::from_ascii("service.invalid.")?;
            assert_eq!(reply.queries.len(), 1);
            assert_eq!(reply.queries[0].name, name);
            assert_eq!(reply.queries[0].query_type, RecordType::A);
            if path == "/redirect" {
                let redirect = format!(
                    "HTTP/1.1 307 Temporary Redirect\r\nLocation: {base}/forbidden\r\n\
                     Content-Length: 0\r\n\r\n"
                );
                socket.write_all(redirect.as_bytes()).await?;
            } else {
                if path == "/stale" {
                    reply.metadata.id = reply.id.wrapping_add(1);
                }
                reply.metadata.message_type = MessageType::Response;
                reply.add_answer(Record::from_rdata(name, 60, RData::A(A("127.0.0.1".parse()?))));
                let wire = reply.to_vec()?;
                let header = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\n\
                     Content-Length: {}\r\n\r\n",
                    wire.len()
                );
                socket.write_all(header.as_bytes()).await?;
                socket.write_all(&wire).await?;
            }
            socket.flush().await?;
        }
        Ok::<_, anyhow::Error>(())
    };
    let request = async {
        for _ in 0..2 {
            let origin = TcpListener::bind("127.0.0.1:0").await?;
            let mut conn = client
                .connect(Target {
                    host: "service.invalid".into(),
                    port: origin.local_addr()?.port(),
                })
                .await?;
            conn.write_all(b"ok").await?;
            conn.flush().await?;
            let (mut upstream, _) = origin.accept().await?;
            assert_eq!(upstream.read_u16().await?, u16::from_be_bytes(*b"ok"));
        }
        Ok::<_, anyhow::Error>(())
    };
    timeout(Duration::from_secs(8), async { tokio::try_join!(dns, request) }).await??;
    assert_eq!(table.take_usage().values().next(), Some(&Traffic { up: 4, down: 0 }));
    server.shutdown().await;
    fs::write(dir.join("done"), [])?;
    Ok(())
}

#[tokio::test]
async fn renewed_stream_survives_old_deadline_and_expires_at_the_new_one_without_polling() -> Result<()> {
    use std::time::UNIX_EPOCH;
    timeout(Duration::from_secs(8), async {
        let (server, accounts, mut access, client) = fixture(Egress {
            allow_private: true,
            ..Default::default()
        })
        .await?;
        let origin = TcpListener::bind("127.0.0.1:0").await?;
        let mut conn = client
            .connect(Target {
                host: "127.0.0.1".into(),
                port: origin.local_addr()?.port(),
            })
            .await?;
        conn.write_u8(1).await?;
        conn.flush().await?;
        let (mut upstream, _) = origin.accept().await?;
        assert_eq!(upstream.read_u8().await?, 1);

        // Update an unlimited, already authenticated device several times.
        let old = UNIX_EPOCH.elapsed()?.as_secs() + 2;
        access.users[0].expires_at = Some(old);
        accounts.replace(access.clone())?;
        conn.write_u8(2).await?;
        conn.flush().await?;
        assert_eq!(upstream.read_u8().await?, 2);
        access.users[0].expires_at = Some(old + 3600);
        accounts.replace(access.clone())?;
        tokio::time::sleep(
            (Duration::from_secs(old) + Duration::from_millis(100)).saturating_sub(UNIX_EPOCH.elapsed()?),
        )
        .await;
        assert_eq!(accounts.online(), 1);
        conn.write_u8(3).await?;
        conn.flush().await?;
        assert_eq!(upstream.read_u8().await?, 3);

        access.users[0].expires_at = Some(UNIX_EPOCH.elapsed()?.as_secs() + 1);
        accounts.replace(access)?;
        // No usage or status query can be responsible for closing the stream.
        assert!(matches!(
            timeout(Duration::from_secs(2), upstream.read(&mut [0])).await?,
            Ok(0) | Err(_)
        ));
        assert!(accounts.connections().is_empty());
        assert_eq!(accounts.take_usage().values().next(), Some(&Traffic { up: 3, down: 0 }));
        server.shutdown().await;
        Ok(())
    })
    .await?
}

/// One channel serves several destinations and names the source of a reply.
#[tokio::test]
async fn client_datagrams_keep_their_addresses() -> Result<()> {
    let (server, _accounts, _access, client) = fixture(Egress {
        allow_private: true,
        ..Default::default()
    })
    .await?;
    let peers = [
        tokio::net::UdpSocket::bind("127.0.0.1:0").await?,
        tokio::net::UdpSocket::bind("127.0.0.1:0").await?,
    ];
    let channel = client.udp(peers[0].local_addr()?).await?;
    let mut buf = [0; 64];
    for (peer, text) in peers.iter().zip(["first", "second"]) {
        let to = peer.local_addr()?;
        channel.write_packet(text.as_bytes(), &to).await?;
        let (n, from) = timeout(Duration::from_secs(5), peer.recv_from(&mut buf)).await??;
        assert_eq!(&buf[..n], text.as_bytes());
        peer.send_to(b"reply", from).await?;
        let (n, from) = timeout(Duration::from_secs(5), channel.read_packet(&mut buf)).await??;
        assert_eq!((&buf[..n], from), (&b"reply"[..], to));
    }
    server.shutdown().await;
    Ok(())
}
