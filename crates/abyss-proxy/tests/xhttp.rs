//! Exercise ordinary UDP and multiplexed XUDP through real VLESS/REALITY sessions.
mod support;
use abyss_proxy::{
    Access, Accounts, Egress, Hysteria, Listener, Reality, Server, Site, Traffic, Transport, User, decode_key, new_key,
    public_key,
};
use anyhow::{Context, Result};
use bytes::{BufMut, Bytes, BytesMut};
use meow_proxy::mux::xudp::{XudpDecoder, XudpFrame, encode_end};
use meow_transport::{
    Transport as _,
    tls::{RealityConfig, TlsConfig, TlsLayer},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, UdpSocket},
    time::{Duration, timeout},
};
use uuid::Uuid;

struct Proxy {
    server: Server,
    table: Accounts,
    id: Uuid,
    client: h2::client::SendRequest<Bytes>,
    tls: TlsConfig,
}

impl Proxy {
    async fn start(egress: Egress) -> Result<Self> {
        let id = Uuid::new_v4();
        let table = Accounts::new(Access {
            users: vec![User {
                id: "device".into(),
                uuid: id,
                password: None,
                expires_at: None,
            }],
            egress,
            ..Default::default()
        })?;
        let private = new_key();
        let mut listener = Listener::new(
            Reality {
                private,
                names: vec!["test.example".into()],
                short_ids: vec!["12".into()],
                target: "127.0.0.1:1".into(),
                max_time_diff_sec: 120,
            },
            table.clone(),
        );
        listener.transport = Transport::Xhttp {
            path: "/test".into(),
            mode: "auto".into(),
        };
        let server = listener.bind("127.0.0.1:0".parse()?).await?;
        let mut tls = TlsConfig::new("test.example");
        tls.fingerprint = Some("chrome".into());
        tls.reality = Some(RealityConfig {
            public_key: decode_key(&public_key(private))?,
            short_id: [0x12, 0, 0, 0, 0, 0, 0, 0],
            support_x25519_mlkem768: true,
            mldsa65_verify: None,
            protocol_clock: None,
        });
        let client = Self::connect(&server, &tls).await?;
        Ok(Self {
            server,
            table,
            id,
            client,
            tls,
        })
    }

    async fn connect(server: &Server, tls: &TlsConfig) -> Result<h2::client::SendRequest<Bytes>> {
        Self::connect_from(server, tls, "127.0.0.1:0").await
    }

    async fn connect_from(server: &Server, tls: &TlsConfig, source: &str) -> Result<h2::client::SendRequest<Bytes>> {
        let socket = tokio::net::TcpSocket::new_v4()?;
        socket.bind(source.parse()?)?;
        let tcp = socket.connect(server.local_addr()).await?;
        let stream = TlsLayer::new(tls)?.connect(Box::new(tcp)).await?;
        let (client, driver) = h2::client::handshake(stream).await?;
        tokio::spawn(driver);
        Ok(client)
    }

    async fn open(&self, port: Option<u16>) -> Result<Tunnel> {
        Self::open_as(&self.client, self.id, port).await
    }

    async fn open_as(client: &h2::client::SendRequest<Bytes>, id: Uuid, port: Option<u16>) -> Result<Tunnel> {
        let mut tx = client.clone().ready().await?;
        let request = http::Request::post("https://test.example/test").body(())?;
        let (response, mut send) = tx.send_request(request, false)?;
        let mut header = BytesMut::new();
        header.put_u8(0);
        header.put_slice(id.as_bytes());
        header.put_u8(0);
        if let Some(port) = port {
            header.put_u8(2); // UDP
            header.put_u16(port);
            header.put_slice(&[1, 127, 0, 0, 1]);
        } else {
            header.put_u8(3); // Mux
        }
        send.send_data(header.freeze(), false)?;
        let response = response.await?;
        assert_eq!(response.status(), 200);
        let mut tunnel = Tunnel {
            send,
            recv: response.into_body(),
            buf: BytesMut::new(),
        };
        assert_eq!(&tunnel.read(2).await?[..], &[0, 0]);
        Ok(tunnel)
    }
}

struct Tunnel {
    send: h2::SendStream<Bytes>,
    recv: h2::RecvStream,
    buf: BytesMut,
}

impl Tunnel {
    async fn read(&mut self, len: usize) -> Result<Bytes> {
        while self.buf.len() < len {
            let frame = self.recv.data().await.context("unexpected end of response")??;
            self.recv.flow_control().release_capacity(frame.len())?;
            self.buf.extend_from_slice(&frame);
        }
        Ok(self.buf.split_to(len).freeze())
    }

    fn send_packet(&mut self, data: &[u8]) -> Result<()> {
        let mut wire = BytesMut::new();
        wire.put_u16(data.len().try_into()?);
        wire.put_slice(data);
        self.send.send_data(wire.freeze(), false)?;
        Ok(())
    }
}

#[tokio::test]
async fn plain_preserves_a_partial_frame_during_a_reply() -> Result<()> {
    timeout(Duration::from_secs(5), async {
        let proxy = Proxy::start(Egress {
            allow_private: true,
            ..Default::default()
        })
        .await?;
        let origin = UdpSocket::bind("127.0.0.1:0").await?;
        let mut tunnel = proxy.open(Some(origin.local_addr()?.port())).await?;
        tunnel.send_packet(&[7; 258])?;
        tunnel.send.send_data(Bytes::from_static(b"\0\x03ab"), false)?;
        let mut buf = [0; 512];
        let (n, peer) = origin.recv_from(&mut buf).await?;
        assert_eq!(&buf[..n], &[7; 258]);
        origin.send_to(&buf[..n], peer).await?;
        assert_eq!(tunnel.read(2).await?[..], 258_u16.to_be_bytes());
        assert_eq!(tunnel.read(258).await?[..], [7; 258]);
        tunnel.send.send_data(Bytes::from_static(b"c"), false)?;
        let (n, other) = origin.recv_from(&mut buf).await?;
        assert_eq!(peer, other);
        assert_eq!(&buf[..n], b"abc");
        tunnel.send.send_data(Bytes::from_static(b"\0\x02x"), true)?;
        assert!(tunnel.read(1).await.is_err());
        assert_eq!(
            proxy.table.take_usage().values().next(),
            Some(&Traffic { up: 261, down: 258 })
        );
        proxy.server.shutdown().await;
        Ok(())
    })
    .await?
}

fn new_session(port: u16, data: &[u8]) -> Bytes {
    new_session_with_id(port, data, None)
}

fn new_session_with_id(port: u16, data: &[u8], id: Option<[u8; 8]>) -> Bytes {
    let mut wire = BytesMut::new();
    wire.put_u16(if id.is_some() { 20 } else { 12 });
    wire.put_u16(5); // session
    wire.put_slice(&[1, 1, 2]); // New, Data, UDP
    wire.put_u16(port);
    wire.put_slice(&[1, 127, 0, 0, 1]);
    if let Some(id) = id {
        wire.put_slice(&id);
    }
    wire.put_u16(data.len() as u16);
    wire.put_slice(data);
    wire.freeze()
}

#[tokio::test]
async fn xudp_reuses_an_id_without_accepting_old_replies() -> Result<()> {
    timeout(Duration::from_secs(5), async {
        let proxy = Proxy::start(Egress {
            allow_private: true,
            ..Default::default()
        })
        .await?;
        let origin = UdpSocket::bind("127.0.0.1:0").await?;
        let port = origin.local_addr()?.port();
        let mut tunnel = proxy.open(None).await?;
        tunnel.send.send_data(new_session(port, b"one"), false)?;
        let mut buf = [0; 32];
        let (n, old) = origin.recv_from(&mut buf).await?;
        assert_eq!(&buf[..n], b"one");
        tunnel.send.send_data(encode_end(5, false), false)?;
        tunnel.send.send_data(new_session(port, b"two"), false)?;
        let (n, current) = origin.recv_from(&mut buf).await?;
        assert_eq!(&buf[..n], b"two");
        // When the OS recycles an ephemeral port no sender can tell the
        // sockets apart. Only send the stale datagram to a distinct port.
        if current != old {
            origin.send_to(b"stale", old).await?;
        }
        origin.send_to(b"now", current).await?;
        let mut decoder = XudpDecoder::new();
        let frame = loop {
            decoder.feed(&tunnel.read(1).await?)?;
            if let Some(frame) = decoder.next_frame() {
                break frame;
            }
        };
        let XudpFrame::Keep {
            session_id: 5,
            payload: Some(reply),
            ..
        } = frame
        else {
            panic!("unexpected XUDP frame {frame:?}")
        };
        assert_eq!(&reply[..], b"now");
        assert_eq!(
            proxy.table.take_usage().values().next(),
            Some(&Traffic { up: 6, down: 3 })
        );
        proxy.server.shutdown().await;
        Ok(())
    })
    .await?
}

async fn send_global(tunnel: &mut Tunnel, origin: &UdpSocket, id: u8) -> Result<std::net::SocketAddr> {
    let payload = [id; 4];
    tunnel.send.send_data(
        new_session_with_id(origin.local_addr()?.port(), &payload, Some([id; 8])),
        false,
    )?;
    let mut buf = [0; 32];
    let (n, peer) = origin.recv_from(&mut buf).await?;
    assert_eq!(&buf[..n], &payload);
    Ok(peer)
}

/// Windows gives one address of a taken wildcard port to somebody else.
async fn taken(peer: std::net::SocketAddr) -> bool {
    let ip = if cfg!(windows) {
        "0.0.0.0".parse().unwrap()
    } else {
        peer.ip()
    };
    UdpSocket::bind((ip, peer.port())).await.is_err()
}

async fn wait_offline(table: &Accounts) {
    while !table.connections().is_empty() {
        tokio::task::yield_now().await;
    }
}

fn access_for(id: Uuid, other: Uuid) -> Access {
    let user = |id: &str, uuid| User {
        id: id.into(),
        uuid,
        password: None,
        expires_at: None,
    };
    Access {
        users: vec![user("device", id), user("second", other)],
        egress: Egress {
            allow_private: true,
            ..Default::default()
        },
        ..Default::default()
    }
}

#[tokio::test]
async fn global_xudp_resumes_only_its_idle_socket_after_fresh_authentication() -> Result<()> {
    timeout(Duration::from_secs(8), async {
        let proxy = Proxy::start(Egress {
            allow_private: true,
            ..Default::default()
        })
        .await?;
        let second = Uuid::new_v4();
        proxy.table.replace(access_for(proxy.id, second))?;
        let origin = UdpSocket::bind("127.0.0.1:0").await?;
        let mut first = proxy.open(None).await?;
        let peer = send_global(&mut first, &origin, 9).await?;
        let mut simultaneous = proxy.open(None).await?;
        assert_ne!(send_global(&mut simultaneous, &origin, 9).await?, peer);
        drop(simultaneous);
        drop(first);
        wait_offline(&proxy.table).await;
        assert!(taken(peer).await, "idle socket released too soon");

        let client = Proxy::connect(&proxy.server, &proxy.tls).await?;
        let mut other = Proxy::open_as(&client, second, None).await?;
        assert_ne!(send_global(&mut other, &origin, 9).await?, peer);
        let mut resumed = Proxy::open_as(&client, proxy.id, None).await?;
        assert_eq!(send_global(&mut resumed, &origin, 9).await?, peer);
        resumed.send.send_data(encode_end(5, false), false)?;
        assert_eq!(send_global(&mut resumed, &origin, 9).await?, peer);
        origin.send_to(b"reply", peer).await?;
        let mut decoder = XudpDecoder::new();
        loop {
            decoder.feed(&resumed.read(1).await?)?;
            if let Some(frame) = decoder.next_frame() {
                let XudpFrame::Keep {
                    session_id: 5,
                    payload: Some(data),
                    ..
                } = frame
                else {
                    panic!("unexpected resumed response");
                };
                assert_eq!(&data[..], b"reply");
                break;
            }
        }
        let usage = proxy.table.take_usage();
        assert_eq!(
            usage[&abyss_proxy::Route {
                device: "device".into(),
                via: String::new()
            }],
            Traffic { up: 16, down: 5 }
        );
        assert_eq!(
            usage[&abyss_proxy::Route {
                device: "second".into(),
                via: String::new()
            }],
            Traffic { up: 4, down: 0 }
        );
        drop(other);
        drop(resumed);
        wait_offline(&proxy.table).await;
        tokio::time::pause();
        timeout(Duration::from_millis(100), proxy.server.shutdown()).await?;
        tokio::time::resume();
        UdpSocket::bind(peer).await?;
        Ok(())
    })
    .await?
}

#[tokio::test]
async fn global_xudp_ends_on_expiry_revocation_entrances_error_or_exit_pause() -> Result<()> {
    timeout(Duration::from_secs(70), async {
        let proxy = Proxy::start(Egress {
            allow_private: true,
            ..Default::default()
        })
        .await?;
        let other = Uuid::new_v4();
        let access = access_for(proxy.id, other);
        proxy.table.replace(access.clone())?;
        let origin = UdpSocket::bind("127.0.0.1:0").await?;
        for case in [
            "zero-id",
            "error",
            "revoke",
            "entrance",
            "active-entrance",
            "block",
            "expiry",
            "pause",
        ] {
            let mut forwarded = access.clone();
            forwarded.entries.push(abyss_proxy::Entry {
                via: "forward".into(),
                sources: vec!["127.0.0.2".parse()?],
                ..Default::default()
            });
            if case == "active-entrance" {
                proxy.table.replace(forwarded.clone())?;
            }
            let mut tunnel = proxy.open(None).await?;
            let peer = send_global(&mut tunnel, &origin, if case == "zero-id" { 0 } else { 5 }).await?;
            if case == "error" {
                tunnel.send.send_data(encode_end(5, true), false)?;
                // A response for another session confirms that the End was processed.
                send_global(&mut tunnel, &origin, 0).await?;
            }
            drop(tunnel);
            wait_offline(&proxy.table).await;
            if !matches!(case, "zero-id" | "active-entrance" | "error") {
                assert!(taken(peer).await, "{case}");
            }
            match case {
                "zero-id" | "active-entrance" | "error" => {}
                "revoke" => {
                    let mut revoked = access.clone();
                    revoked.users.remove(0);
                    proxy.table.replace(revoked)?;
                }
                "entrance" => proxy.table.replace(forwarded)?,
                "block" => {
                    let mut restricted = access.clone();
                    restricted.direct_blocked.insert("second".into());
                    proxy.table.replace(restricted)?;
                }
                "expiry" => {
                    tokio::time::pause();
                    tokio::time::advance(Duration::from_secs(61)).await;
                    tokio::time::resume();
                }
                "pause" => proxy.server.set_exit(false),
                _ => unreachable!(),
            }
            proxy.table.replace(access.clone())?;
            timeout(Duration::from_millis(500), async {
                while taken(peer).await {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .context(case)?;
        }
        proxy.server.shutdown().await;
        Ok(())
    })
    .await?
}

// Quinn's normal hybrid TLS 1.3 key share splits the ClientHello over
// two Initial datagrams. Capture just this loopback client's first flight.
async fn first_flight(host: &str) -> Result<Vec<Vec<u8>>> {
    let probe = UdpSocket::bind("127.0.0.1:0").await?;
    let (cert, _) = Hysteria::self_signed(host)?;
    let client = support::trusted_client(&cert)?;
    let _connecting = client.connect(probe.local_addr()?, host)?;
    let mut packets = Vec::new();
    for _ in 0..2 {
        let mut buf = vec![0; 4096];
        let n = probe.recv(&mut buf).await?;
        assert!(n >= 1200);
        buf.truncate(n);
        packets.push(buf);
    }
    Ok(packets)
}

#[tokio::test]
async fn quic_sni_denies_only_the_named_site_on_a_shared_address() -> Result<()> {
    timeout(Duration::from_secs(8), async {
        let policy = Egress {
            allow_private: true,
            sites: vec![Site {
                refuse: true,
                names: ["blocked.example".into()].into(),
                ..Default::default()
            }],
            ..Default::default()
        };
        let proxy = Proxy::start(policy).await?;
        let origin = UdpSocket::bind("127.0.0.1:0").await?;
        let port = origin.local_addr()?.port();
        let mut blocked = proxy.open(Some(port)).await?;
        let refused = first_flight("news.blocked.example").await?;
        for p in refused.iter().rev() {
            blocked.send_packet(p)?;
        }
        let mut buf = [0; 4096];
        assert!(
            timeout(Duration::from_millis(400), origin.recv(&mut buf))
                .await
                .is_err()
        );
        // Chromium retries with just part of its Initial. Losing the prior
        // decision would forward this as unknown UDP after the sniff timeout.
        blocked.send_packet(&refused[0])?;
        assert!(
            timeout(Duration::from_millis(400), origin.recv(&mut buf))
                .await
                .is_err(),
            "a retransmission of the refused connection reached the origin"
        );
        assert!(proxy.table.take_usage().is_empty());
        let mut allowed = proxy.open(Some(port)).await?;
        let packets = first_flight("allowed.example").await?;
        for p in &packets {
            allowed.send_packet(p)?;
        }
        for p in &packets {
            let n = origin.recv(&mut buf).await?;
            assert_eq!(&buf[..n], p);
        }
        let mut other = proxy.open(Some(port)).await?;
        other.send_packet(b"ordinary UDP")?;
        let n = origin.recv(&mut buf).await?;
        assert_eq!(&buf[..n], b"ordinary UDP");
        proxy.server.shutdown().await;
        Ok(())
    })
    .await?
}

#[tokio::test]
async fn multiplexed_streams_count_once_and_reconnect_when_their_path_moves() -> Result<()> {
    timeout(Duration::from_secs(5), async {
        let proxy = Proxy::start(Egress {
            allow_private: true,
            ..Default::default()
        })
        .await?;
        let origin = UdpSocket::bind("127.0.0.1:0").await?;
        let port = origin.local_addr()?.port();
        let mut first = proxy.open(Some(port)).await?;
        let mut second = proxy.open(Some(port)).await?;
        assert_eq!(proxy.table.connections()["device"], 1);
        for tunnel in [&mut first, &mut second] {
            tunnel.send_packet(b"alive")?;
            let mut buf = [0; 5];
            assert_eq!(origin.recv(&mut buf).await?, 5);
            assert_eq!(&buf, b"alive");
        }
        proxy.table.replace(Access {
            users: vec![User {
                id: "device".into(),
                uuid: proxy.id,
                password: None,
                expires_at: None,
            }],
            entries: vec![abyss_proxy::Entry {
                via: "forward".into(),
                sources: vec!["127.0.0.1".parse()?],
                ..Default::default()
            }],
            egress: Egress {
                allow_private: true,
                ..Default::default()
            },
            ..Default::default()
        })?;
        assert!(first.read(1).await.is_err());
        assert!(second.read(1).await.is_err());
        assert!(proxy.table.connections().is_empty());
        proxy.server.shutdown().await;
        assert_eq!(
            proxy.table.take_usage().values().next(),
            Some(&Traffic { up: 10, down: 0 })
        );
        Ok(())
    })
    .await?
}

#[tokio::test]
async fn torrent_policy_distinguishes_utp_syn_from_ordinary_udp() -> Result<()> {
    timeout(Duration::from_secs(5), async {
        let proxy = Proxy::start(Egress {
            allow_private: true,
            block_torrents: true,
            ..Default::default()
        })
        .await?;
        let origin = UdpSocket::bind("127.0.0.1:0").await?;
        let mut tunnel = proxy.open(Some(origin.local_addr()?.port())).await?;
        let mut syn = [0; 30];
        syn[0] = 0x41;
        tunnel.send_packet(&syn[..20])?;
        syn[1] = 2;
        syn[21] = 8;
        tunnel.send_packet(&syn)?;
        syn[21] = 7; // invalid extension
        tunnel.send_packet(&syn)?;
        let mut buf = [0; 64];
        let count = origin.recv(&mut buf).await?;
        assert_eq!(&buf[..count], &syn);
        syn[0] = 0x11;
        tunnel.send_packet(&syn[..20])?;
        let count = origin.recv(&mut buf).await?;
        assert_eq!(&buf[..count], &syn[..20]);
        // The reference filters the µTP handshake, without treating a
        // bencoded dictionary or a UDP tracker packet as a µTP session.
        let ordinary = [
            &b"d1:ai1ee"[..],
            &[0, 0, 4, 23, 39, 16, 25, 128, 0, 0, 0, 0, 1, 2, 3, 4],
        ];
        for data in ordinary {
            tunnel.send_packet(data)?;
        }
        tunnel.send_packet(b"last")?;
        let mut up = 50;
        for expected in ordinary.into_iter().chain([&b"last"[..]]) {
            let n = origin.recv(&mut buf).await?;
            assert_eq!(&buf[..n], expected);
            up += n as u64;
        }
        proxy.server.shutdown().await;
        assert!(proxy.table.connections().is_empty());
        assert_eq!(proxy.table.take_usage().values().next(), Some(&Traffic { up, down: 0 }));
        Ok(())
    })
    .await?
}

#[tokio::test]
async fn paused_exit_discards_uploads_queued_before_their_download() -> Result<()> {
    async fn upload(client: &h2::client::SendRequest<Bytes>, id: Uuid, port: u16, tag: u8) -> Result<()> {
        let mut tx = client.clone().ready().await?;
        let request = http::Request::post("https://test.example/test/session-id/0").body(())?;
        let (response, mut body) = tx.send_request(request, false)?;
        let mut data = BytesMut::new();
        data.put_u8(0);
        data.put_slice(id.as_bytes());
        data.put_slice(&[0, 2]);
        data.put_u16(port);
        data.put_slice(&[1, 127, 0, 0, 1, 0, 1, tag]);
        body.send_data(data.freeze(), true)?;
        assert_eq!(response.await?.status(), 200);
        Ok(())
    }

    timeout(Duration::from_secs(8), async {
        let proxy = Proxy::start(Egress {
            allow_private: true,
            ..Default::default()
        })
        .await?;
        let origin = UdpSocket::bind("127.0.0.1:0").await?;
        let port = origin.local_addr()?.port();
        upload(&proxy.client, proxy.id, port, 1).await?;
        proxy.server.set_exit(false);
        proxy.server.set_exit(true);

        let client = Proxy::connect(&proxy.server, &proxy.tls).await?;
        let mut tx = client.clone().ready().await?;
        let request = http::Request::get("https://test.example/test/session-id").body(())?;
        let (response, _) = tx.send_request(request, true)?;
        let mut response = response.await?.into_body();
        assert!(timeout(Duration::from_millis(100), response.data()).await.is_err());
        assert!(proxy.table.connections().is_empty());
        upload(&client, proxy.id, port, 2).await?;
        let mut packet = [0; 8];
        let n = origin.recv(&mut packet).await?;
        assert_eq!(&packet[..n], &[2]);
        proxy.server.shutdown().await;
        assert!(proxy.table.connections().is_empty());
        assert_eq!(
            proxy.table.take_usage().values().next(),
            Some(&Traffic { up: 1, down: 0 })
        );
        Ok(())
    })
    .await?
}

#[tokio::test]
async fn unclaimed_stream_upload_expires_without_another_request() -> Result<()> {
    let proxy = Proxy::start(Egress::default()).await?;
    let mut tx = proxy.client.clone().ready().await?;
    let request = http::Request::post("https://test.example/test/unpaired-upload").body(())?;
    let (response, mut upload) = tx.send_request(request, false)?;
    upload.send_data(Bytes::from_static(b"body"), true)?;
    let mut response = timeout(Duration::from_secs(2), response).await??.into_body();
    assert!(timeout(Duration::from_millis(60), response.data()).await.is_err());
    // Simulate the missing GET. The only other activity is the server's timer.
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(13)).await;
    tokio::time::resume();
    if let Some(frame) = timeout(Duration::from_secs(2), response.data()).await? {
        assert!(frame?.is_empty());
    }
    assert!(proxy.table.connections().is_empty());
    assert!(proxy.table.take_usage().is_empty());
    proxy.server.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn refused_device_closes_the_http2_connection_and_its_other_streams() -> Result<()> {
    timeout(Duration::from_secs(5), async {
        let egress = Egress {
            allow_private: true,
            ..Default::default()
        };
        let proxy = Proxy::start(egress.clone()).await?;
        let denied = Uuid::new_v4();
        let user = |id: &str, uuid| User {
            id: id.into(),
            uuid,
            password: None,
            expires_at: None,
        };
        proxy.table.replace(Access {
            users: vec![user("device", proxy.id), user("restricted", denied)],
            direct_blocked: ["restricted".to_owned()].into(),
            egress,
            ..Default::default()
        })?;
        let origin = UdpSocket::bind("127.0.0.1:0").await?;
        let port = origin.local_addr()?.port();
        let mut open = proxy.open(Some(port)).await?;
        open.send_packet(b"alive")?;
        assert_eq!(origin.recv(&mut [0; 8]).await?, 5);

        let mut tx = proxy.client.clone().ready().await?;
        let request = http::Request::post("https://test.example/test").body(())?;
        let (_response, mut body) = tx.send_request(request, false)?;
        let mut denied_header = BytesMut::new();
        denied_header.put_u8(0);
        denied_header.put_slice(denied.as_bytes());
        denied_header.put_slice(&[0, 3]);
        body.send_data(denied_header.freeze(), false)?;
        assert!(open.read(1).await.is_err());
        assert!(proxy.table.connections().is_empty());
        proxy.server.shutdown().await;
        assert_eq!(
            proxy.table.take_usage().values().next(),
            Some(&Traffic { up: 5, down: 0 })
        );
        Ok(())
    })
    .await?
}

#[tokio::test]
async fn shutdown_releases_unclaimed_uploads_before_waiting_for_the_last_worker() -> Result<()> {
    let proxy = Proxy::start(Egress::default()).await?;
    let mut tx = proxy.client.clone().ready().await?;
    let request = http::Request::post("https://test.example/test/pending-upload/0").body(())?;
    let (response, mut upload) = tx.send_request(request, false)?;
    upload.send_data(Bytes::from_static(b"body"), true)?;
    assert_eq!(timeout(Duration::from_secs(2), response).await??.status(), 200);
    // Draining a pending upload must not consume the 250ms grace period.
    tokio::time::pause();
    timeout(Duration::from_millis(100), proxy.server.shutdown()).await?;
    tokio::time::resume();
    assert!(proxy.table.connections().is_empty());
    assert!(proxy.table.take_usage().is_empty());
    Ok(())
}

/// Connect a packet-up session to a TCP origin on loopback.
async fn packet_up(proxy: &Proxy, port: u16) -> Result<h2::RecvStream> {
    let mut tx = proxy.client.clone().ready().await?;
    let request = http::Request::get("https://test.example/test/packet-up").body(())?;
    let (response, _) = tx.send_request(request, true)?;
    let mut down = response.await?.into_body();
    let mut header = BytesMut::new();
    header.put_u8(0);
    header.put_slice(proxy.id.as_bytes());
    header.put_slice(&[0, 1]);
    header.put_u16(port);
    header.put_slice(&[1, 127, 0, 0, 1]);
    let (response, mut body) = packet(proxy, 0).await?;
    body.send_data(header.freeze(), true)?;
    assert_eq!(response.await?.status(), 200);
    assert_eq!(down.data().await.context("missing VLESS ack")??.as_ref(), &[0, 0]);
    Ok(down)
}

async fn packet(proxy: &Proxy, seq: u64) -> Result<(h2::client::ResponseFuture, h2::SendStream<Bytes>)> {
    let mut tx = proxy.client.clone().ready().await?;
    let request = http::Request::post(format!("https://test.example/test/packet-up/{seq}")).body(())?;
    Ok(tx.send_request(request, false)?)
}

/// Let pending I/O settle before the clock jumps. Auto-advance would also
/// skip to the next timer on every socket wakeup.
async fn elapse(seconds: u64) {
    tokio::time::sleep(Duration::from_millis(30)).await;
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(seconds)).await;
    tokio::time::resume();
}

fn lab() -> Egress {
    Egress {
        allow_private: true,
        ..Default::default()
    }
}

#[tokio::test]
async fn packet_download_outlives_a_silent_uplink() -> Result<()> {
    timeout(Duration::from_secs(300), async {
        let proxy = Proxy::start(lab()).await?;
        let origin = TcpListener::bind("127.0.0.1:0").await?;
        let mut down = packet_up(&proxy, origin.local_addr()?.port()).await?;
        let (mut peer, _) = origin.accept().await?;
        for part in [b"first", b"later"] {
            peer.write_all(part).await?;
            assert_eq!(down.data().await.context("download cut")??.as_ref(), part);
            elapse(130).await;
        }
        proxy.server.shutdown().await;
        Ok(())
    })
    .await?
}

#[tokio::test]
async fn slow_packet_uploads_are_bounded_by_progress() -> Result<()> {
    timeout(Duration::from_secs(50), async {
        let proxy = Proxy::start(lab()).await?;
        let origin = TcpListener::bind("127.0.0.1:0").await?;
        let _down = packet_up(&proxy, origin.local_addr()?.port()).await?;
        let (mut peer, _) = origin.accept().await?;
        // A slow uplink takes longer than the 12 s stall limit in total.
        let (response, mut body) = packet(&proxy, 1).await?;
        for _ in 0..5 {
            body.send_data(Bytes::from_static(b"slow"), false)?;
            elapse(4).await;
        }
        body.send_data(Bytes::new(), true)?;
        assert_eq!(response.await?.status(), 200);
        let mut buf = [0; 20];
        peer.read_exact(&mut buf).await?;
        assert_eq!(&buf, b"slow".repeat(5).as_slice());
        // A body without any progress is still refused.
        let (response, mut body) = packet(&proxy, 2).await?;
        body.send_data(Bytes::from_static(b"stalled"), false)?;
        elapse(13).await;
        assert!(response.await.is_err());
        proxy.server.shutdown().await;
        Ok(())
    })
    .await?
}

#[tokio::test]
async fn packet_uploads_wait_for_a_slow_origin() -> Result<()> {
    timeout(Duration::from_secs(30), async {
        let proxy = Proxy::start(lab()).await?;
        let origin = tokio::net::TcpSocket::new_v4()?;
        origin.set_recv_buffer_size(65536)?;
        origin.bind("127.0.0.1:0".parse()?)?;
        let origin = origin.listen(1)?;
        let _down = packet_up(&proxy, origin.local_addr()?.port()).await?;
        let (mut peer, _) = origin.accept().await?;
        // Fill the socket buffers and the queue of eight in sequence order.
        let payload = Bytes::from(vec![7; 250_000]);
        let mut total = 0;
        let waiting = loop {
            total += 1;
            let (mut response, mut body) = packet(&proxy, total).await?;
            body.send_data(payload.clone(), true)?;
            match timeout(Duration::from_millis(300), &mut response).await {
                Ok(reply) => assert_eq!(reply?.status(), 200),
                Err(_) => break response,
            }
        };
        elapse(20).await;
        let mut received = vec![0; total as usize * payload.len()];
        peer.read_exact(&mut received).await?;
        assert_eq!(waiting.await?.status(), 200);
        proxy.server.shutdown().await;
        Ok(())
    })
    .await?
}

#[tokio::test]
async fn packets_without_a_download_do_not_wait_for_queue_space_forever() -> Result<()> {
    timeout(Duration::from_secs(30), async {
        let proxy = Proxy::start(lab()).await?;
        let mut replies = Vec::new();
        for seq in 0..9 {
            let (response, mut body) = packet(&proxy, seq).await?;
            body.send_data(Bytes::from_static(b"queued"), true)?;
            replies.push(response);
        }
        let mut last = replies.pop().unwrap();
        for response in replies {
            assert_eq!(response.await?.status(), 200);
        }
        assert!(timeout(Duration::from_millis(50), &mut last).await.is_err());
        elapse(13).await;
        assert!(last.await.is_err());
        proxy.server.shutdown().await;
        Ok(())
    })
    .await?
}

#[tokio::test]
async fn a_stalled_tunnel_leaves_window_for_others_on_its_connection() -> Result<()> {
    timeout(Duration::from_secs(8), async {
        let proxy = Proxy::start(lab()).await?;
        let origin = TcpListener::bind("127.0.0.1:0").await?;
        let mut tx = proxy.client.clone().ready().await?;
        let request = http::Request::post("https://test.example/test").body(())?;
        let (_response, mut stalled) = tx.send_request(request, false)?;
        let mut header = BytesMut::new();
        header.put_u8(0);
        header.put_slice(proxy.id.as_bytes());
        header.put_slice(&[0, 1]);
        header.put_u16(origin.local_addr()?.port());
        header.put_slice(&[1, 127, 0, 0, 1]);
        stalled.send_data(header.freeze(), false)?;
        let (_peer, _) = origin.accept().await?;
        // Fill every buffer on the way to an origin that never reads.
        loop {
            stalled.reserve_capacity(65536);
            let room = std::future::poll_fn(|cx| stalled.poll_capacity(cx));
            let Ok(room) = timeout(Duration::from_millis(300), room).await else {
                break;
            };
            let room = room.context("tunnel closed")??;
            stalled.send_data(vec![0; room].into(), false)?;
        }
        let udp = UdpSocket::bind("127.0.0.1:0").await?;
        let mut other = timeout(Duration::from_secs(2), proxy.open(Some(udp.local_addr()?.port()))).await??;
        other.send_packet(b"alive")?;
        assert_eq!(udp.recv(&mut [0; 8]).await?, 5);
        proxy.server.shutdown().await;
        Ok(())
    })
    .await?
}

// Linux assigns the entire loopback /8 without additional aliases.
#[cfg(target_os = "linux")]
mod roaming {
    use super::*;
    type Client = h2::client::SendRequest<Bytes>;

    async fn post(client: &Client, session: Uuid, seq: u64, data: Bytes) -> Result<()> {
        let mut tx = client.clone().ready().await?;
        let req = http::Request::post(format!("https://test.example/test/{session}/{seq}")).body(())?;
        let (response, mut body) = tx.send_request(req, false)?;
        body.send_data(data, true)?;
        assert_eq!(response.await?.status(), 200);
        Ok(())
    }

    async fn begin(client: &Client, session: Uuid, id: Uuid, port: u16) -> Result<h2::RecvStream> {
        let mut tx = client.clone().ready().await?;
        let req = http::Request::get(format!("https://test.example/test/{session}")).body(())?;
        let (response, _) = tx.send_request(req, true)?;
        let mut down = response.await?.into_body();
        let mut data = BytesMut::new();
        data.put_u8(0);
        data.put_slice(id.as_bytes());
        data.put_slice(&[0, 2]);
        data.put_u16(port);
        data.put_slice(&[1, 127, 0, 0, 1]);
        post(client, session, 0, data.freeze()).await?;
        assert_eq!(down.data().await.context("missing VLESS ack")??.as_ref(), &[0, 0]);
        Ok(down)
    }

    fn packet(tag: u8) -> Bytes {
        Bytes::from(vec![0, 1, tag])
    }

    async fn expect(origin: &UdpSocket, value: u8) -> Result<()> {
        let mut buf = [0; 16];
        let n = origin.recv(&mut buf).await?;
        assert_eq!(&buf[..n], &[value]);
        Ok(())
    }

    #[tokio::test]
    async fn only_an_independently_authenticated_direct_carrier_can_continue_a_split() -> Result<()> {
        timeout(Duration::from_secs(8), async {
            let proxy = Proxy::start(Egress {
                allow_private: true,
                ..Default::default()
            })
            .await?;
            let other = Uuid::new_v4();
            let mut access = access_for(proxy.id, other);
            access.entries.push(abyss_proxy::Entry {
                via: "forward".into(),
                sources: vec!["127.0.0.4".parse()?],
                ..Default::default()
            });
            proxy.table.replace(access.clone())?;
            let origin = UdpSocket::bind("127.0.0.1:0").await?;
            let port = origin.local_addr()?.port();
            let session = Uuid::new_v4();
            let _down = begin(&proxy.client, session, proxy.id, port).await?;
            let next = Proxy::connect_from(&proxy.server, &proxy.tls, "127.0.0.2:0").await?;
            let _proof = begin(&next, Uuid::new_v4(), proxy.id, port).await?;
            let wrong = Proxy::connect_from(&proxy.server, &proxy.tls, "127.0.0.3:0").await?;
            let _other = begin(&wrong, Uuid::new_v4(), other, port).await?;
            let forward = Proxy::connect_from(&proxy.server, &proxy.tls, "127.0.0.4:0").await?;
            let _forwarded = begin(&forward, Uuid::new_v4(), proxy.id, port).await?;
            let unknown = Proxy::connect_from(&proxy.server, &proxy.tls, "127.0.0.5:0").await?;
            for client in [&wrong, &forward, &unknown] {
                post(client, session, 1, packet(255)).await?;
            }
            assert!(
                timeout(Duration::from_millis(100), origin.recv(&mut [0; 8]))
                    .await
                    .is_err()
            );
            post(&next, session, 1, packet(1)).await?;
            expect(&origin, 1).await?;
            // Changing the new source into a Forwarder also disqualifies
            // any packet still waiting behind a gap in the sequence.
            post(&next, session, 3, packet(3)).await?;
            access.entries[0].sources.push("127.0.0.2".parse()?);
            proxy.table.replace(access)?;
            post(&proxy.client, session, 2, packet(2)).await?;
            let mut buf = [0; 16];
            while let Ok(Ok(n)) = timeout(Duration::from_millis(100), origin.recv(&mut buf)).await {
                assert_eq!(&buf[..n], &[2]);
            }
            proxy.server.shutdown().await;
            Ok(())
        })
        .await?
    }

    #[tokio::test]
    async fn uploads_from_two_known_devices_behind_one_nat_cannot_be_combined() -> Result<()> {
        timeout(Duration::from_secs(8), async {
            let proxy = Proxy::start(Egress {
                allow_private: true,
                ..Default::default()
            })
            .await?;
            let other = Uuid::new_v4();
            proxy.table.replace(access_for(proxy.id, other))?;
            let origin = UdpSocket::bind("127.0.0.1:0").await?;
            let port = origin.local_addr()?.port();
            let client = Proxy::connect(&proxy.server, &proxy.tls).await?;
            let _authenticated = begin(&client, Uuid::new_v4(), other, port).await?;

            let active = Uuid::new_v4();
            let _down = begin(&proxy.client, active, proxy.id, port).await?;
            assert!(post(&client, active, 1, packet(255)).await.is_err());
            post(&proxy.client, active, 1, packet(1)).await?;
            expect(&origin, 1).await?;

            // This time both POSTs reach the address before a GET has
            // established the device. They must be checked again on drain.
            let queued = Uuid::new_v4();
            post(&client, queued, 1, packet(255)).await?;
            let mut data = BytesMut::new();
            data.put_u8(0);
            data.put_slice(proxy.id.as_bytes());
            data.put_slice(&[0, 2]);
            data.put_u16(port);
            data.put_slice(&[1, 127, 0, 0, 1]);
            post(&proxy.client, queued, 0, data.freeze()).await?;
            let mut tx = proxy.client.clone().ready().await?;
            let req = http::Request::get(format!("https://test.example/test/{queued}")).body(())?;
            let (response, _) = tx.send_request(req, true)?;
            if let Ok(response) = response.await {
                let mut stream = response.into_body();
                while let Some(Ok(_)) = stream.data().await {}
            }
            assert!(
                timeout(Duration::from_millis(100), origin.recv(&mut [0; 8]))
                    .await
                    .is_err()
            );
            proxy.server.shutdown().await;
            assert_eq!(
                proxy.table.take_usage().values().next(),
                Some(&Traffic { up: 1, down: 0 })
            );
            Ok(())
        })
        .await?
    }

    #[tokio::test]
    async fn same_session_id_on_two_direct_addresses_never_merges_their_queues() -> Result<()> {
        timeout(Duration::from_secs(8), async {
            let proxy = Proxy::start(Egress {
                allow_private: true,
                ..Default::default()
            })
            .await?;
            let origin = UdpSocket::bind("127.0.0.1:0").await?;
            let origin2 = UdpSocket::bind("127.0.0.1:0").await?;
            let port = origin.local_addr()?.port();
            let session = Uuid::new_v4();
            let _down = begin(&proxy.client, session, proxy.id, port).await?;
            let next = Proxy::connect_from(&proxy.server, &proxy.tls, "127.0.0.2:0").await?;
            let _second = begin(&next, session, proxy.id, origin2.local_addr()?.port()).await?;
            let third = Proxy::connect_from(&proxy.server, &proxy.tls, "127.0.0.3:0").await?;
            let _proof = begin(&third, Uuid::new_v4(), proxy.id, port).await?;
            assert!(post(&third, session, 1, packet(255)).await.is_err());
            post(&proxy.client, session, 1, packet(1)).await?;
            post(&next, session, 1, packet(2)).await?;
            expect(&origin, 1).await?;
            expect(&origin2, 2).await?;
            proxy.server.shutdown().await;
            Ok(())
        })
        .await?
    }
}

#[tokio::test]
async fn global_xudp_caps_detached_sockets_and_never_extends_a_subscription() -> Result<()> {
    timeout(Duration::from_secs(50), async {
        let proxy = Proxy::start(Egress {
            allow_private: true,
            ..Default::default()
        })
        .await?;
        let mut access = access_for(proxy.id, Uuid::new_v4());
        let unix = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?;
        access.users[0].expires_at = Some(unix.as_secs() + 30);
        proxy.table.replace(access.clone())?;
        let origin = UdpSocket::bind("127.0.0.1:0").await?;
        let mut tunnel = proxy.open(None).await?;
        let mut peers = Vec::new();
        for id in 1..=17 {
            peers.push(send_global(&mut tunnel, &origin, id).await?);
            tunnel.send.send_data(encode_end(5, false), false)?;
        }
        drop(tunnel);
        wait_offline(&proxy.table).await;
        proxy.table.replace(access)?;
        UdpSocket::bind(peers.pop().unwrap()).await?;
        for &peer in &peers {
            assert!(taken(peer).await);
        }
        tokio::time::pause();
        tokio::time::advance(Duration::from_secs(35)).await;
        tokio::time::resume();
        for peer in peers {
            timeout(Duration::from_millis(500), async {
                while taken(peer).await {
                    tokio::task::yield_now().await;
                }
            })
            .await?;
        }
        proxy.server.shutdown().await;
        Ok(())
    })
    .await?
}
