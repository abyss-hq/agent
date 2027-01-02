//! Stock clients are external test peers. Only this test launches them.
#[path = "support/tls.rs"]
mod tls;

use abyss_node::{
    forwarder::{ForwardConfig, Forwarder, Protocol},
    hello,
};
use abyss_proxy::*;
use anyhow::{Context, Result, ensure};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use serde_json::json;
use std::{env, net::SocketAddr, path::PathBuf, process::Stdio, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    process::{Child, Command},
    task::JoinSet,
    time::{sleep, timeout},
};
use uuid::Uuid;

async fn socks(addr: SocketAddr, cmd: u8, port: u16) -> Result<(TcpStream, u16)> {
    let mut conn = timeout(Duration::from_secs(3), async {
        loop {
            match TcpStream::connect(addr).await {
                Ok(sock) => break sock,
                Err(_) => sleep(Duration::from_millis(30)).await,
            }
        }
    })
    .await
    .context("client did not start")?;
    conn.write_all(&[5, 1, 0]).await?;
    ensure!(conn.read_u16().await? == 0x500, "SOCKS auth");
    conn.write_all(&[5, cmd, 0, 1, 127, 0, 0, 1]).await?;
    conn.write_u16(port).await?;
    let mut head = [0; 8];
    conn.read_exact(&mut head).await?;
    ensure!(head[..4] == [5, 0, 0, 1], "SOCKS request rejected");
    let port = conn.read_u16().await?;
    Ok((conn, port))
}

struct Stock {
    bin: PathBuf,
    sing_box: bool,
    /// Older than the ones in use now.
    old: bool,
    fingerprint: &'static str,
}

impl Stock {
    fn current() -> Result<Vec<Self>> {
        let mut clients = vec![Self::xray()?];
        if let Some(bin) = env::var_os("ABYSS_STOCK_SINGBOX") {
            clients.push(Self {
                bin: bin.into(),
                sing_box: true,
                old: false,
                fingerprint: "chrome",
            });
        }
        Ok(clients)
    }

    fn xray() -> Result<Self> {
        Ok(Self {
            bin: env::var("ABYSS_STOCK_XRAY")?.into(),
            sing_box: false,
            old: false,
            fingerprint: "chrome",
        })
    }

    async fn start(&self, cfg: &serde_json::Value) -> Result<Child> {
        ensure!(
            self.bin.is_absolute() && self.bin.is_file(),
            "missing absolute stock client path"
        );
        eprintln!("checking {:?} ({})", self.bin.file_name().unwrap(), self.fingerprint);
        let input = if self.sing_box { "stdin" } else { "stdin:" };
        let mut child = Command::new(&self.bin)
            .args(["run", "-c", input])
            .kill_on_drop(true)
            .stdin(Stdio::piped())
            .spawn()?;
        child.stdin.take().unwrap().write_all(&serde_json::to_vec(cfg)?).await?;
        Ok(child)
    }
}

async fn check(transport: serde_json::Value, flow: &str, listener: Listener, user: Uuid, forward: bool) -> Result<()> {
    check_client(&Stock::xray()?, transport, flow, listener, user, forward).await
}

async fn check_client(
    client: &Stock,
    transport: serde_json::Value,
    flow: &str,
    listener: Listener,
    user: Uuid,
    forward: bool,
) -> Result<()> {
    let accounts = listener.accounts.clone();
    let public = listener.reality.as_ref().map(|r| public_key(r.private));
    let server = listener.bind("127.0.0.1:0".parse()?).await?;
    let mut fronts = JoinSet::new();
    let forwarder = if forward {
        let mut cfg = ForwardConfig::new(
            Protocol::Tcp,
            "127.0.0.1:0".parse()?,
            "127.0.0.1",
            server.local_addr().port(),
        );
        cfg.allow_private = true;
        Some(Forwarder::start(cfg).await?)
    } else {
        None
    };
    let mut entrance = forwarder
        .as_ref()
        .map_or_else(|| server.local_addr(), Forwarder::local_addr);
    // Without REALITY there is an HTTPS server in front.
    let (sing_tls, xray_tls) = if let Some(public) = public {
        (
            json!({"enabled":true,"server_name":"test.example",
                "utls":{"enabled":true,"fingerprint":client.fingerprint},
                "reality":{"enabled":true,"public_key":public,"short_id":"1234"}}),
            json!({"serverName":"test.example","fingerprint":client.fingerprint,"publicKey":public,"shortId":"1234"}),
        )
    } else {
        let (addr, cert) = tls::front(entrance, &mut fronts).await?;
        entrance = addr;
        let (sha256, spki) = Hysteria::fingerprints(cert.pem().as_bytes())?;
        let pin = STANDARD.encode(hex::decode(spki)?);
        (
            json!({"enabled":true,"server_name":tls::NAME,"certificate_public_key_sha256":[pin]}),
            json!({"serverName":tls::NAME,"fingerprint":client.fingerprint,"pinnedPeerCertSha256":sha256}),
        )
    };
    let source = if forward { "127.0.0.2" } else { "127.0.0.1" };
    let socks_addr = TcpListener::bind("127.0.0.1:0").await?.local_addr()?;
    let cfg = if client.sing_box {
        let mut cfg = json!({
            "log":{"level":"warn"},
            "inbounds":[{"type":"mixed","listen":"127.0.0.1","listen_port":socks_addr.port()}],
            "outbounds":[{"type":"vless","server":"127.0.0.1","server_port":entrance.port(),
                "uuid":user.to_string(),"flow":flow,"inet4_bind_address":source,"tls":sing_tls}]
        });
        if transport["network"] == "grpc" {
            cfg["outbounds"][0]["transport"] =
                json!({"type":"grpc","service_name":transport["grpcSettings"]["serviceName"]});
        }
        if transport["network"] == "ws" {
            cfg["outbounds"][0]["transport"] = json!({"type":"ws","path":transport["wsSettings"]["path"]});
        }
        cfg
    } else {
        let mut stream = transport;
        let kind = if fronts.is_empty() { "reality" } else { "tls" };
        stream["security"] = json!(kind);
        stream[format!("{kind}Settings")] = xray_tls;
        // Xray 26.12.22 refuses `vnext`, and an old one knows nothing else.
        let mut settings = json!({"address":"127.0.0.1","port":entrance.port(),
            "id":user.to_string(),"encryption":"none","flow":flow});
        if client.old {
            settings = json!({"vnext":[{"address":"127.0.0.1","port":entrance.port(),
                "users":[{"id":user.to_string(),"encryption":"none","flow":flow}]}]});
        }
        json!({"log":{"loglevel":"warning","access":"none"},
            "inbounds":[{"listen":"127.0.0.1","port":socks_addr.port(),"protocol":"socks","settings":{"udp":true}}],
            "outbounds":[{"protocol":"vless","sendThrough":source,
                "settings":settings,
                "streamSettings":stream}]
        })
    };
    let mut child = client.start(&cfg).await?;
    let origin = TcpListener::bind("127.0.0.1:0").await?;
    let (mut conn, _) = socks(socks_addr, 1, origin.local_addr()?.port()).await?;
    // Cross both HTTP/2 flow-control windows and several XHTTP uploads.
    // Read concurrently so the test cannot deadlock on TCP buffers.
    let payload = (0..3 << 20).map(|i| (i % 251) as u8).collect::<Vec<_>>();
    let mut mirror = vec![0; payload.len()];
    let (_, mut upstream) = tokio::try_join!(conn.write_all(&payload), async {
        let (mut peer, _) = origin.accept().await?;
        peer.read_exact(&mut mirror).await?;
        Ok::<_, std::io::Error>(peer)
    })?;
    assert_eq!(mirror, payload);
    mirror.fill(0);
    tokio::try_join!(upstream.write_all(&payload), conn.read_exact(&mut mirror))?;
    assert_eq!(mirror, payload);
    eprintln!("TCP roundtrip ok");
    let udp = UdpSocket::bind("127.0.0.1:0").await?;
    let peer = UdpSocket::bind("127.0.0.1:0").await?;
    let (_association, port) = socks(socks_addr, 3, peer.local_addr()?.port()).await?;
    let mut frame = vec![0, 0, 0, 1, 127, 0, 0, 1];
    frame.extend_from_slice(&udp.local_addr()?.port().to_be_bytes());
    frame.extend_from_slice(b"datagram");
    peer.send_to(&frame, ("127.0.0.1", port)).await?;
    let mut packet = [0; 128];
    let (n, source) = udp.recv_from(&mut packet).await?;
    assert_eq!(&packet[..n], b"datagram");
    udp.send_to(b"response", source).await?;
    let n = peer.recv(&mut packet).await?;
    assert_eq!(&packet[10..n], b"response");
    eprintln!("UDP roundtrip ok");
    let total = accounts.take_usage();
    assert_eq!(total.len(), 1);
    let bytes = payload.len() as u64 + 8;
    let route = Route {
        device: "first".into(),
        via: if forward { "entry".into() } else { String::new() },
    };
    assert_eq!(total[&route], Traffic { up: bytes, down: bytes });
    if let Some(forwarder) = &forwarder {
        assert!(forwarder.online() > 0);
        let wire = forwarder.take_usage();
        assert!(wire.up > bytes && wire.down > bytes);
    }
    accounts.replace(Access::default())?;
    assert!(matches!(upstream.read(&mut packet).await, Ok(0) | Err(_)));
    child.kill().await?;
    if let Some(forwarder) = forwarder {
        forwarder.shutdown().await?;
    }
    server.shutdown().await;
    Ok(())
}

fn config(forward: bool) -> Result<(Listener, Uuid)> {
    let id = Uuid::new_v4();
    let reality = Reality {
        private: new_key(),
        short_ids: vec!["1234".into()],
        names: vec!["test.example".into()],
        target: "127.0.0.1:1".into(),
        max_time_diff_sec: 120,
    };
    let accounts = Accounts::new(Access {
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
        entries: if forward {
            vec![Entry {
                via: "entry".into(),
                sources: vec!["127.0.0.1".parse()?],
                ..Default::default()
            }]
        } else {
            vec![]
        },
        direct_blocked: if forward {
            ["first".to_owned()].into()
        } else {
            Default::default()
        },
    })?;
    Ok((Listener::new(reality, accounts), id))
}

#[tokio::test]
#[ignore = "requires ABYSS_STOCK_XRAY"]
async fn vision() -> Result<()> {
    let mut clients = Stock::current()?;
    for fingerprint in ["ios", "edge", "qq", "random"] {
        clients.push(Stock {
            fingerprint,
            ..Stock::xray()?
        });
    }
    if let Some(old) = env::var_os("ABYSS_STOCK_OLD") {
        for bin in env::split_paths(&old) {
            let sing_box = bin
                .file_name()
                .is_some_and(|n| n.to_string_lossy().contains("sing-box"));
            clients.push(Stock {
                bin,
                sing_box,
                old: true,
                fingerprint: "chrome",
            });
        }
    }
    for client in clients {
        let (listener, id) = config(false)?;
        timeout(
            Duration::from_secs(12),
            check_client(
                &client,
                json!({"network":"tcp"}),
                "xtls-rprx-vision",
                listener,
                id,
                false,
            ),
        )
        .await??;
    }
    Ok(())
}

/// Forwarding paths share a port by the name in a ClientHello. It has to be
/// readable whatever browser an app imitates.
#[tokio::test]
#[ignore = "requires ABYSS_STOCK_XRAY"]
async fn the_name_is_readable_with_every_fingerprint() -> Result<()> {
    let server = TcpListener::bind("127.0.0.1:0").await?;
    let port = server.local_addr()?.port();
    let (mut inbounds, mut outbounds, mut rules, mut clients) = (vec![], vec![], vec![], vec![]);
    for fingerprint in ["chrome", "firefox", "safari", "ios", "edge", "qq", "random"] {
        let addr = TcpListener::bind("127.0.0.1:0").await?.local_addr()?;
        let name = format!("{fingerprint}.example");
        inbounds.push(json!({"tag":fingerprint,"listen":"127.0.0.1","port":addr.port(),"protocol":"socks"}));
        outbounds.push(json!({"tag":name,"protocol":"vless",
            "settings":{"address":"127.0.0.1","port":port,
                "id":Uuid::new_v4().to_string(),"encryption":"none","flow":"xtls-rprx-vision"},
            "streamSettings":{"network":"tcp","security":"reality","realitySettings":{
                "serverName":name,"fingerprint":fingerprint,"publicKey":public_key(new_key()),"shortId":"1234"}}}));
        rules.push(json!({"inboundTag":[fingerprint],"outboundTag":name}));
        clients.push((addr, name));
    }
    let config = json!({"log":{"loglevel":"warning","access":"none"},
        "inbounds":inbounds,"outbounds":outbounds,"routing":{"rules":rules}});
    let mut child = Stock::xray()?.start(&config).await?;
    // Xray dials again when a connection is closed.
    let mut open = vec![];
    for (addr, name) in clients {
        let app = socks(addr, 1, 1).await?;
        let (conn, _) = timeout(Duration::from_secs(3), server.accept()).await??;
        let seen = hello::peek(&conn, |hello| hello.server_name().map(str::to_owned)).await;
        assert_eq!(seen.flatten(), Some(name));
        open.push((app, conn));
    }
    child.kill().await?;
    Ok(())
}

#[tokio::test]
#[ignore = "requires ABYSS_STOCK_XRAY"]
async fn grpc() -> Result<()> {
    for client in Stock::current()? {
        let (mut listener, id) = config(false)?;
        listener.transport = Transport::Grpc {
            service: "example.Feed".into(),
        };
        timeout(
            Duration::from_secs(12),
            check_client(
                &client,
                json!({"network":"grpc","grpcSettings":{"serviceName":"example.Feed"}}),
                "",
                listener,
                id,
                false,
            ),
        )
        .await??;
    }
    Ok(())
}

#[tokio::test]
#[ignore = "requires ABYSS_STOCK_XRAY"]
async fn websocket() -> Result<()> {
    for client in Stock::current()? {
        let (listener, id) = config(false)?;
        let listener = Listener::websocket("/feed".into(), listener.accounts);
        let settings = json!({"network":"ws","wsSettings":{"path":"/feed"}});
        let run = check_client(&client, settings, "", listener, id, false);
        timeout(Duration::from_secs(12), run).await??;
    }
    Ok(())
}

#[tokio::test]
#[ignore = "requires ABYSS_STOCK_XRAY"]
async fn xhttp() -> Result<()> {
    for (server_mode, mode) in [
        ("stream-one", "stream-one"),
        ("stream-up", "stream-up"),
        ("packet-up", "packet-up"),
        ("auto", "auto"),
        ("auto", "stream-one"),
        ("auto", "stream-up"),
        ("auto", "packet-up"),
        ("stream-one", "auto"),
    ] {
        let (mut listener, id) = config(false)?;
        listener.transport = Transport::Xhttp {
            path: "/api".into(),
            mode: server_mode.into(),
        };
        eprintln!("checking server {server_mode}, client {mode}");
        timeout(
            Duration::from_secs(12),
            check(
                json!({"network":"xhttp","xhttpSettings":{"path":"/api","mode":mode}}),
                "",
                listener,
                id,
                false,
            ),
        )
        .await??;
    }
    Ok(())
}

/// Every profile at the port of Vision, with the path of XHTTP above all others.
#[tokio::test]
#[ignore = "requires ABYSS_STOCK_XRAY"]
async fn profiles_share_the_port_of_vision() -> Result<()> {
    let xhttp = |mode| json!({"network":"xhttp","xhttpSettings":{"path":"/","mode":mode}});
    let grpc = |multi| json!({"network":"grpc","grpcSettings":{"serviceName":"example.Feed","multiMode":multi}});
    for client in Stock::current()? {
        let mut cases = vec![(json!({"network":"tcp"}), "xtls-rprx-vision"), (grpc(false), "")];
        if !client.sing_box {
            cases.push((grpc(true), ""));
            cases.extend(["auto", "stream-one", "stream-up", "packet-up"].map(|mode| (xhttp(mode), "")));
        }
        for (transport, flow) in cases {
            let (mut listener, id) = config(false)?;
            listener.profiles = vec![
                Transport::Xhttp {
                    path: "/".into(),
                    mode: "auto".into(),
                },
                Transport::Grpc {
                    service: "example.Feed".into(),
                },
            ];
            eprintln!("checking {transport} next to the others");
            let run = check_client(&client, transport, flow, listener, id, false);
            timeout(Duration::from_secs(12), run).await??;
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
#[tokio::test]
#[ignore = "requires ABYSS_STOCK_XRAY and multiple 127/8 addresses"]
async fn grpc_multi_and_split_xhttp_through_a_tcp_forwarder() -> Result<()> {
    for (transport, settings) in [
        (
            Transport::Grpc {
                service: "test.Feed".into(),
            },
            json!({"network":"grpc","grpcSettings":{"serviceName":"test.Feed","multiMode":true}}),
        ),
        (
            Transport::Xhttp {
                path: "/a/b".into(),
                mode: "auto".into(),
            },
            json!({"network":"xhttp","xhttpSettings":{"path":"/a/b","mode":"packet-up"}}),
        ),
    ] {
        let (mut listener, id) = config(true)?;
        listener.transport = transport;
        timeout(Duration::from_secs(15), check(settings, "", listener, id, true)).await??;
    }
    Ok(())
}

async fn check_hysteria(forwarded: bool, client: Stock) -> Result<()> {
    let mut access = Access {
        users: vec![User {
            id: "device".into(),
            uuid: Uuid::new_v4(),
            password: Some("example-password".into()),
            expires_at: None,
        }],
        egress: Egress {
            allow_private: true,
            ..Default::default()
        },
        entries: vec![Entry {
            via: "first".into(),
            sources: vec!["127.0.0.1".parse()?],
            ..Default::default()
        }],
        ..Default::default()
    };
    if forwarded {
        access.direct_blocked.insert("device".into());
    }
    let accounts = Accounts::new(access.clone())?;
    let (cert, key) = Hysteria::self_signed("test.example")?;
    let (fingerprint, spki) = Hysteria::fingerprints(&cert)?;
    let server = Hysteria::bind("127.0.0.1:0".parse()?, accounts.clone(), cert, key).await?;
    let forwarder = if forwarded {
        let mut cfg = ForwardConfig::new(
            Protocol::Udp,
            "127.0.0.1:0".parse()?,
            "127.0.0.1",
            server.local_addr().port(),
        );
        cfg.allow_private = true;
        Some(Forwarder::start(cfg).await?)
    } else {
        None
    };
    let entrance = forwarder
        .as_ref()
        .map_or_else(|| server.local_addr(), Forwarder::local_addr);
    let source = if forwarded { "127.0.0.2" } else { "127.0.0.1" };
    let socks_addr = TcpListener::bind("127.0.0.1:0").await?.local_addr()?;
    let cfg = if client.sing_box {
        let pin = STANDARD.encode(hex::decode(spki)?);
        json!({
            "log":{"level":"warn"},
            "inbounds":[{"type":"mixed","listen":"127.0.0.1","listen_port":socks_addr.port()}],
            "outbounds":[{"type":"hysteria2","server":"127.0.0.1","server_port":entrance.port(),
                "password":"example-password","inet4_bind_address":source,
                "tls":{"enabled":true,"server_name":"other.example","certificate_public_key_sha256":[pin]}}]
        })
    } else {
        json!({
            "log":{"loglevel":"warning","access":"none"},
            "inbounds":[{"listen":"127.0.0.1","port":socks_addr.port(),"protocol":"socks","settings":{"udp":true}}],
            "outbounds":[{"protocol":"hysteria","sendThrough":source,
                "settings":{"version":2,"address":"127.0.0.1","port":entrance.port()},
                "streamSettings":{"network":"hysteria","security":"tls",
                "hysteriaSettings":{"version":2,"auth":"example-password"},
                "tlsSettings":{"alpn":["h3"],"serverName":"other.example","disableSystemRoot":true,
                    "pinnedPeerCertSha256":fingerprint}}}]
        })
    };
    let mut child = client.start(&cfg).await?;

    let origin = TcpListener::bind("127.0.0.1:0").await?;
    let (mut client, _) = socks(socks_addr, 1, origin.local_addr()?.port()).await?;
    let payload = vec![0x71; 180_000];
    client.write_all(&payload).await?;
    let (mut upstream, _) = timeout(Duration::from_secs(5), origin.accept())
        .await
        .context("HY2 TCP connection")??;
    let mut echo = vec![0; payload.len()];
    upstream.read_exact(&mut echo).await?;
    assert_eq!(echo, payload);
    upstream.write_all(&echo).await?;
    echo.fill(0);
    client.read_exact(&mut echo).await?;
    assert_eq!(echo, payload);
    assert_eq!(accounts.online(), 1);

    let origin = UdpSocket::bind("127.0.0.1:0").await?;
    let local = UdpSocket::bind("127.0.0.1:0").await?;
    let (_association, port) = socks(socks_addr, 3, local.local_addr()?.port()).await?;
    let mut udp_count = 0;
    for size in [35, 1550] {
        let data = vec![0x5b; size];
        let mut frame = vec![0, 0, 0, 1, 127, 0, 0, 1];
        frame.extend_from_slice(&origin.local_addr()?.port().to_be_bytes());
        frame.extend_from_slice(&data);
        local.send_to(&frame, ("127.0.0.1", port)).await?;
        let mut packet = [0; 4096];
        let (n, from) = timeout(Duration::from_secs(3), origin.recv_from(&mut packet))
            .await
            .context("HY2 UDP request")??;
        assert_eq!(&packet[..n], data.as_slice());
        origin.send_to(&data, from).await?;
        let n = timeout(Duration::from_secs(3), local.recv(&mut packet))
            .await
            .context("HY2 UDP response")??;
        assert_eq!(&packet[10..n], data.as_slice());
        udp_count += size;
    }
    let bytes = (udp_count + payload.len()) as u64;
    let usage = accounts.take_usage();
    assert_eq!(usage.len(), 1);
    let route = Route {
        device: "device".into(),
        via: "first".into(),
    };
    assert_eq!(usage[&route], Traffic { up: bytes, down: bytes });
    if let Some(forwarder) = &forwarder {
        assert_eq!(forwarder.online(), 1);
        // The Forwarder sees the QUIC transport bytes. The exit only
        // charges the application payload to the selected entrance.
        let wire = forwarder.take_usage();
        assert!(wire.up > bytes && wire.down > bytes);
    }
    // The password remains valid, but this source is no longer the same
    // entrance. Continuing would charge the former entrance for new traffic.
    access.entries.clear();
    accounts.replace(access)?;
    assert!(accounts.connections().is_empty());
    assert!(matches!(upstream.read(&mut echo).await, Ok(0) | Err(_)));
    child.kill().await?;
    if let Some(forwarder) = forwarder {
        forwarder.shutdown().await?;
    }
    server.shutdown().await;
    Ok(())
}

#[tokio::test]
#[ignore = "requires ABYSS_STOCK_XRAY"]
async fn stock_hysteria_2() -> Result<()> {
    for client in Stock::current()? {
        timeout(Duration::from_secs(20), check_hysteria(false, client)).await??;
    }
    Ok(())
}

#[cfg(target_os = "linux")]
#[tokio::test]
#[ignore = "requires ABYSS_STOCK_XRAY and multiple 127/8 addresses"]
async fn stock_hysteria_2_through_udp_forwarder() -> Result<()> {
    for client in Stock::current()? {
        timeout(Duration::from_secs(20), check_hysteria(true, client)).await??;
    }
    Ok(())
}
