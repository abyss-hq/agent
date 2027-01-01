use abyss_core::StateDir;
use abyss_panel::{Client, Credentials};
use abyss_protocol::Snapshot;
use abyss_proxy::Hysteria;
use abyssd::{
    control::Runtime,
    manager::{Manager, Options},
};
use anyhow::{Result, ensure};
use sha2::{Digest, Sha256};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, UdpSocket},
    time::{Duration, timeout},
};

const LOCAL: &str = "127.0.0.1:0";
const DIRECTORY: &str = "https://127.0.0.1:1/directory";
const HOST: &str = "two.example.org";
const EDGE: &[u8] = include_bytes!("../../../protocol/v1/testdata/config.edge.json");

fn cache(name: &str) -> String {
    format!("acme-{:x}", Sha256::digest(format!("{DIRECTORY}\n{name}")))
}

fn enrolled(state: &StateDir, port: u16, url: &str) -> Result<Manager> {
    enrolled_at(state, port, url, "127.0.0.1")
}

fn enrolled_at(state: &StateDir, port: u16, url: &str, listen: &str) -> Result<Manager> {
    let mut credentials: serde_json::Value = serde_json::from_slice(include_bytes!(
        "../../../protocol/v1/testdata/enroll-response.machine.json"
    ))?;
    credentials["url"] = url.into();
    credentials["token_sha256"] = "0".repeat(64).into();
    state.write("credentials.json", &serde_json::to_vec(&credentials)?)?;
    let options = Options {
        listen: listen.parse()?,
        edge_port: port,
        lab_private: true,
        monitor: false,
        acme_directory: Some(DIRECTORY.into()),
        status: Default::default(),
    };
    Manager::new(state.clone(), options, Some(Client::new(url)?))
}

#[tokio::test]
async fn disabled_edge_retains_its_keys_but_removing_the_role_also_cleans_after_restart() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let path = tmp.path().join("node");
    let state = StateDir::open(&path)?;
    let port = TcpListener::bind(LOCAL).await?.local_addr()?.port();
    let mut manager = enrolled(&state, port, "http://127.0.0.1:1")?;
    let mut edge = Snapshot::decode(EDGE)?;
    let node = edge.node.as_mut().unwrap();
    node.status = "disabled".into();
    let mut other = Snapshot::decode(include_bytes!("../../../protocol/v1/testdata/config.active.json"))?;
    other.node.as_mut().unwrap().id = node.id.clone();
    other.node.as_mut().unwrap().status = "disabled".into();
    let kept = ["tls.key", "tls.pem", "link.key", "acme-manual", "certificate.json"];
    for file in kept {
        state.write(file, b"keep")?;
    }
    for offline in [false, true] {
        state.write(&cache(""), b"account")?;
        state.write(&cache(HOST), b"certificate")?;
        manager.apply(&edge).await?;
        assert!(state.read(&cache(HOST))?.is_some());
        assert!(manager.collect().edge.is_empty());
        if offline {
            manager.shutdown().await;
            manager = enrolled(&state, port, "http://127.0.0.1:1")?;
        }
        manager.apply(&other).await?;
        assert!(state.read(&cache(""))?.is_none());
        assert!(state.read(&cache(HOST))?.is_none());
        for file in kept {
            assert_eq!(state.read(file)?.unwrap(), b"keep");
        }
    }
    manager.shutdown().await;
    Ok(())
}

async fn link(panel: &TcpListener, http: &reqwest::Client, url: &str, bearer: &str) -> Result<()> {
    let server = async {
        let (mut socket, _) = panel.accept().await?;
        let mut bytes = vec![];
        while !bytes.ends_with(b"\r\n\r\n") {
            bytes.push(socket.read_u8().await?);
            ensure!(bytes.len() < 16384);
        }
        let header = String::from_utf8(bytes)?;
        assert!(header.starts_with("POST /api/node/v1/links HTTP/1.1"));
        let mut length = 0;
        let mut authorized = false;
        for (key, value) in header.lines().filter_map(|s| s.split_once(": ")) {
            if key.eq_ignore_ascii_case("authorization") {
                authorized = value == format!("Bearer {bearer}");
            }
            if key.eq_ignore_ascii_case("content-length") {
                length = value.parse()?;
            }
        }
        assert!(authorized);
        let mut body = vec![0; length];
        socket.read_exact(&mut body).await?;
        assert_eq!(abyss_protocol::LinkRequest::decode(&body)?.host, HOST);
        let response = r#"{"status":200,"headers":[],"body":"ok"}"#;
        let packet = format!(
            "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{response}",
            response.len()
        );
        socket.write_all(packet.as_bytes()).await?;
        Ok::<_, anyhow::Error>(())
    };
    let visit = async {
        let result = http.get(url).send().await?;
        assert_eq!(result.status(), 200);
        assert_eq!(result.text().await?, "ok");
        Ok::<_, anyhow::Error>(())
    };
    timeout(Duration::from_secs(5), async { tokio::try_join!(server, visit) }).await??;
    Ok(())
}

#[tokio::test]
#[cfg(target_os = "linux")]
#[ignore = "requires unshare -n with only lo up, serves a lab-private wildcard TCP listener"]
async fn wildcard_edge_and_forwarder_share_both_families() -> Result<()> {
    assert_ne!(
        std::fs::read_link("/proc/self/ns/net")?,
        std::fs::read_link("/proc/1/ns/net")?
    );
    let tmp = tempfile::tempdir()?;
    let state = StateDir::open(tmp.path().join("node"))?;
    let panel = TcpListener::bind(LOCAL).await?;
    let target = TcpListener::bind(LOCAL).await?;
    let port = TcpListener::bind(LOCAL).await?.local_addr()?.port();
    let mut manager = enrolled_at(&state, port, &format!("http://{}", panel.local_addr()?), "0.0.0.0")?;
    let mut config = Snapshot::decode(EDGE)?;
    let node = config.node.as_mut().unwrap();
    node.edge.as_mut().unwrap().hosts = vec![HOST.into()];
    node.role.clear();
    node.roles = vec!["edge".into(), "forwarder".into()];
    node.forward = Snapshot::decode(include_bytes!("../../../protocol/v1/testdata/config.forwarder.json"))?
        .node
        .unwrap()
        .forward;
    let forward = node.forward.as_mut().unwrap().as_mut().unwrap();
    forward.port = port;
    forward.upstream.address = "127.0.0.1".into();
    forward.upstream.port = target.local_addr()?.port();
    let (chain, key) = Hysteria::self_signed(HOST)?;
    state.write(&cache(HOST), &[&chain[..], &key[..]].concat())?;
    manager.apply(&config).await?;
    let bearer = Credentials::load(&state)?.bearer;
    let url = format!("https://{HOST}:{port}/s/example");
    for ip in ["127.0.0.1", "::1"] {
        let address = std::net::SocketAddr::new(ip.parse()?, port);
        let http = reqwest::Client::builder()
            .no_proxy()
            .add_root_certificate(reqwest::Certificate::from_pem(&chain)?)
            .resolve(HOST, address)
            .timeout(Duration::from_secs(3))
            .build()?;
        link(&panel, &http, &url, &bearer).await?;
        let mut client = tokio::net::TcpStream::connect(address).await?;
        client.write_all(b"hello").await?;
        let (mut upstream, _) = timeout(Duration::from_secs(3), target.accept()).await??;
        let mut data = [0; 5];
        timeout(Duration::from_secs(3), upstream.read_exact(&mut data)).await??;
        assert_eq!(&data, b"hello");
    }
    assert_eq!(manager.collect().traffic.up, 10);
    manager.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn edge_survives_unreadable_exit_keys_but_stops_when_identity_is_lost() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let state = StateDir::open(tmp.path().join("node"))?;
    let panel = TcpListener::bind(LOCAL).await?;
    let port = TcpListener::bind(LOCAL).await?.local_addr()?.port();
    let mut manager = enrolled(&state, port, &format!("http://{}", panel.local_addr()?))?;
    let mut snapshot = Snapshot::decode(EDGE)?;
    let node = snapshot.node.as_mut().unwrap();
    node.edge.as_mut().unwrap().hosts = vec![HOST.into()];
    node.role.clear();
    node.roles = vec!["edge".into(), "exit_node".into()];
    let exit = Snapshot::decode(include_bytes!("../../../protocol/v1/testdata/config.active.json"))?;
    node.inbound = exit.node.unwrap().inbound;
    node.inbound.as_mut().unwrap().port = port;
    state.write("reality.key", b"broken")?;
    let (chain, key) = Hysteria::self_signed(HOST)?;
    state.write(&cache(HOST), &[&chain[..], &key[..]].concat())?;
    assert!(manager.apply(&snapshot).await.is_err());
    assert!(!manager.reportable());
    let report = manager.collect();
    assert!(!report.inbound.listening && report.inbound.public_key.is_empty());
    assert_eq!(report.edge.len(), 1);
    assert!(report.edge[0].until > 0);
    let url = format!("https://{HOST}:{port}/s/example");
    let http = reqwest::Client::builder()
        .no_proxy()
        .add_root_certificate(reqwest::Certificate::from_pem(&chain)?)
        .resolve(HOST, ("127.0.0.1".parse::<std::net::IpAddr>()?, port).into())
        .timeout(Duration::from_secs(3))
        .build()?;
    link(&panel, &http, &url, &Credentials::load(&state)?.bearer).await?;
    state.remove("credentials.json")?;
    assert!(manager.apply(&snapshot).await.is_err());
    assert!(!manager.reportable());
    assert!(manager.collect().edge.is_empty());
    let _free = TcpListener::bind(("127.0.0.1", port)).await?;
    Ok(())
}

#[tokio::test]
async fn retained_socket_uses_new_bearer_and_a_hysteria_only_name_can_no_longer_serve_links() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let state = StateDir::open(tmp.path().join("node"))?;
    let panel = TcpListener::bind(LOCAL).await?;
    let port = TcpListener::bind(LOCAL).await?.local_addr()?.port();
    let mut manager = enrolled(&state, port, &format!("http://{}", panel.local_addr()?))?;
    let mut snapshot = Snapshot::decode(EDGE)?;
    let names = ["one.example.org", HOST, "three.example.org"];
    state.write(&cache(""), b"keep")?;
    for name in names {
        let (chain, key) = Hysteria::self_signed(name)?;
        state.write(&cache(name), &[&chain[..], &key[..]].concat())?;
    }
    let node = snapshot.node.as_mut().unwrap();
    node.edge.as_mut().unwrap().hosts = names.map(String::from).into();
    manager.apply(&snapshot).await?;
    let report = manager.collect();
    assert_eq!(report.edge.iter().map(|r| r.host.as_str()).collect::<Vec<_>>(), names);
    assert!(report.edge.iter().all(|r| r.until > 0));
    // Reqwest takes the certificate and leaves the key behind it.
    let chain = state.read(&cache(HOST))?.unwrap();
    let url = format!("https://{HOST}:{port}/s/example");
    let http = reqwest::Client::builder()
        .no_proxy()
        .add_root_certificate(reqwest::Certificate::from_pem(&chain)?)
        .resolve(HOST, ("127.0.0.1".parse::<std::net::IpAddr>()?, port).into())
        .timeout(Duration::from_secs(3))
        .build()?;
    let mut credentials = Credentials::load(&state)?;
    link(&panel, &http, &url, &credentials.bearer).await?;
    credentials.bearer = format!("abyss-mk1-{}-{}", credentials.machine_id, "A".repeat(43));
    state.write("credentials.json", &serde_json::to_vec(&credentials)?)?;
    manager.maintain().await?;
    link(&panel, &http, &url, &credentials.bearer).await?;
    snapshot.node.as_mut().unwrap().edge.as_mut().unwrap().hosts.reverse();
    manager.apply(&snapshot).await?;
    assert_eq!(manager.collect().edge[0].host, names[2]);
    let mut exit = Snapshot::decode(include_bytes!("../../../protocol/v1/testdata/config.profiles.json"))?;
    let node = exit.node.as_mut().unwrap();
    node.id = snapshot.node.unwrap().id;
    node.role = "exit_node".into();
    node.roles.clear();
    node.forward = None;
    node.forwards.clear();
    let inbound = node.inbound.as_mut().unwrap();
    inbound.paused = true;
    inbound.profiles.retain(|p| p.id == "quic");
    inbound.profiles[0].transport.server_name = HOST.into();
    inbound.profiles[0].port = UdpSocket::bind(LOCAL).await?.local_addr()?.port();
    manager.apply(&exit).await?;
    let report = manager.collect();
    assert!(report.edge.is_empty() && report.inbound.listening);
    assert!(state.read(&cache(HOST))?.is_some());
    assert!(state.read(&cache("one.example.org"))?.is_none());
    assert!(state.read(&cache("three.example.org"))?.is_none());
    assert!(state.read(&cache(""))?.is_some());
    tokio::select! {
        result = http.get(url).send() => assert!(result.is_err()),
        _ = panel.accept() => panic!("a certificate-only name still serves links"),
    }
    manager.shutdown().await;
    Ok(())
}
