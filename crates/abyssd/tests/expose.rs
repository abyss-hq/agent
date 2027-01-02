//! Programs of this computer that the Mesh may reach.
use abyss_core::StateDir;
use abyss_protocol::DeviceMap;
use abyssd::{
    expose::{ExposeChange, ExposeKind, Exposed, Service, Visit, connection},
    names::Names,
};
use anyhow::{Context, Result};
use std::{
    net::{Ipv4Addr, Ipv6Addr},
    sync::Arc,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, DuplexStream},
    net::TcpListener,
    task::JoinHandle,
    time::{Duration, timeout},
};
use tokio_rustls::{
    TlsConnector,
    rustls::{
        self, ClientConfig, RootCertStore, ServerConfig,
        pki_types::{PrivatePkcs8KeyDer, ServerName},
    },
};

const OWN: Ipv4Addr = Ipv4Addr::new(100, 71, 18, 40);
const PEER: Ipv4Addr = Ipv4Addr::new(100, 83, 4, 17);

fn visit(peer: Ipv4Addr) -> Visit {
    let map: DeviceMap = serde_json::from_str(include_str!("../../../protocol/v1/testdata/map.plain.json")).unwrap();
    Visit {
        peer,
        own: OWN,
        names: Arc::new(Names::new(&map)),
        tls: None,
    }
}

/// A connection of `peer` to a port that leads to `target`.
fn open(kind: ExposeKind, target: u16, peer: Ipv4Addr) -> DuplexStream {
    let (client, server) = tokio::io::duplex(64 << 10);
    tokio::spawn(async move {
        let service = Service { port: 80, kind, target };
        connection(server, &service, visit(peer)).await;
    });
    client
}

/// A program that reads one request, and what it has read.
async fn program(answer: &'static str) -> Result<(u16, JoinHandle<Result<String>>)> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?.port();
    let task = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await?;
        let mut request = Vec::new();
        while !request.ends_with(b"\r\n\r\n") {
            request.push(stream.read_u8().await?);
        }
        stream.write_all(answer.as_bytes()).await?;
        Ok(String::from_utf8(request)?)
    });
    Ok((port, task))
}

async fn exchange(client: &mut DuplexStream, request: &str) -> Result<String> {
    client.write_all(request.as_bytes()).await?;
    let mut answer = String::new();
    timeout(Duration::from_secs(5), client.read_to_string(&mut answer)).await??;
    Ok(answer)
}

const OK: &str = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nhi";

#[tokio::test]
async fn the_program_hears_which_device_asks_and_nobody_can_lie_about_it() -> Result<()> {
    let (port, seen) = program(OK).await?;
    let request = "GET /a/b?c=d HTTP/1.1\r\nHost: laptop\r\nConnection: close, X-Secret\r\nX-Secret: 1\r\n\
                   Abyss-Device: admin\r\nabyss_device: admin\r\nX-Forwarded-For: 1.2.3.4\r\nX_Forwarded_Proto: https\r\n\
                   Forwarded: for=1.2.3.4\r\nX-Real-IP: 1.2.3.4\r\nCookie: kept=1\r\n\r\n";
    let answer = exchange(&mut open(ExposeKind::Http, port, PEER), request).await?;
    assert!(
        answer.starts_with("HTTP/1.1 200 OK\r\n") && answer.ends_with("\r\n\r\nhi"),
        "{answer}"
    );
    let seen = seen.await??.to_ascii_lowercase();
    assert!(seen.starts_with("get /a/b?c=d http/1.1\r\n"), "{seen}");
    for line in [
        "host: laptop",
        "abyss-device: desktop",
        "x-forwarded-for: 100.83.4.17",
        "x-forwarded-host: laptop",
        "x-forwarded-proto: http",
        "cookie: kept=1",
    ] {
        assert!(seen.contains(&format!("\r\n{line}\r\n")), "no {line} in {seen}");
    }
    for part in ["admin", "1.2.3.4", "https", "x-secret", "abyss_device", "x_forwarded"] {
        assert!(!seen.contains(part), "{part} in {seen}");
    }
    Ok(())
}

#[tokio::test]
async fn this_computer_is_no_device_of_its_own() -> Result<()> {
    let (port, seen) = program(OK).await?;
    let request = "GET / HTTP/1.1\r\nHost: laptop\r\nAbyss-Device: desktop\r\nConnection: close\r\n\r\n";
    exchange(&mut open(ExposeKind::Http, port, OWN), request).await?;
    let seen = seen.await??.to_ascii_lowercase();
    assert!(!seen.contains("abyss-device"), "{seen}");
    Ok(())
}

#[tokio::test]
async fn answers_only_to_its_own_names() -> Result<()> {
    for host in [
        "laptop",
        "LAPTOP.abyss.internal",
        "laptop.abyss.internal.:8080",
        "100.71.18.40:80",
    ] {
        let (port, _seen) = program(OK).await?;
        let request = format!("GET / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
        let answer = exchange(&mut open(ExposeKind::Http, port, PEER), &request).await?;
        assert!(answer.starts_with("HTTP/1.1 200"), "{host}: {answer}");
    }
    // The last one has the address of this computer in the DNS of a website.
    for host in [
        "desktop",
        "100.83.4.17",
        "localhost",
        "laptop.example.com",
        "rebind.example",
    ] {
        let request = format!("GET / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
        let answer = exchange(&mut open(ExposeKind::Http, 1, PEER), &request).await?;
        assert!(answer.starts_with("HTTP/1.1 421"), "{host}: {answer}");
    }
    let proxy = "GET http://laptop/ HTTP/1.1\r\nHost: laptop\r\nConnection: close\r\n\r\n";
    let answer = exchange(&mut open(ExposeKind::Http, 1, PEER), proxy).await?;
    assert!(answer.starts_with("HTTP/1.1 400"), "{answer}");
    Ok(())
}

#[tokio::test]
async fn says_when_the_program_does_not_run() -> Result<()> {
    let free = TcpListener::bind("127.0.0.1:0").await?.local_addr()?.port();
    let request = "GET / HTTP/1.1\r\nHost: laptop\r\nConnection: close\r\n\r\n";
    let answer = exchange(&mut open(ExposeKind::Http, free, PEER), request).await?;
    assert!(answer.starts_with("HTTP/1.1 502"), "{answer}");
    assert!(
        answer.contains(&format!("No program listens on port {free}")),
        "{answer}"
    );
    Ok(())
}

#[tokio::test]
async fn a_websocket_stays_open_in_both_directions() -> Result<()> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?.port();
    let program = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await?;
        let mut request = Vec::new();
        while !request.ends_with(b"\r\n\r\n") {
            request.push(stream.read_u8().await?);
        }
        let request = String::from_utf8(request)?.to_ascii_lowercase();
        assert!(request.contains("\r\nupgrade: websocket\r\n") && request.contains("\r\nconnection: upgrade\r\n"));
        stream
            .write_all(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\nfirst")
            .await?;
        let mut ping = [0; 4];
        stream.read_exact(&mut ping).await?;
        stream.write_all(&ping).await?;
        Ok::<_, anyhow::Error>(())
    });
    let mut client = open(ExposeKind::Http, port, PEER);
    client
        .write_all(b"GET /ws HTTP/1.1\r\nHost: laptop\r\nConnection: keep-alive, Upgrade\r\nUpgrade: websocket\r\n\r\n")
        .await?;
    let mut answer = Vec::new();
    while !answer.ends_with(b"first") {
        answer.push(timeout(Duration::from_secs(5), client.read_u8()).await??);
    }
    assert!(answer.starts_with(b"HTTP/1.1 101"));
    client.write_all(b"ping").await?;
    let mut pong = [0; 4];
    timeout(Duration::from_secs(5), client.read_exact(&mut pong)).await??;
    assert_eq!(&pong, b"ping");
    program.await?
}

#[tokio::test]
async fn other_protocols_pass_as_they_are() -> Result<()> {
    // A program on IPv6 alone. Another test would answer on IPv4 if it got the
    // same port, so this one is below those that systems hand out.
    let mut ports = 20_000..30_000_u16;
    let listener = loop {
        let port = ports.next().context("no free port")?;
        if TcpListener::bind((Ipv4Addr::LOCALHOST, port)).await.is_ok()
            && let Ok(listener) = TcpListener::bind((Ipv6Addr::LOCALHOST, port)).await
        {
            break listener;
        }
    };
    let port = listener.local_addr()?.port();
    tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let (mut read, mut write) = stream.split();
        let _ = tokio::io::copy(&mut read, &mut write).await;
    });
    let mut client = open(ExposeKind::Tcp, port, PEER);
    let sent: Vec<u8> = (0..200_000_u32).map(|n| n as u8).collect();
    let (mut read, mut write) = tokio::io::split(&mut client);
    let send = async {
        write.write_all(&sent).await?;
        write.shutdown().await
    };
    let mut back = Vec::new();
    let (_, sending) = timeout(Duration::from_secs(5), async {
        tokio::join!(read.read_to_end(&mut back), send)
    })
    .await?;
    sending?;
    assert!(back == sent, "the bytes changed on the way");
    Ok(())
}

#[test]
fn the_list_survives_a_restart() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let state = StateDir::open(dir.path().join("state"))?;
    let exposed = Exposed::load(&state)?;
    assert!(exposed.services().is_empty());
    let web = Service {
        port: 80,
        kind: ExposeKind::Http,
        target: 3000,
    };
    let database = Service {
        port: 5432,
        kind: ExposeKind::Tcp,
        target: 5432,
    };
    exposed.change(ExposeChange::Open(database.clone()))?;
    exposed.change(ExposeChange::Open(web.clone()))?;
    assert_eq!(Exposed::load(&state)?.services(), [web, database.clone()]);
    // The same port leads to another program.
    let other = Service {
        port: 80,
        kind: ExposeKind::Http,
        target: 4000,
    };
    exposed.change(ExposeChange::Open(other.clone()))?;
    assert_eq!(Exposed::load(&state)?.services(), [other, database.clone()]);
    exposed.change(ExposeChange::Close(Some(80)))?;
    assert_eq!(Exposed::load(&state)?.services(), [database]);
    assert!(exposed.change(ExposeChange::Close(Some(80))).is_err());
    let none = Service {
        port: 0,
        kind: ExposeKind::Tcp,
        target: 1,
    };
    assert!(exposed.change(ExposeChange::Open(none)).is_err());
    exposed.change(ExposeChange::Close(None))?;
    assert!(Exposed::load(&state)?.services().is_empty());

    for port in 1..=64 {
        exposed.change(ExposeChange::Open(Service {
            port,
            kind: ExposeKind::Tcp,
            target: 1,
        }))?;
    }
    let more = Service {
        port: 65,
        kind: ExposeKind::Tcp,
        target: 1,
    };
    assert!(exposed.change(ExposeChange::Open(more)).is_err());
    assert_eq!(exposed.services().len(), 64);
    // A damaged list exposes nothing by itself.
    state.write("expose.json", b"{")?;
    assert!(Exposed::load(&state).is_err());
    Ok(())
}

fn cli(socket: &std::path::Path, args: &[&str]) -> Result<(bool, String)> {
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_abyssd"))
        .arg("expose")
        .args(args)
        .arg("-s")
        .arg(socket)
        .output()
        .context("cannot run abyssd")?;
    let text = [out.stdout, out.stderr].concat();
    Ok((out.status.success(), String::from_utf8(text)?))
}

#[tokio::test(flavor = "multi_thread")]
async fn the_command_changes_the_running_agent() -> Result<()> {
    use abyssd::cli::{RuntimeStatus, Server};
    use serde_json::json;
    let dir = tempfile::tempdir()?;
    let state = StateDir::open(dir.path().join("state"))?;
    let status = RuntimeStatus::default();
    let exposed = Exposed::load(&state)?;
    status.set_exposed(exposed.clone());
    let _server = Server::start(&state, dir.path(), status.clone())?;
    let socket = dir.path().join("status.sock");
    // The part of the Mesh client, which takes up every change.
    let allowed = Arc::new(std::sync::Mutex::new(Vec::<&str>::new()));
    let (services, devices) = (exposed.clone(), allowed.clone());
    let _mesh = tokio_util::task::AbortOnDropHandle::new(tokio::spawn(async move {
        loop {
            let list: Vec<_> = services
                .services()
                .iter()
                .map(|s| json!({"port":s.port,"kind":s.kind,"target":s.target,"devices":*devices.lock().unwrap()}))
                .collect();
            status.set_info(json!({
                "kind":"device", "name":"laptop", "address":"100.71.18.40", "exposed":list,
                "names":{"suffix":"abyss.internal", "error":"nobody asks the agent"},
            }));
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }));
    let run = |args: &[&str]| cli(&socket, args);
    let (done, text) = run(&[])?;
    assert!(done && text.contains("Nothing is exposed"), "{text}");

    *allowed.lock().unwrap() = vec!["desktop", "phone"];
    let (done, text) = run(&["http://localhost:3000/"])?;
    assert!(done);
    assert_eq!(
        exposed.services(),
        [Service {
            port: 80,
            kind: ExposeKind::Http,
            target: 3000
        }]
    );
    assert!(
        text.contains("http://laptop.abyss.internal  to port 3000 here"),
        "{text}"
    );
    assert!(text.contains("for desktop, phone"), "{text}");
    run(&["5432", "--tcp"])?;
    run(&["22", "--tcp", "2222"])?;
    run(&["4000", "--http", "8080"])?;
    allowed.lock().unwrap().clear();
    tokio::time::sleep(Duration::from_millis(50)).await;
    let (_, text) = run(&["list"])?;
    for line in [
        "laptop.abyss.internal:5432  to port 5432 here",
        "laptop.abyss.internal:2222  to port 22 here",
        "http://laptop.abyss.internal:8080  to port 4000 here",
        "no device may open port 8080 yet",
    ] {
        assert!(text.contains(line), "no {line} in {text}");
    }
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_abyssd"))
        .arg("status")
        .arg("-s")
        .arg(&socket)
        .output()?;
    let text = String::from_utf8([out.stdout, out.stderr].concat())?;
    for line in ["*.abyss.internal", "nobody asks the agent", "port 80, 2222, 5432, 8080"] {
        assert!(text.contains(line), "no {line} in {text}");
    }
    let (_, text) = run(&["list", "--json"])?;
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&text)?
            .as_array()
            .unwrap()
            .len(),
        4
    );

    let (done, text) = run(&["off", "81"])?;
    assert!(!done && text.contains("Port 81 is not exposed"), "{text}");
    assert!(run(&["off", "80"])?.0);
    assert_eq!(exposed.services().len(), 3);
    assert!(run(&["off"])?.0);
    assert!(exposed.services().is_empty());

    // Programs elsewhere are not ours to expose.
    for wrong in [
        "192.168.1.1:80",
        "example.com:80",
        "0",
        "70000",
        "https://localhost:3000",
        "+80",
        "localhost",
    ] {
        let (done, text) = run(&[wrong])?;
        assert!(
            !done && text.contains("Expected a port of this computer"),
            "{wrong}: {text}"
        );
    }
    assert!(exposed.services().is_empty());
    Ok(())
}

/// As the agent gets it from a CA, for the name of this device.
fn identity() -> Result<(Arc<ServerConfig>, TlsConnector)> {
    let identity = rcgen::generate_simple_self_signed(vec![CERTIFIED.to_owned()])?;
    let mut roots = RootCertStore::empty();
    roots.add(identity.cert.der().clone())?;
    let key = PrivatePkcs8KeyDer::from(identity.signing_key.serialize_der());
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let server = ServerConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(vec![identity.cert.der().clone()], key.into())?;
    let client = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok((Arc::new(server), TlsConnector::from(Arc::new(client))))
}

const CERTIFIED: &str = "laptop.k7qmz2.devices.example";

#[tokio::test]
async fn a_program_behind_https_hears_of_it_and_of_the_device() -> Result<()> {
    let map: DeviceMap = serde_json::from_str(include_str!("../../../protocol/v1/testdata/map.certificates.json"))?;
    let names = Arc::new(Names::new(&map));
    let own = names.own().context("no address")?;
    let peer: Ipv4Addr = map.peers[0].ipv4.parse()?;
    let certified = format!("{}.k7qmz2.devices.example", map.this.name);
    assert_eq!(names.certified(), Some(certified.as_str()));
    // A network without them has no name to certify.
    assert_eq!(visit(PEER).names.certified(), None);

    let (port, seen) = program("HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok").await?;
    let (server, client) = identity()?;
    let service = Service {
        port: 443,
        kind: ExposeKind::Https,
        target: port,
    };
    let connect = |tls: Option<Arc<ServerConfig>>| {
        let (near, far) = tokio::io::duplex(64 << 10);
        let (service, names) = (service.clone(), names.clone());
        tokio::spawn(async move { connection(far, &service, Visit { peer, own, names, tls }).await });
        near
    };
    let name = ServerName::try_from(CERTIFIED)?;
    let mut stream = client.connect(name.clone(), connect(Some(server))).await?;
    let request =
        format!("GET /a HTTP/1.1\r\nHost: {certified}\r\nX-Forwarded-Proto: http\r\nConnection: close\r\n\r\n");
    stream.write_all(request.as_bytes()).await?;
    let mut answer = String::new();
    timeout(Duration::from_secs(5), stream.read_to_string(&mut answer)).await??;
    assert!(answer.ends_with("\r\n\r\nok"), "{answer}");
    let seen = seen.await??.to_lowercase();
    assert!(seen.contains("x-forwarded-proto: https\r\n"), "{seen}");
    assert!(
        seen.contains(&format!("abyss-device: {}\r\n", map.peers[0].name)),
        "{seen}"
    );

    // Without a certificate nobody gets anything in the clear.
    let mut plain = connect(None);
    plain.write_all(request.as_bytes()).await?;
    let mut answer = Vec::new();
    timeout(Duration::from_secs(5), plain.read_to_end(&mut answer)).await??;
    assert!(answer.is_empty());
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn the_command_says_what_https_waits_for() -> Result<()> {
    use abyssd::cli::{RuntimeStatus, Server};
    use serde_json::{Value, json};
    let dir = tempfile::tempdir()?;
    let state = StateDir::open(dir.path().join("state"))?;
    let status = RuntimeStatus::default();
    let exposed = Exposed::load(&state)?;
    status.set_exposed(exposed.clone());
    let _server = Server::start(&state, dir.path(), status.clone())?;
    let socket = dir.path().join("status.sock");
    let show = |certificates: bool, certificate: Value| {
        status.set_info(json!({
            "kind":"device", "name":"laptop", "address":"100.71.18.40",
            "names":{"suffix":"k7qmz2.devices.example", "certificates":certificates, "error":null},
            "exposed":[{"port":443,"kind":"https","target":3000,"devices":["desktop"],"certificate":certificate}],
        }));
    };
    show(false, json!({"until":null,"problem":null}));
    let (done, text) = cli(&socket, &["3000", "--https"])?;
    assert!(!done && text.contains("This network has no certificates"), "{text}");
    assert!(exposed.services().is_empty());

    show(true, json!({"until":null,"problem":null}));
    let (done, text) = cli(&socket, &["3000", "--https"])?;
    assert!(
        done && text.contains("https://laptop.k7qmz2.devices.example  to port 3000"),
        "{text}"
    );
    assert!(text.contains("the certificate is on its way"), "{text}");
    let [service] = &exposed.services()[..] else { panic!() };
    assert_eq!((service.port, service.kind), (443, ExposeKind::Https));
    for (problem, says) in [
        ("disabled", "an administrator turns them on"),
        ("panel", "could not change the DNS"),
        ("limited", "too many for now"),
        ("something-new", "cannot be reached"),
    ] {
        show(true, json!({"until":null,"problem":problem}));
        let (_, text) = cli(&socket, &["list"])?;
        assert!(text.contains(says), "no {says} in {text}");
    }
    // A failed renewal is no news while the certificate is good.
    show(true, json!({"until":abyss_core::now() + 86400,"problem":"limited"}));
    let (_, text) = cli(&socket, &["list"])?;
    assert!(!text.contains("certificate") && text.contains("for desktop"), "{text}");
    for wrong in [
        &["3000", "--https", "--http", "80"][..],
        &["3000", "--https", "--tcp"],
        &["3000", "--https", "0"],
    ] {
        assert!(!cli(&socket, wrong)?.0);
    }
    Ok(())
}
