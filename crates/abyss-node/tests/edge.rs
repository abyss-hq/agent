use std::{net::SocketAddr, sync::Arc, time::Duration};

use abyss_node::{
    edge::{Edge, EdgeConfig, EdgeService},
    hello,
};
use abyss_protocol::LinkRequest;
use rcgen::generate_simple_self_signed;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};
use tokio_rustls::{
    TlsConnector,
    rustls::{ClientConfig, RootCertStore, crypto::ring, server::ClientHello},
};

const HOST: &str = "downloads.example.org";
const WAIT: Duration = Duration::from_secs(5);

fn config(panel: SocketAddr) -> (EdgeConfig, TlsConnector) {
    config_for(panel, b"http/1.1")
}

fn config_for(panel: SocketAddr, protocol: &[u8]) -> (EdgeConfig, TlsConnector) {
    let identity = generate_simple_self_signed(vec![HOST.to_owned()]).unwrap();
    let mut store = RootCertStore::empty();
    store.add(identity.cert.der().clone()).unwrap();
    #[allow(deprecated)]
    let provider = ring::default_provider();
    let mut client = ClientConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(store)
        .with_no_client_auth();
    client.alpn_protocols.push(protocol.to_vec());
    let cfg = EdgeConfig::new(
        "127.0.0.1:0".parse().unwrap(),
        vec![HOST.to_owned()],
        identity.cert.pem().into_bytes(),
        identity.signing_key.serialize_pem().into_bytes(),
        format!("http://{panel}/api/node/v1"),
        "edge-bearer".to_string(),
    );
    (cfg, TlsConnector::from(Arc::new(client)))
}

async fn request(client: &TlsConnector, edge: SocketAddr, host: &str, line: &str) -> String {
    timeout(WAIT, async {
        let socket = TcpStream::connect(edge).await.unwrap();
        let mut tls = client.connect(HOST.try_into().unwrap(), socket).await.unwrap();
        let req = format!(
            "{line} HTTP/1.1\r\nHost: {host}\r\nAuthorization: secret\r\nCookie: abc\r\n\
             X-Term: stop\r\nX-Custom: a\r\nX-Custom: b\r\nConnection: close, x-term\r\n\r\n"
        );
        tls.write_all(req.as_bytes()).await.unwrap();
        let mut result = Vec::new();
        tls.read_to_end(&mut result).await.unwrap();
        String::from_utf8(result).unwrap()
    })
    .await
    .unwrap()
}

async fn receive(listener: &TcpListener) -> (TcpStream, LinkRequest) {
    let (mut socket, _) = listener.accept().await.unwrap();
    let mut bytes = vec![];
    while !bytes.ends_with(b"\r\n\r\n") {
        bytes.push(socket.read_u8().await.unwrap());
    }
    let headers = String::from_utf8(bytes).unwrap().to_lowercase();
    assert!(headers.starts_with("post /api/node/v1/links http/1.1\r\n"));
    assert!(headers.contains("authorization: bearer edge-bearer\r\n"));
    assert!(!headers.contains("/s/"));
    let len = headers
        .lines()
        .find_map(|s| s.strip_prefix("content-length: "))
        .unwrap()
        .parse()
        .unwrap();
    let mut body = vec![0_u8; len];
    socket.read_exact(&mut body).await.unwrap();
    (socket, LinkRequest::decode(&body).unwrap())
}

async fn panel(listener: TcpListener, status: u16) -> LinkRequest {
    let (mut socket, request) = receive(&listener).await;
    let answer = serde_json::json!({"body":"text", "headers":[
        {"name":"x-send","value":"ok"}, {"name":"connection","value":"x-skip"},
        {"name":"x-skip","value":"hidden"}, {"name":"content-length","value":"777"}
    ], "status":200})
    .to_string();
    let reply = format!(
        "HTTP/1.1 {status} Response\r\nContent-Type: application/json\r\n\
         Connection: close\r\nContent-Length: {}\r\n\r\n{answer}",
        answer.len()
    );
    socket.write_all(reply.as_bytes()).await.unwrap();
    request
}

#[tokio::test]
async fn serves_a_link_privately_and_filters_hop_headers() {
    let server = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (cfg, client) = config(server.local_addr().unwrap());
    let task = tokio::spawn(panel(server, 200));
    let edge = Edge::start(cfg).await.unwrap();
    let addr = edge.local_addr();
    let reply = request(&client, addr, HOST, "GET /s/example/suffix?ignored=1").await;
    assert!(reply.starts_with("HTTP/1.1 200"));
    assert!(reply.ends_with("\r\n\r\ntext"));
    assert!(reply.contains("x-send: ok"));
    assert!(!reply.contains("777"));
    assert!(!reply.contains("x-skip"));
    let posted = timeout(WAIT, task).await.unwrap().unwrap();
    assert_eq!(posted.host, HOST);
    assert_eq!(posted.client, "127.0.0.1");
    assert_eq!(posted.path, "/s/example/suffix");
    assert_eq!(posted.method, "GET");
    assert_eq!(posted.headers.len(), 1);
    assert_eq!(posted.headers[0].name, "x-custom");
    assert_eq!(posted.headers[0].value, "a, b");
    edge.shutdown().await.unwrap();
}

#[tokio::test]
async fn rejects_local_errors_without_asking_panel_and_handles_unavailability() {
    let server = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (cfg, client) = config(server.local_addr().unwrap());
    let edge = Edge::start(cfg).await.unwrap();
    let addr = edge.local_addr();
    for (host, line, status) in [
        ("other.example.org", "GET /s/abc", 404),
        (HOST, "GET /s/token%2Fname", 404),
        (HOST, "GET /api/v1", 404),
        (HOST, "POST /s/abc", 405),
    ] {
        let reply = request(&client, addr, host, line).await;
        assert!(reply.starts_with(&format!("HTTP/1.1 {status}")));
    }
    assert!(timeout(Duration::from_millis(50), server.accept()).await.is_err());
    let task = tokio::spawn(panel(server, 500));
    let resp = request(&client, addr, HOST, "HEAD /s/abc").await;
    assert!(resp.starts_with("HTTP/1.1 503"));
    assert!(resp.contains("retry-after: 30"));
    assert!(resp.ends_with("\r\n\r\n"));
    assert_eq!(task.await.unwrap().method, "HEAD");
    edge.shutdown().await.unwrap();
}

#[tokio::test]
async fn shared_port_routing_keeps_client_hello_intact() {
    let server = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = server.local_addr().unwrap();
    let (cfg, client) = config(addr);
    let svc = EdgeService::new(cfg).unwrap();
    let mut wrong = TcpStream::connect(addr).await.unwrap();
    wrong.write_all(b"other role").await.unwrap();
    let (mut conn, _) = server.accept().await.unwrap();
    assert_eq!(hello::peek(&conn, |hello| svc.owns(hello)).await, None);
    let mut buf = [0; 10];
    conn.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"other role");

    let task = tokio::spawn(async move {
        let (conn, _) = server.accept().await.unwrap();
        for _ in 0..2 {
            let seen = |hello: &ClientHello<'_>| (hello.server_name() == Some(HOST), svc.owns(hello));
            assert_eq!(hello::peek(&conn, seen).await, Some((true, true)));
        }
        svc.serve(conn).await.unwrap();
    });
    let resp = request(&client, addr, HOST, "GET /").await;
    assert!(resp.starts_with("HTTP/1.1 404"));
    task.await.unwrap();
}

/// Requires a localhost Pebble CA on 14000, its DNS test server mapping .test
/// to 127.0.0.1, tlsPort 5001, and its root CA in ABYSS_PEBBLE_CA.
#[tokio::test]
#[ignore = "requires local Pebble with TLS-ALPN-01 enabled"]
async fn pebble_issues_over_the_real_edge_listener_and_reuses_the_certificate() {
    use tokio_rustls::rustls::pki_types::{CertificateDer, pem::PemObject};
    let roots = std::env::var_os("ABYSS_PEBBLE_CA").map(|path| {
        let mut roots = RootCertStore::empty();
        roots.add(CertificateDer::from_pem_file(path).unwrap()).unwrap();
        roots
    });
    let path = tempfile::tempdir().unwrap();
    let dir = abyss_core::StateDir::open(path.path().join("state")).unwrap();
    let name = "links.node.test";
    let make = || {
        EdgeService::acme_with_roots(
            abyss_panel::Client::new("http://127.0.0.1:1").unwrap(),
            "test".into(),
            vec![name.into()],
            vec![],
            dir.clone(),
            "https://127.0.0.1:14000/dir".into(),
            roots.clone(),
        )
        .unwrap()
    };
    let edge = Edge::bind("127.0.0.1:5001".parse().unwrap(), make()).await.unwrap();
    let (cert, _key) = timeout(Duration::from_secs(40), async {
        loop {
            let state = edge.service().report();
            assert_eq!(state[0].problem, "");
            if let Some(pair) = edge.service().certificate(name) {
                return pair;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .unwrap();
    edge.shutdown().await.unwrap();
    let restored = make();
    assert_eq!(restored.certificate(name).unwrap().0, cert);
    assert!(restored.report()[0].until > 0);
}

#[tokio::test]
async fn large_answer_is_refused_before_buffering_the_whole_panel_response() {
    let server = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let client = abyss_panel::Client::new(&format!("http://{}", server.local_addr().unwrap())).unwrap();
    let link = LinkRequest {
        v: 1,
        path: "/s/test".into(),
        host: HOST.into(),
        client: "127.0.0.1".into(),
        method: "GET".into(),
        headers: vec![],
    };
    let task = tokio::spawn(async move {
        let (mut socket, _) = receive(&server).await;
        socket
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 1048577\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        // Keep the first socket open, withholding the body.
        let (mut second, _) = receive(&server).await;
        second
            .write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n100000\r\n")
            .await
            .unwrap();
        second.write_all(&vec![b'a'; 1 << 20]).await.unwrap();
        // Withhold the final chunk. The request must stop by itself.
        let (mut last, _) = receive(&server).await;
        let body = serde_json::json!({"body":"a".repeat(1 << 20), "headers":[], "status":200}).to_string();
        let reply = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        );
        last.write_all(reply.as_bytes()).await.unwrap();
    });
    for _ in 0..2 {
        let result = timeout(WAIT, client.links_with_budget("edge-bearer", &link, || None::<()>))
            .await
            .unwrap();
        assert!(matches!(result, Err(abyss_panel::Error::TooLarge)));
    }
    let (answer, permit) = timeout(WAIT, client.links_with_budget("edge-bearer", &link, || Some(42)))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(permit, Some(42));
    assert_eq!(answer.body.len(), 1 << 20);
    task.await.unwrap();
}

#[tokio::test]
async fn request_gzip_negotiation_preserves_the_panel_body() {
    use std::io::Read;
    let panel = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (cfg, client) = config(panel.local_addr().unwrap());
    let edge = Edge::start(cfg).await.unwrap();
    let text = "subscription\n".repeat(4096);
    for (method, accept, compressed) in [
        ("GET", "br, gzip;q=0", false),
        ("GET", "br, GZip; q=0.5", true),
        ("HEAD", "gzip", true),
    ] {
        let reply = serde_json::json!({"body":text,"headers":[],"status":200}).to_string();
        let http = format!(
            "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{reply}",
            reply.len()
        );
        let proxy = async {
            let (mut socket, _) = receive(&panel).await;
            socket.write_all(http.as_bytes()).await.unwrap();
        };
        let request = async {
            let stream = TcpStream::connect(edge.local_addr()).await.unwrap();
            let mut socket = client.connect(HOST.try_into().unwrap(), stream).await.unwrap();
            let message = format!(
                "{method} /s/example HTTP/1.1\r\nHost: {HOST}\r\nAccept-Encoding: {accept}\r\nConnection: close\r\n\r\n"
            );
            socket.write_all(message.as_bytes()).await.unwrap();
            let mut raw = vec![];
            socket.read_to_end(&mut raw).await.unwrap();
            raw
        };
        let (_, raw) = timeout(WAIT, async { tokio::join!(proxy, request) }).await.unwrap();
        let offset = raw.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
        let headers = std::str::from_utf8(&raw[..offset]).unwrap().to_lowercase();
        assert!(headers.contains("vary: accept-encoding"));
        assert_eq!(headers.contains("content-encoding: gzip"), compressed);
        let body = &raw[offset..];
        if method == "HEAD" {
            assert!(body.is_empty());
        } else if compressed {
            let mut plain = String::new();
            flate2::bufread::GzDecoder::new(body)
                .read_to_string(&mut plain)
                .unwrap();
            assert_eq!(plain, text);
        } else {
            assert_eq!(body, text.as_bytes());
        }
    }
    edge.shutdown().await.unwrap();
}

#[tokio::test]
async fn request_quota_is_released_when_outstanding_panel_requests_complete() {
    timeout(WAIT, async {
        let panel = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (cfg, client) = config(panel.local_addr().unwrap());
        let edge = Edge::start(cfg).await.unwrap();
        let mut held = Vec::new();
        for _ in 0..16 {
            let client = client.clone();
            let addr = edge.local_addr();
            let worker = tokio::spawn(async move { request(&client, addr, HOST, "GET /s/held").await });
            let (conn, _) = receive(&panel).await;
            held.push((worker, conn));
        }
        let reply = request(&client, edge.local_addr(), HOST, "GET /s/extra").await;
        assert!(reply.starts_with("HTTP/1.1 503"));
        for (worker, conn) in held {
            drop(conn);
            assert!(worker.await.unwrap().starts_with("HTTP/1.1 503"));
        }
        let task = tokio::spawn(self::panel(panel, 200));
        let reply = request(&client, edge.local_addr(), HOST, "GET /s/released").await;
        assert!(reply.starts_with("HTTP/1.1 200"));
        task.await.unwrap();
        edge.shutdown().await.unwrap();
    })
    .await
    .unwrap()
}

#[tokio::test]
async fn incomplete_http_requests_and_idle_connections_release_their_slots() {
    // Open real TLS before advancing time. This keeps the clock running
    // while OpenSSL, the kernel and the reactor exchange handshake data.
    async fn wait(seconds: u64) {
        tokio::time::pause();
        tokio::time::advance(Duration::from_secs(seconds)).await;
        tokio::time::resume();
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let h2 = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\0\0\0\x04\0\0\0\0\0";
    let header = format!("GET /s/example HTTP/1.1\r\nHost: {HOST}\r\n");
    let body = format!("{header}Content-Length: 1000\r\n\r\n");
    let idle = format!("GET / HTTP/1.1\r\nHost: {HOST}\r\n\r\n");
    for (request, limit) in [
        (&b""[..], 10),
        (header.as_bytes(), 10),
        (body.as_bytes(), 10),
        (idle.as_bytes(), 30),
        (&h2[..], 30),
    ] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (cfg, connector) = config_for(addr, if request == h2 { b"h2" } else { b"http/1.1" });
        let service = EdgeService::new(cfg).unwrap();
        let socket = TcpStream::connect(addr).await.unwrap();
        let (incoming, _) = listener.accept().await.unwrap();
        let task = tokio::spawn(async move { service.serve(incoming).await });
        let mut client = connector.connect(HOST.try_into().unwrap(), socket).await.unwrap();
        client.write_all(request).await.unwrap();
        client.flush().await.unwrap();
        if request == idle.as_bytes() || request == h2 {
            timeout(WAIT, client.read_u8()).await.unwrap().unwrap();
        }
        tokio::time::sleep(Duration::from_millis(30)).await;
        wait(limit - 2).await;
        assert!(!task.is_finished(), "closed early for {request:?}");
        if request == header.as_bytes() {
            client.write_all(b"X-More: data\r\n").await.unwrap();
        }
        wait(4).await;
        let result = timeout(WAIT, task).await.expect("Edge failed to close").unwrap();
        assert_eq!(result.unwrap_err().kind(), std::io::ErrorKind::TimedOut);
    }
}
