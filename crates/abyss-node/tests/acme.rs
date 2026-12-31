use abyss_core::StateDir;
use abyss_node::edge::{Edge, EdgeService};
use abyss_panel::Client;
use sha2::{Digest, Sha256};
use std::sync::Arc;
use tokio::net::TcpStream;
use tokio_rustls::{
    TlsConnector,
    rustls::{ClientConfig, RootCertStore, crypto::ring},
};

const DIRECTORY: &str = "https://127.0.0.1:1/directory";
const LINKS: &str = "links.node.test";
const HY2: &str = "quic.node.test";

fn service(dir: StateDir, name: &str, directory: &str) -> std::io::Result<EdgeService> {
    EdgeService::acme(
        Client::new("http://127.0.0.1:1").unwrap(),
        "test".into(),
        vec![name.into()],
        vec![HY2.into()],
        dir,
        directory.into(),
    )
}

async fn accepts(edge: &Edge, store: &RootCertStore, name: &'static str, offers: &[&[u8]]) -> bool {
    #[allow(deprecated)]
    let crypto = ring::default_provider();
    let mut cfg = ClientConfig::builder_with_provider(Arc::new(crypto))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(store.clone())
        .with_no_client_auth();
    cfg.alpn_protocols = offers.iter().map(|offer| offer.to_vec()).collect();
    let socket = TcpStream::connect(edge.local_addr()).await.unwrap();
    TlsConnector::from(Arc::new(cfg))
        .connect(name.try_into().unwrap(), socket)
        .await
        .is_ok()
}

#[tokio::test]
async fn cached_keys_are_bound_to_the_authority_and_only_links_are_served() {
    let path = tempfile::tempdir().unwrap();
    let dir = StateDir::open(path.path().join("state")).unwrap();
    let mut store = RootCertStore::empty();
    for host in [LINKS, HY2] {
        let tls = rcgen::generate_simple_self_signed(vec![host.to_owned()]).unwrap();
        store.add(tls.cert.der().clone()).unwrap();
        let pem = tls.cert.pem() + &tls.signing_key.serialize_pem();
        // Prepopulate the agent's on-disk PEM cache before the service starts.
        let digest = Sha256::digest(format!("{DIRECTORY}\n{host}"));
        dir.write(&format!("acme-{digest:x}"), pem.as_bytes()).unwrap();
    }
    let current = service(dir.clone(), LINKS, DIRECTORY).unwrap();
    let edge = Edge::bind("127.0.0.1:0".parse().unwrap(), current.clone())
        .await
        .unwrap();
    assert!(current.certificate(HY2).is_some());
    let report = current.report();
    assert_eq!(report.len(), 1);
    assert_eq!(report[0].host, LINKS);
    assert!(report[0].until > 0);
    assert!(accepts(&edge, &store, LINKS, &[b"h2"]).await);
    assert!(!accepts(&edge, &store, HY2, &[b"h2"]).await);
    assert!(!accepts(&edge, &store, HY2, &[b"acme-tls/1", b"h2"]).await);
    assert!(!accepts(&edge, &store, LINKS, &[b"acme-tls/1"]).await);
    edge.shutdown().await.unwrap();
    let other = service(dir, LINKS, "https://127.0.0.1:1/other").unwrap();
    assert!(other.certificate(LINKS).is_none());
    assert!(other.certificate(HY2).is_none());
}

#[tokio::test]
async fn rejects_invalid_directory_and_untrusted_names_before_starting_any_task() {
    let temp = tempfile::tempdir().unwrap();
    let dir = StateDir::open(temp.path().join("state")).unwrap();
    for (host, directory) in [
        (LINKS, "http://127.0.0.1:1"),
        (LINKS, "https://secret@127.0.0.1:1"),
        ("127.0.0.1", DIRECTORY),
        ("../key", DIRECTORY),
        ("*.zone.test", DIRECTORY),
        ("", DIRECTORY),
        ("invalid..test", DIRECTORY),
    ] {
        assert!(service(dir.clone(), host, directory).is_err());
    }
}

mod https {
    use super::*;
    use anyhow::Result;
    use bytes::Bytes;
    use http_body_util::{BodyExt, Full};
    use hyper::{Request, Response, body::Incoming, header::LOCATION, server::conn::http1, service::service_fn};
    use hyper_util::rt::TokioIo;
    use std::{
        sync::atomic::{AtomicBool, Ordering},
        time::Duration,
    };
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
        time::{sleep, timeout},
    };
    use tokio_rustls::{
        TlsAcceptor,
        rustls::{
            ClientConnection, ServerConfig,
            pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
        },
    };
    use weirdnet_tls::{instant_acme::HttpClient, testing::MockCa};

    const PROBLEMS: &[(u16, &str, &str)] = &[
        (429, "busy", "limited"),
        (200, r#"{"error":{"status":429}}"#, "limited"),
        (403, r#"{"type":"urn:ietf:params:acme:error:rateLimited"}"#, "limited"),
        (200, r#"{"error":{"type":"unauthorized"}}"#, "refused"),
        (500, r#"{"type":"serverInternal"}"#, "unreachable"),
        (502, "offline", "unreachable"),
        (200, r#"{"type":"tls-alpn-01","status":"valid"}"#, "unreachable"),
    ];

    // Expose the library's in-memory CA through a real local HTTPS directory
    // so EdgeService uses exactly the same client and resolver as in production.
    #[derive(Clone)]
    struct Directory {
        ca: MockCa,
        roots: RootCertStore,
        base: String,
        wrong_name: bool,
        forgot: Arc<AtomicBool>,
    }
    impl Directory {
        async fn start(wrong_name: bool) -> Result<Self> {
            // Trust only this temporary HTTPS server. Parallel tests have
            // independent roots, even when the platform uses the Keychain.
            let identity = rcgen::generate_simple_self_signed(vec!["127.0.0.1".into()])?;
            let mut roots = RootCertStore::empty();
            roots.add(identity.cert.der().clone())?;
            let config = ServerConfig::builder_with_provider(weirdnet_tls::crypto_provider())
                .with_safe_default_protocol_versions()?
                .with_no_client_auth()
                .with_single_cert(
                    vec![identity.cert.der().clone()],
                    PrivateKeyDer::from_pem_slice(identity.signing_key.serialize_pem().as_bytes())?,
                )?;
            let tls = TlsAcceptor::from(Arc::new(config));
            let listener = TcpListener::bind("127.0.0.1:0").await?;
            let dir = Self {
                ca: MockCa::new(),
                roots,
                base: format!("https://{}", listener.local_addr()?),
                wrong_name,
                forgot: Arc::default(),
            };
            let server = dir.clone();
            tokio::spawn(async move {
                while let Ok((socket, _)) = listener.accept().await {
                    let tls = tls.clone();
                    let service = server.clone();
                    tokio::spawn(async move {
                        let socket = tls.accept(socket).await?;
                        let handler = service_fn(move |req| service.clone().reply(req));
                        http1::Builder::new()
                            .serve_connection(TokioIo::new(socket), handler)
                            .await?;
                        Ok::<_, anyhow::Error>(())
                    });
                }
            });
            Ok(dir)
        }

        fn service(&self, state: StateDir) -> Result<EdgeService> {
            Ok(EdgeService::acme_with_roots(
                Client::new("http://127.0.0.1:1")?,
                "test".into(),
                vec![LINKS.into()],
                vec![HY2.into()],
                state,
                format!("{}/dir", self.base),
                Some(self.roots.clone()),
            )?)
        }

        async fn reply(self, request: Request<Incoming>) -> Result<Response<Full<Bytes>>> {
            let path = request.uri().path();
            if let Some(i) = path.strip_prefix("/problem/") {
                let (code, body, _) = PROBLEMS[i.parse::<usize>()?];
                return Ok(Response::builder().status(code).body(Full::new(body.into()))?);
            }
            let mismatch = self.wrong_name && path.starts_with("/authz/");
            let (head, body) = request.into_parts();
            let body = body.collect().await?.to_bytes().to_vec();
            if head.uri.path() == "/order" && self.forgot.load(Ordering::SeqCst) {
                return Ok(Response::builder()
                    .status(401)
                    .header("content-type", "application/problem+json")
                    .body(Full::new(
                        r#"{"type":"urn:ietf:params:acme:error:accountDoesNotExist"}"#.into(),
                    ))?);
            }
            if head.uri.path() == "/acct" {
                self.forgot.store(false, Ordering::SeqCst);
            }
            let mut answer = self.ca.request(Request::from_parts(head, body.into())).await?;
            // MockCa returns absolute links into its in-memory directory.
            let origin = MockCa::DIRECTORY.strip_suffix("/dir").unwrap();
            if let Some(location) = answer.parts.headers.get_mut(LOCATION) {
                *location = location.to_str()?.replace(origin, &self.base).parse()?;
            }
            let body = answer.body.into_bytes().await.map_err(anyhow::Error::from_boxed)?;
            let mut body = std::str::from_utf8(&body)?.replace(origin, &self.base);
            if mismatch {
                body = body.replace(LINKS, HY2);
            }
            Ok(Response::from_parts(answer.parts, Full::new(body.into())))
        }
    }

    #[tokio::test]
    async fn problem_codes_survive_the_acme_client() -> Result<()> {
        let directory = Directory::start(true).await?;
        let temp = tempfile::tempdir()?;
        let state = StateDir::open(temp.path().join("state"))?;
        for (i, path, expected) in PROBLEMS
            .iter()
            .enumerate()
            .map(|(i, (_, _, expected))| (i, format!("problem/{i}"), *expected))
            .chain([(PROBLEMS.len(), "dir".into(), "unreachable")])
        {
            let edge = EdgeService::acme_with_roots(
                Client::new("http://127.0.0.1:1")?,
                "test".into(),
                vec![LINKS.into()],
                vec![],
                state.clone(),
                format!("{}/{path}", directory.base),
                Some(directory.roots.clone()),
            )?;
            let mut changes = edge.changes();
            while edge.report()[0].problem.is_empty() {
                timeout(Duration::from_secs(5), changes.changed()).await??;
            }
            assert_eq!(edge.problem(LINKS), Some(expected));
            assert_eq!(edge.report()[0].problem, expected, "case {i}");
            assert!(edge.certificate(LINKS).is_none());
        }
        // The last order returned another name in its authorization. The
        // agent must discard it before asking the CA to validate a challenge.
        assert_eq!(directory.ca.orders().len(), 1);
        assert!(directory.ca.validations().is_empty());
        assert_eq!(directory.ca.issued(), 0);
        Ok(())
    }

    #[tokio::test]
    async fn directory_trust_is_local_to_one_service() -> Result<()> {
        let directory = Directory::start(false).await?;
        let other = Directory::start(false).await?;
        let temp = tempfile::tempdir()?;
        let state = StateDir::open(temp.path().join("state"))?;
        // Only the client using this directory's root can receive its 429.
        // Keep it active as the two independent clients try the same URL.
        let mut clients = Vec::new();
        for (roots, expected) in [
            (Some(directory.roots.clone()), "limited"),
            (Some(other.roots), "unreachable"),
            (None, "unreachable"),
        ] {
            let edge = EdgeService::acme_with_roots(
                Client::new("http://127.0.0.1:1")?,
                "test".into(),
                vec![LINKS.into()],
                vec![],
                state.clone(),
                format!("{}/problem/0", directory.base),
                roots,
            )?;
            let mut changes = edge.changes();
            timeout(Duration::from_secs(5), async {
                while edge.problem(LINKS).is_none() {
                    changes.changed().await.unwrap();
                }
            })
            .await?;
            assert_eq!(edge.problem(LINKS), Some(expected));
            clients.push(edge);
        }
        Ok(())
    }

    // A client with no pending order must get no challenge certificate.
    // Test the first response byte since even a stale challenge would fail
    // normal certificate validation in a regular TLS client.
    async fn assert_no_challenge(edge: &Edge, name: &'static str) -> Result<()> {
        let mut config = ClientConfig::builder_with_provider(weirdnet_tls::crypto_provider())
            .with_safe_default_protocol_versions()?
            .with_root_certificates(RootCertStore::empty())
            .with_no_client_auth();
        config.alpn_protocols = vec![b"acme-tls/1".to_vec()];
        let mut tls = ClientConnection::new(Arc::new(config), name.try_into()?)?;
        let mut hello = Vec::new();
        while tls.wants_write() {
            tls.write_tls(&mut hello)?;
        }
        let mut tcp = TcpStream::connect(edge.local_addr()).await?;
        tcp.write_all(&hello).await?;
        assert_eq!(timeout(Duration::from_secs(2), tcp.read(&mut [0])).await??, 0);
        Ok(())
    }

    #[tokio::test]
    async fn corrupt_then_forgotten_account_recovers_without_replacing_live_certs() -> Result<()> {
        let directory = Directory::start(false).await?;
        let url = format!("{}/dir", directory.base);
        let temp = tempfile::tempdir()?;
        let state = StateDir::open(temp.path().join("state"))?;
        let file = format!("acme-{:x}", Sha256::digest(format!("{url}\n")));
        state.write(&file, b"{incomplete")?;
        let read_account = || -> Result<weirdnet_tls::instant_acme::AccountCredentials> {
            Ok(serde_json::from_slice(&state.read(&file)?.unwrap())?)
        };
        let edge = Edge::bind("127.0.0.1:0".parse()?, directory.service(state.clone())?).await?;
        directory.ca.validate_tls_alpn_at(edge.local_addr());
        let wait_for = |names: Vec<&'static str>| {
            let service = edge.service().clone();
            timeout(Duration::from_secs(10), async move {
                let mut changes = service.changes();
                while names.iter().any(|name| service.certificate(name).is_none()) {
                    for name in &names {
                        assert_eq!(service.problem(name), None);
                    }
                    changes.changed().await.unwrap();
                }
            })
        };
        wait_for(vec![LINKS, HY2]).await?;
        let first = read_account()?;
        let live = edge.service().certificate(LINKS).unwrap().0;
        assert_eq!(directory.ca.accounts(), 1);
        directory.forgot.store(true, Ordering::SeqCst);
        let extra = ["one.node.test", "two.node.test"];
        edge.service()
            .replace_managed_hosts(vec![LINKS.into()], vec![HY2.into(), extra[0].into(), extra[1].into()])
            .await?;
        wait_for(extra.to_vec()).await?;
        assert_eq!(directory.ca.accounts(), 2);
        assert_eq!(directory.ca.issued(), 4);
        assert!(first.private_key() == read_account()?.private_key());
        assert_eq!(edge.service().certificate(LINKS).unwrap().0, live);
        edge.shutdown().await?;
        Ok(())
    }

    #[tokio::test]
    async fn concurrent_orders_share_one_account() -> Result<()> {
        let directory = Directory::start(false).await?;
        let temp = tempfile::tempdir()?;
        let state = StateDir::open(temp.path().join("state"))?;
        let edge = Edge::bind("127.0.0.1:0".parse()?, directory.service(state.clone())?).await?;
        directory.ca.validate_tls_alpn_at(edge.local_addr());
        timeout(Duration::from_secs(10), async {
            while [LINKS, HY2]
                .iter()
                .any(|name| edge.service().certificate(name).is_none())
            {
                assert_eq!(edge.service().report()[0].problem, "");
                sleep(Duration::from_millis(10)).await;
            }
        })
        .await?;
        assert_eq!(directory.ca.accounts(), 1);
        assert_eq!(directory.ca.issued(), 2);
        let mut validations = directory.ca.validations();
        validations.sort();
        assert_eq!(
            validations,
            [
                (LINKS.to_owned(), "tls-alpn-01".to_owned()),
                (HY2.to_owned(), "tls-alpn-01".to_owned())
            ]
        );
        let mut trust = RootCertStore::empty();
        trust.add(CertificateDer::from_pem_slice(directory.ca.root_pem().as_bytes())?)?;
        assert!(accepts(&edge, &trust, LINKS, &[b"h2"]).await);
        assert!(!accepts(&edge, &trust, HY2, &[b"h2"]).await);
        for name in [LINKS, HY2] {
            assert_no_challenge(&edge, name).await?;
        }
        edge.shutdown().await?;
        let restored = directory.service(state)?;
        for name in [LINKS, HY2] {
            assert!(restored.certificate(name).is_some());
        }
        Ok(())
    }
}

#[tokio::test]
async fn a_cached_certificate_needs_its_own_name_and_key() -> anyhow::Result<()> {
    let path = tempfile::tempdir()?;
    let state = StateDir::open(path.path().join("state"))?;
    let tls = rcgen::generate_simple_self_signed(vec![LINKS.to_owned()])?;
    let other = rcgen::generate_simple_self_signed(vec![HY2.to_owned()])?;
    let key = tls.signing_key.serialize_pem();
    let cached = |host: &str| format!("acme-{:x}", Sha256::digest(format!("{DIRECTORY}\n{host}")));
    for (host, data) in [
        (LINKS, tls.cert.pem() + &other.signing_key.serialize_pem()),
        (HY2, tls.cert.pem() + &key),
    ] {
        state.write(&cached(host), data.as_bytes())?;
    }
    let svc = service(state.clone(), LINKS, DIRECTORY)?;
    assert!(svc.certificate(LINKS).is_none() && svc.certificate(HY2).is_none());
    drop(svc);
    state.write(&cached(LINKS), (tls.cert.pem() + &key).as_bytes())?;
    let svc = service(state, LINKS, DIRECTORY)?;
    assert_eq!(svc.certificate(LINKS).unwrap().0, tls.cert.pem().as_bytes());
    Ok(())
}
