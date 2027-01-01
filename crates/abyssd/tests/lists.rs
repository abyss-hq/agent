//! The lab maps a public-looking destination to a local route inside an
//! isolated namespace. No exception to the production address policy.
#![cfg(target_os = "linux")]
use abyss_core::StateDir;
use abyss_protocol::Snapshot;
use abyss_proxy::Hysteria;
use abyssd::{
    control::Runtime,
    manager::{Manager, Options},
};
use anyhow::Result;
use rustls::{
    ServerConfig,
    pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
};
use sha2::{Digest, Sha256};
use std::{
    env, fs,
    sync::Arc,
    time::{Duration, SystemTime},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
    time::{sleep, timeout},
};
use tokio_rustls::TlsAcceptor;

const HOST: &str = "lists.example.org";
const LOCAL: &str = "11.0.0.8";
const BODY: &[u8] = b"alpha.example\nbravo.example\ncharlie.example\ndelta.example\n";

#[tokio::test]
#[ignore = "requires an isolated netns and hosts file, see docs/lists.md"]
async fn conditional_https_lists() -> Result<()> {
    assert_ne!(fs::read_link("/proc/self/ns/net")?, fs::read_link("/proc/1/ns/net")?);
    let tmp = tempfile::tempdir()?;
    let Some(cert) = env::var_os("ABYSS_LIST_TEST_CERT") else {
        let (cert, key) = Hysteria::self_signed(HOST)?;
        let file = tmp.path().join("ca.pem");
        fs::write(&file, cert)?;
        fs::write(file.with_extension("key"), key)?;
        let result = std::process::Command::new(env::current_exe()?)
            .args(["--ignored", "--exact", "conditional_https_lists", "--nocapture"])
            .env("SSL_CERT_FILE", &file)
            .env("ABYSS_LIST_TEST_CERT", &file)
            .status()?;
        assert!(result.success());
        return Ok(());
    };
    let file = std::path::PathBuf::from(cert);
    let tls = ServerConfig::builder_with_provider(Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(
            vec![CertificateDer::from_pem_file(&file)?],
            PrivateKeyDer::from_pem_file(file.with_extension("key"))?,
        )?;
    let tls = TlsAcceptor::from(Arc::new(tls));
    let server = TcpListener::bind((LOCAL, 0)).await?;
    let url = format!("https://{HOST}:{}/blocked", server.local_addr()?.port());
    let state = StateDir::open(tmp.path().join("node"))?;
    let cache = state.subdir("lists")?;
    let name = format!("{}.txt", &format!("{:x}", Sha256::digest(&url))[..32]);
    let mut snapshot = Snapshot::decode(include_bytes!("../../../protocol/v1/testdata/config.site-rules.json"))?;
    let entry = snapshot.node.as_mut().unwrap().inbound.as_mut().unwrap();
    entry.port = TcpListener::bind("127.0.0.1:0").await?.local_addr()?.port();
    entry.outbound.site_rules.truncate(1);
    entry.outbound.site_rules[0].lists = vec![url];
    let mut mgr = Manager::new(
        state,
        Options {
            listen: "127.0.0.1".parse()?,
            edge_port: 443,
            lab_private: false,
            monitor: false,
            acme_directory: None,
            status: Default::default(),
        },
        None,
    )?;
    let serve = |reply: String, conditional: bool| {
        let server = &server;
        let tls = &tls;
        async move {
            let (socket, _) = server.accept().await?;
            let mut socket = tls.accept(socket).await?;
            let mut head = vec![];
            while !head.ends_with(b"\r\n\r\n") {
                head.push(socket.read_u8().await?);
                assert!(head.len() < 16384);
            }
            let head = String::from_utf8(head)?.to_lowercase();
            assert_eq!(head.contains("if-none-match: \"v1\""), conditional);
            assert_eq!(
                head.contains("if-modified-since: wed, 30 dec 2026 12:00:00 gmt"),
                conditional
            );
            socket.write_all(reply.as_bytes()).await?;
            socket.flush().await?;
            Ok::<_, anyhow::Error>(())
        }
    };
    let good = format!(
        "200 OK\r\nETag: \"v1\"\r\nLast-Modified: Wed, 30 Dec 2026 12:00:00 GMT\r\nContent-Length: {}\r\n\r\n{}",
        BODY.len(),
        std::str::from_utf8(BODY)?
    );
    let cases = [
        (good, ""),
        ("304 Not Modified\r\n\r\n".into(), ""),
        ("200 OK\r\nContent-Length: 10\r\n\r\na.example\n".into(), "shrunk"),
        (
            "307 Temporary Redirect\r\nLocation: https://127.0.0.1/bad\r\n\r\n".into(),
            "refused",
        ),
    ];
    for (i, (reply, problem)) in cases.into_iter().enumerate() {
        if i > 0 {
            fs::File::open(tmp.path().join("node/lists").join(&name))?
                .set_modified(SystemTime::now() - Duration::from_secs(90000))?;
        }
        mgr.apply(&snapshot).await?;
        timeout(Duration::from_secs(4), serve(format!("HTTP/1.1 {reply}"), i > 0)).await??;
        timeout(Duration::from_secs(4), async {
            loop {
                let report = mgr.collect();
                let entry = &report.block_lists[0];
                if (!problem.is_empty() && !entry.problem.is_empty())
                    || (problem.is_empty()
                        && entry.loaded
                            > SystemTime::now()
                                .duration_since(SystemTime::UNIX_EPOCH)
                                .unwrap()
                                .as_secs()
                                - 300)
                {
                    assert_eq!(entry.problem, problem);
                    assert_eq!(entry.names, 4);
                    break;
                }
                sleep(Duration::from_millis(15)).await;
            }
        })
        .await?;
        assert!(cache.read(&name)?.unwrap().ends_with(BODY));
        mgr.shutdown().await;
    }
    Ok(())
}
