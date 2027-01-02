//! A device proves its name through the panel, which has the DNS.
use abyss_core::StateDir;
use abyss_node::edge::Certificate;
use abyss_panel::Client;
use anyhow::{Context, Result};
use std::{
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
    time::timeout,
};
use weirdnet_tls::{
    challenge::{DnsChallenge, DnsRecord},
    testing::{MockCa, MockDns},
};

const NAME: &str = "laptop.k7qmz2.devices.example";

/// A panel that knows its device by the bearer, and what it was asked.
struct Panel {
    url: String,
    asked: Arc<Mutex<Vec<String>>>,
}

async fn panel(dns: Arc<MockDns>, status: u16) -> Result<Panel> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let url = format!("http://{}", listener.local_addr()?);
    let asked = Arc::new(Mutex::new(Vec::new()));
    let log = asked.clone();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let mut head = Vec::new();
            while !head.ends_with(b"\r\n\r\n") {
                let Ok(byte) = stream.read_u8().await else { break };
                head.push(byte);
            }
            let head = String::from_utf8_lossy(&head).to_lowercase();
            let length = head.lines().find_map(|line| line.strip_prefix("content-length: "));
            let mut body = vec![0; length.and_then(|n| n.parse().ok()).unwrap_or(0)];
            let _ = stream.read_exact(&mut body).await;
            let body: serde_json::Value = serde_json::from_slice(&body).unwrap_or_default();
            assert!(head.contains("authorization: bearer device-bearer\r\n"), "{head}");
            log.lock()
                .unwrap()
                .push(head.lines().next().unwrap_or_default().to_owned());
            if status == 204 {
                let record = DnsRecord::new(NAME, body["value"].as_str().unwrap_or_default());
                let _ = match head.starts_with("put ") {
                    true => dns.present(&record).await,
                    false => dns.cleanup(&record).await,
                };
            }
            let answer = format!("HTTP/1.1 {status} Answer\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
            let _ = stream.write_all(answer.as_bytes()).await;
        }
    });
    Ok(Panel { url, asked })
}

fn order(ca: &MockCa, panel: &Panel, state: &StateDir, name: &str) -> Result<Certificate> {
    Ok(Certificate::with_client(
        name,
        state.clone(),
        MockCa::DIRECTORY,
        Client::new(&panel.url)?,
        "device-bearer",
        (ca.client().into(), Duration::ZERO),
    )?)
}

async fn settled(certificate: &Certificate) -> Result<()> {
    let mut changes = certificate.changes();
    timeout(Duration::from_secs(10), async {
        while certificate.tls().is_none() && certificate.problem().is_none() {
            changes.changed().await?;
        }
        anyhow::Ok(())
    })
    .await
    .context("nothing happened")?
}

fn certificates(state: &StateDir) -> Result<Vec<String>> {
    Ok(state
        .files()?
        .into_iter()
        .filter(|file| file.starts_with("expose-"))
        .collect())
}

#[tokio::test]
async fn the_panel_publishes_the_proof_and_the_certificate_is_kept() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let state = StateDir::open(dir.path().join("state"))?;
    let (ca, dns) = (MockCa::new(), Arc::new(MockDns::new()));
    ca.validate_dns01_with(dns.clone());
    let panel = panel(dns.clone(), 204).await?;

    let first = order(&ca, &panel, &state, NAME)?;
    settled(&first).await?;
    assert_eq!(first.problem(), None);
    let tls = first.tls().context("no certificate")?;
    assert_eq!(tls.alpn_protocols, [b"http/1.1"]);
    assert!(first.until() > Some(abyss_core::now()));
    assert_eq!(ca.orders()[0].names, [NAME]);
    // The name of the record is for the panel to know.
    assert_eq!(
        *panel.asked.lock().unwrap(),
        [
            "put /api/node/v1/devices/challenge http/1.1",
            "delete /api/node/v1/devices/challenge http/1.1"
        ]
    );
    drop(first);

    // The next start finds it, and asks nobody.
    let kept = certificates(&state)?;
    assert_eq!(kept.len(), 1);
    let second = order(&ca, &panel, &state, NAME)?;
    assert!(second.tls().is_some());
    assert_eq!(ca.orders().len(), 1);
    drop(second);

    // Another name leaves nothing of the earlier one behind.
    let renamed = order(&ca, &panel, &state, "desk.k7qmz2.devices.example")?;
    assert!(renamed.tls().is_none());
    assert!(!certificates(&state)?.contains(&kept[0]));
    Ok(())
}

#[tokio::test]
async fn a_panel_that_refuses_is_told_apart_from_the_ca() -> Result<()> {
    for (status, problem) in [(404, "disabled"), (409, "disabled"), (502, "panel")] {
        let dir = tempfile::tempdir()?;
        let state = StateDir::open(dir.path().join("state"))?;
        let (ca, dns) = (MockCa::new(), Arc::new(MockDns::new()));
        ca.validate_dns01_with(dns.clone());
        let panel = panel(dns, status).await?;
        let certificate = order(&ca, &panel, &state, NAME)?;
        settled(&certificate).await?;
        assert!(certificate.tls().is_none());
        assert_eq!(certificate.problem(), Some(problem), "{status}");
        assert!(certificates(&state)?.is_empty());
    }

    // The panel does its part, and the CA does not find the name proven.
    let dir = tempfile::tempdir()?;
    let state = StateDir::open(dir.path().join("state"))?;
    let (ca, dns) = (MockCa::new(), Arc::new(MockDns::new()));
    ca.validate_dns01_with(dns.clone());
    ca.set_fail(true);
    let panel = panel(dns, 204).await?;
    let certificate = order(&ca, &panel, &state, NAME)?;
    settled(&certificate).await?;
    let problem = certificate.problem().context("no problem")?;
    assert!(!["disabled", "panel"].contains(&problem), "{problem}");
    Ok(())
}
