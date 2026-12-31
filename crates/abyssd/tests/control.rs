mod panel;

use abyss_core::StateDir;
use abyss_panel::Client;
use abyss_protocol::{Report, ReportRole, ReportUser, Snapshot, Traffic};
use abyssd::control::{Runtime, run};
use panel::{accept_request, credentials, respond};
use tokio::{
    net::{TcpListener, TcpStream},
    sync::oneshot,
    time::{Duration, timeout},
};
use uuid::Uuid;

const SNAPSHOT: &str = "snapshot.json";
const FORWARDER: &[u8] = include_bytes!("../../../protocol/v1/testdata/config.forwarder.json");
const ACTIVE: &[u8] = include_bytes!("../../../protocol/v1/testdata/config.active.json");

#[derive(Default)]
struct Engine {
    applied: Vec<u64>,
    quiesced: Vec<u64>,
    delta: u64,
    maintenance: usize,
    fail_once: bool,
    status: Option<abyssd::cli::RuntimeStatus>,
    first_report: Option<Report>,
}

impl Runtime for Engine {
    fn status(&self) -> Option<abyssd::cli::RuntimeStatus> {
        self.status.clone()
    }

    async fn apply(&mut self, snap: &Snapshot) -> anyhow::Result<()> {
        self.applied.push(snap.generation);
        if self.fail_once {
            self.fail_once = false;
            anyhow::bail!("simulated listener failure");
        }
        self.delta = snap.generation;
        Ok(())
    }
    async fn maintain(&mut self) -> anyhow::Result<()> {
        self.maintenance += 1;
        if self.maintenance == 1 {
            anyhow::bail!("simulated renewal failure");
        }
        Ok(())
    }
    async fn quiesce(&mut self) {
        if let Some(&generation) = self.applied.last() {
            self.quiesced.push(generation);
            // The last byte is accounted for during listener shutdown.
            self.delta += 1;
        }
    }
    fn collect(&mut self) -> Report {
        if let Some(report) = self.first_report.take() {
            return report;
        }
        let traffic = Traffic {
            up: std::mem::take(&mut self.delta),
            down: 0,
        };
        let mut report = Report {
            traffic,
            ..Default::default()
        };
        let roles = report.by_role.get_or_insert_default();
        let role = ReportRole { traffic, online: 0 };
        if self.applied.last() == Some(&43) {
            roles.forwarder = Some(role);
        } else {
            roles.exit_node = Some(role);
            if report.traffic.up != 0 {
                report.users.push(ReportUser {
                    id: Uuid::new_v4().to_string(),
                    up: report.traffic.up,
                    ..Default::default()
                });
            }
        }
        report
    }
}

#[tokio::test]
async fn split_reports_count_non_exit_bytes_exactly_once() -> anyhow::Result<()> {
    let mut report = Report::decode(include_bytes!("../../../protocol/v1/testdata/report.several.json"))?;
    let template = report.users.pop().unwrap();
    let per_user = template.up;
    report.users = (1..=20_001)
        .map(|_| ReportUser {
            id: Uuid::new_v4().to_string(),
            ..template.clone()
        })
        .collect();
    let mut engine = Engine {
        first_report: Some(report),
        ..Default::default()
    };
    let split = panel::reports(
        include_bytes!("../../../protocol/v1/testdata/config.several.json"),
        &mut engine,
        2,
    )
    .await?;
    assert_eq!(split.len(), 2);
    assert_eq!(split[0].users.len(), 20_000);
    assert_eq!(split[1].users.len(), 1);
    assert_eq!(split[0].boot_id, split[1].boot_id);
    assert_eq!(split[0].seq + 1, split[1].seq);
    let actual: u64 = split.iter().map(|r| r.traffic.up).sum();
    assert_eq!(actual, per_user * 20_001 + 7_340_032 + 5_000);
    let by_role = split[1].by_role.as_ref().unwrap();
    assert_eq!(by_role.relay.as_ref().unwrap().traffic, Traffic::default());
    assert_eq!(by_role.exit_node.as_ref().unwrap().traffic.up, per_user);
    assert_eq!(split[1].traffic.up, per_user);
    Ok(())
}

async fn pending_pair(listener: &TcpListener, revision: &str) -> (TcpStream, TcpStream, Vec<u8>) {
    let mut poll = None;
    let mut report = None;
    for _ in 0..2 {
        let (conn, path, body) = accept_request(listener).await;
        if path == "/api/node/v1/report" {
            report = Some((conn, body));
        } else {
            assert_eq!(path, format!("/api/node/v1/config?after={revision}"));
            poll = Some(conn);
        }
    }
    let (conn, body) = report.unwrap();
    (poll.unwrap(), conn, body)
}

#[tokio::test]
#[cfg(unix)]
async fn local_reads_sample_live_traffic_during_a_slow_poll_and_report() -> anyhow::Result<()> {
    use abyssd::manager::{Manager, Options};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let tmp = tempfile::tempdir()?;
    let dir = StateDir::open(tmp.path().join("state"))?;
    let panel = TcpListener::bind("127.0.0.1:0").await?;
    let url = format!("http://{}", panel.local_addr()?);
    let auth = credentials(&dir, &url);
    let client = Client::new(&url)?;
    let socket = tmp.path().join("status.sock");
    let status = abyssd::cli::RuntimeStatus::default();
    let _endpoint = abyssd::cli::Server::bind(&dir, &socket, status.clone())?;
    let http = reqwest::Client::builder()
        .no_proxy()
        .unix_socket(socket)
        .timeout(Duration::from_secs(1))
        .build()?;
    let mut manager = Manager::new(
        dir.clone(),
        Options {
            listen: "127.0.0.1".parse()?,
            edge_port: 443,
            lab_private: true,
            acme_directory: None,
            status,
        },
        Some(client.clone()),
    )?;
    let origin = TcpListener::bind("127.0.0.1:0").await?;
    let mut config = Snapshot::decode(include_bytes!("../../../protocol/v1/testdata/config.several.json"))?;
    let node = config.node.as_mut().unwrap();
    node.roles.retain(|role| role != "relay");
    node.relay = None;
    let held = TcpListener::bind("127.0.0.1:0").await?;
    let inbound = node.inbound.as_mut().unwrap();
    inbound.port = held.local_addr()?.port();
    let path = node.forward.as_mut().unwrap().as_mut().unwrap();
    let port = TcpListener::bind("127.0.0.1:0").await?.local_addr()?.port();
    path.port = port;
    path.upstream.address = "127.0.0.1".into();
    path.upstream.port = origin.local_addr()?.port();
    drop(held);
    let (stop, wait) = oneshot::channel();
    let daemon = run(client, &dir, auth, &mut manager, async {
        let _ = wait.await;
    });
    let server = async {
        let (mut initial, _, _) = accept_request(&panel).await;
        respond(&mut initial, 200, &config.encode()?).await;
        let (mut poll, mut receipt, body) = pending_pair(&panel, &config.revision).await;
        let first = Report::decode(&body)?;
        assert_eq!(first.traffic, Traffic::default());
        let inbound = config.node.as_ref().unwrap().inbound.as_ref().unwrap();
        let proxy = abyss_proxy::Client {
            server: "127.0.0.1".into(),
            port: inbound.port,
            name: inbound.server_names[0].clone(),
            uuid: config.users[0].uuid.parse()?,
            carrier: abyss_proxy::Carrier::Reality {
                public_key: abyss_proxy::decode_key(&first.inbound.public_key)?,
                short_id: inbound.short_ids[0].clone(),
            },
        };
        let mut exit = proxy
            .connect(abyss_proxy::Target {
                host: "127.0.0.1".into(),
                port: origin.local_addr()?.port(),
            })
            .await?;
        exit.write_all(b"a").await?;
        exit.flush().await?;
        let (mut target, _) = origin.accept().await?;
        assert_eq!(target.read_u8().await?, b'a');
        target.write_all(b"b").await?;
        assert_eq!(exit.read_u8().await?, b'b');
        let users = http.get("http://unix/v1/users").send().await?.bytes().await?;
        let users: Vec<abyssd::cli::User> = serde_json::from_slice(&users)?;
        assert_eq!(users.len(), 1);
        assert_eq!(users[0].id, config.users[0].id);
        assert_eq!((users[0].up, users[0].down, users[0].connections), (1, 1, 1));
        let mut forward = TcpStream::connect(("127.0.0.1", port)).await?;
        forward.write_all(b"cd").await?;
        let (mut other, _) = origin.accept().await?;
        let mut bytes = [0; 2];
        other.read_exact(&mut bytes).await?;
        other.write_all(&bytes).await?;
        forward.read_exact(&mut bytes).await?;
        assert_eq!(&bytes, b"cd");
        for _ in 0..2 {
            let doc = http.get("http://unix/v1/status").send().await?.bytes().await?;
            let status: serde_json::Value = serde_json::from_slice(&doc)?;
            assert_eq!(status["up"], 3);
            assert_eq!(status["down"], 3);
            assert_eq!(status["roles"][0]["up"], 1);
            assert_eq!(status["roles"][1]["down"], 2);
            assert_eq!(status["connections"], 2);
            assert_eq!(status["runtime"]["online"], 2);
            assert_eq!(status["pending_users"], 1);
            assert_eq!(status["report_seq"], 1);
            assert_eq!(status["report_in_flight"], true);
        }
        // Release both outstanding HTTP requests. Every byte observed by the
        // socket is still due in exactly one subsequent traffic report.
        config.generation += 1;
        config.revision = "0c1d2e3f.8".into();
        respond(&mut receipt, 204, &[]).await;
        respond(&mut poll, 200, &config.encode()?).await;
        let (_poll, mut receipt, body) = pending_pair(&panel, &config.revision).await;
        let report = Report::decode(&body)?;
        assert_eq!(report.seq, 2);
        assert_eq!(report.traffic, Traffic { up: 3, down: 3 });
        assert_eq!(report.users.len(), 1);
        assert_eq!((report.users[0].up, report.users[0].down), (1, 1));
        assert_eq!(
            report.by_role.unwrap().forwarder.unwrap().traffic,
            Traffic { up: 2, down: 2 }
        );
        respond(&mut receipt, 204, &[]).await;
        stop.send(()).unwrap();
        loop {
            let (mut conn, _, bytes) = accept_request(&panel).await;
            respond(&mut conn, 204, &[]).await;
            let report = Report::decode(&bytes)?;
            if report.seq == 3 {
                assert_eq!(report.traffic, Traffic::default());
                assert!(report.users.is_empty());
                break;
            }
        }
        Ok::<_, anyhow::Error>(())
    };
    let (result, test) = timeout(Duration::from_secs(10), async { tokio::join!(daemon, server) }).await?;
    result?;
    test
}

#[tokio::test]
async fn returning_to_a_node_cannot_restart_departure_retries() -> anyhow::Result<()> {
    let root = tempfile::tempdir()?;
    let state = StateDir::open(root.path().join("state"))?;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let url = format!("http://{}", listener.local_addr()?);
    let auth = credentials(&state, &url);
    let mut engine = Engine::default();
    let (stop, wait) = oneshot::channel();
    let daemon = run(Client::new(&url)?, &state, auth, &mut engine, async {
        let _ = wait.await;
    });
    let server = async {
        let (mut initial, path, _) = accept_request(&listener).await;
        assert_eq!(path, "/api/node/v1/config");
        respond(&mut initial, 200, ACTIVE).await;
        let (mut poll_a, _held, first) = pending_pair(&listener, "0b0f6f0e.42").await;
        respond(&mut poll_a, 200, FORWARDER).await;
        let (mut poll_b, mut final_attempt, repeated) = pending_pair(&listener, "4d3c2b1a.43").await;
        assert_eq!(first, repeated);
        respond(&mut poll_b, 200, ACTIVE).await;
        let (_poll, path, _) = accept_request(&listener).await;
        assert_eq!(path, "/api/node/v1/config?after=0b0f6f0e.42");
        respond(&mut final_attempt, 503, &[]).await;
        for (seq, generation, up) in [(2, 42, 1), (3, 43, 44), (4, 42, 42)] {
            let (mut conn, path, body) = accept_request(&listener).await;
            assert_eq!(path, "/api/node/v1/report");
            let report = Report::decode(&body).unwrap();
            assert_eq!(
                (report.seq, report.generation, report.traffic.up),
                (seq, generation, up)
            );
            respond(&mut conn, 204, &[]).await;
        }
        stop.send(()).unwrap();
        loop {
            let (mut conn, _, body) = accept_request(&listener).await;
            let seq = Report::decode(&body).unwrap().seq;
            respond(&mut conn, 204, &[]).await;
            if seq >= 5 {
                break;
            }
        }
    };
    let (result, ()) = timeout(Duration::from_secs(15), async { tokio::join!(daemon, server) }).await?;
    result?;
    assert_eq!(engine.applied, [42, 43, 42]);
    Ok(())
}

#[tokio::test]
async fn move_with_a_lower_generation_then_retry_a_lost_report() {
    let root = tempfile::tempdir().unwrap();
    let dir = StateDir::open(root.path().join("state")).unwrap();
    dir.write(SNAPSHOT, FORWARDER).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let auth = credentials(&dir, &url);
    let mut engine = Engine::default();
    let (finish, stopping) = oneshot::channel::<()>();
    let daemon = run(Client::new(&url).unwrap(), &dir, auth, &mut engine, async {
        stopping.await.unwrap();
    });
    let server = async {
        let mut finish = Some(finish);
        let mut bodies = Vec::new();
        let mut polls = 0;
        loop {
            let (mut conn, path, body) = accept_request(&listener).await;
            if path == "/api/node/v1/report" {
                bodies.push(body);
                let status = if bodies.len() == 2 { 503 } else { 204 };
                respond(&mut conn, status, b"").await;
                if bodies.len() == 4 {
                    finish.take().unwrap().send(()).unwrap();
                }
                if bodies.len() == 5 {
                    return bodies;
                }
            } else {
                if polls == 0 {
                    assert_eq!(path, "/api/node/v1/config");
                    respond(&mut conn, 200, ACTIVE).await;
                } else {
                    assert_eq!(path, "/api/node/v1/config?after=0b0f6f0e.42");
                    respond(&mut conn, 204, b"").await;
                }
                polls += 1;
            }
        }
    };
    let (result, bodies) = timeout(Duration::from_secs(10), async { tokio::join!(daemon, server) })
        .await
        .unwrap();
    result.unwrap();
    assert_eq!(engine.applied, [43, 42]);
    assert_eq!(engine.quiesced, [43, 42]);
    assert!(engine.maintenance >= 1);
    assert_eq!(bodies[1], bodies[2], "retry must keep exactly the same deltas");
    let reports = bodies
        .iter()
        .map(|raw| Report::decode(raw).unwrap())
        .collect::<Vec<_>>();
    assert_eq!(reports[0].generation, 43);
    assert_eq!(reports[0].traffic.up, 44);
    assert_eq!(reports[1].generation, 42);
    assert_eq!(reports[1].traffic.up, 42);
    assert_ne!(reports[0].node_id, reports[1].node_id);
    assert!(reports.iter().all(|r| r.boot_id == reports[0].boot_id));
    assert!(reports.iter().all(|r| r.host == reports[0].host));
    assert_eq!(reports[0].seq, 1);
    assert_eq!(reports[1].seq, 2);
    assert_eq!(reports[3].seq, 3);
    let saved = dir.read(SNAPSHOT).unwrap().unwrap();
    assert_eq!(Snapshot::decode(&saved).unwrap(), Snapshot::decode(ACTIVE).unwrap());
}

#[tokio::test]
async fn a_failed_listener_is_retried_without_another_revision() {
    let root = tempfile::tempdir().unwrap();
    let dir = StateDir::open(root.path().join("state")).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let auth = credentials(&dir, &url);
    let mut engine = Engine {
        fail_once: true,
        ..Default::default()
    };
    let (finish, stopping) = oneshot::channel::<()>();
    let daemon = run(Client::new(&url).unwrap(), &dir, auth, &mut engine, async {
        stopping.await.unwrap();
    });
    let server = async {
        let mut finish = Some(finish);
        loop {
            let (mut conn, path, body) = accept_request(&listener).await;
            if path == "/api/node/v1/report" {
                let report = Report::decode(&body).unwrap();
                assert_eq!(report.generation, 42);
                respond(&mut conn, 204, b"").await;
                if let Some(tx) = finish.take() {
                    tx.send(()).unwrap();
                } else {
                    break;
                }
            } else if path.contains('?') {
                respond(&mut conn, 204, b"").await;
            } else {
                respond(&mut conn, 200, ACTIVE).await;
            }
        }
    };
    let (result, ()) = timeout(Duration::from_secs(10), async { tokio::join!(daemon, server) })
        .await
        .unwrap();
    result.unwrap();
    assert_eq!(engine.applied, [42, 42]);
}

#[tokio::test]
async fn refused_logs_retry_the_same_report_and_pause_the_next_sixty() -> anyhow::Result<()> {
    let root = tempfile::tempdir()?;
    let dir = StateDir::open(root.path().join("state"))?;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let url = format!("http://{}", listener.local_addr()?);
    let auth = credentials(&dir, &url);
    let mut engine = Engine::default();
    let (finish, stop) = oneshot::channel();
    let daemon = run(Client::new(&url)?, &dir, auth, &mut engine, async {
        let _ = stop.await;
    });
    let server = async {
        let (mut first, _, _) = accept_request(&listener).await;
        respond(&mut first, 200, ACTIVE).await;
        let mut config = Snapshot::decode(ACTIVE).unwrap();
        for index in 0..=61 {
            let (mut poll, mut response, body) = pending_pair(&listener, &config.revision).await;
            let mut r = Report::decode(&body).unwrap();
            assert_eq!(r.seq, index + 1);
            assert_eq!(r.traffic.up, r.generation);
            match index {
                0 => {
                    assert!(!r.logs.is_empty());
                    for log in &r.logs {
                        assert!(log.at > 0 && log.text.encode_utf16().count() <= 500);
                        assert!(!log.text.contains(&config.users[0].id) && !log.text.contains(&config.users[0].uuid));
                    }
                    respond(&mut response, 413, &[]).await;
                    let (retry, path, data) = accept_request(&listener).await;
                    assert_eq!(path, "/api/node/v1/report");
                    r.logs.clear();
                    assert_eq!(Report::decode(&data).unwrap(), r);
                    response = retry;
                }
                61 => assert!(r.logs.first().unwrap().text.starts_with("earlier log lines left out")),
                _ => assert!(r.logs.is_empty()),
            }
            respond(&mut response, 204, &[]).await;
            if index == 61 {
                break;
            }
            config.generation += 1;
            config.revision = format!("0b0f6f0e.{}", config.generation);
            respond(&mut poll, 200, &config.encode().unwrap()).await;
        }
        finish.send(()).unwrap();
        let (mut final_report, _, _) = accept_request(&listener).await;
        respond(&mut final_report, 204, &[]).await;
    };
    let (result, ()) = timeout(Duration::from_secs(30), async { tokio::join!(daemon, server) }).await?;
    result
}

#[tokio::test]
async fn enrolled_node_serves_edge_and_forwarder_on_the_same_socket() -> anyhow::Result<()> {
    use abyssd::manager::{Manager, Options};
    let root = tempfile::tempdir()?;
    let dir = StateDir::open(root.path().join("state"))?;
    let panel = TcpListener::bind("127.0.0.1:0").await?;
    let url = format!("http://{}", panel.local_addr()?);
    let _auth = credentials(&dir, &url);
    let target = TcpListener::bind("127.0.0.1:0").await?;
    let port = TcpListener::bind("127.0.0.1:0").await?.local_addr()?.port();
    let mut config = Snapshot::decode(FORWARDER)?;
    let name = "links.example.org";
    let (chain, key) = abyss_proxy::Hysteria::self_signed(name)?;
    dir.write("tls.pem", &chain)?;
    dir.write("tls.key", &key)?;
    let f = config
        .node
        .as_mut()
        .unwrap()
        .forward
        .as_mut()
        .unwrap()
        .as_mut()
        .unwrap();
    f.port = port;
    f.upstream.address = "127.0.0.1".into();
    f.upstream.port = target.local_addr()?.port();
    let mut mgr = Manager::new(
        dir,
        Options {
            listen: "127.0.0.1".parse()?,
            edge_port: port,
            lab_private: true,
            acme_directory: None,
            status: Default::default(),
        },
        Some(Client::new(&url)?),
    )?;
    mgr.apply(&config).await?;
    let mut client = TcpStream::connect(("127.0.0.1", port)).await?;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    client.write_all(b"x").await?;
    let (mut upstream, _) = timeout(Duration::from_secs(5), target.accept()).await??;
    assert_eq!(upstream.read_u8().await?, b'x');
    let node = config.node.as_mut().unwrap();
    node.role.clear();
    node.roles = vec!["forwarder".into(), "edge".into()];
    node.edge = Some(abyss_protocol::Edge {
        hosts: vec![name.into()],
    });
    mgr.apply(&config).await?;
    assert!(mgr.collect().inbound.listening);
    let http = reqwest::Client::builder()
        .no_proxy()
        .add_root_certificate(reqwest::Certificate::from_pem(&chain)?)
        .resolve(name, ("127.0.0.1".parse::<std::net::IpAddr>()?, port).into())
        .timeout(Duration::from_secs(5))
        .build()?;
    let r = http.get(format!("https://{name}:{port}/not-a-link")).send().await?;
    assert_eq!(r.status(), 404);
    upstream.write_all(b"a").await?;
    assert_eq!(client.read_u8().await?, b'a');
    let mut new = TcpStream::connect(("127.0.0.1", port)).await?;
    new.write_all(b"b").await?;
    let (mut other, _) = timeout(Duration::from_secs(5), target.accept()).await??;
    assert_eq!(other.read_u8().await?, b'b');
    let node = config.node.as_mut().unwrap();
    node.roles.clear();
    node.role = "forwarder".into();
    node.edge = None;
    mgr.apply(&config).await?;
    upstream.write_all(b"c").await?;
    assert_eq!(client.read_u8().await?, b'c');
    mgr.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn an_unreadable_unwritable_cache_does_not_prevent_serving_the_panel_snapshot() -> anyhow::Result<()> {
    let root = tempfile::tempdir()?;
    let state = StateDir::open(root.path().join("state"))?;
    // A directory cannot be read as an ordinary file or replaced by rename,
    // even when this test runs as root.
    std::fs::create_dir(root.path().join("state").join(SNAPSHOT))?;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let url = format!("http://{}", listener.local_addr()?);
    let auth = credentials(&state, &url);
    let mut engine = Engine::default();
    let (stop, wait) = oneshot::channel();
    let daemon = run(Client::new(&url)?, &state, auth, &mut engine, async {
        let _ = wait.await;
    });
    let server = async {
        let (mut start, path, _) = accept_request(&listener).await;
        assert_eq!(path, "/api/node/v1/config");
        respond(&mut start, 200, ACTIVE).await;
        let (_poll, mut response, body) = pending_pair(&listener, "0b0f6f0e.42").await;
        let report = Report::decode(&body).unwrap();
        assert_eq!(report.generation, 42);
        assert!(report.logs.iter().any(|l| l.text == "cached snapshot unreadable"));
        assert!(report.logs.iter().any(|l| l.text.starts_with("snapshot not cached")));
        respond(&mut response, 204, &[]).await;
        stop.send(()).unwrap();
        loop {
            let (mut conn, _, body) = accept_request(&listener).await;
            respond(&mut conn, 204, &[]).await;
            if Report::decode(&body).unwrap().seq == 2 {
                break;
            }
        }
    };
    let (result, ()) = timeout(Duration::from_secs(10), async { tokio::join!(daemon, server) }).await?;
    result?;
    assert_eq!(engine.applied, [42]);
    Ok(())
}

#[tokio::test]
async fn rejoin_wakes_both_unauthorized_requests_and_preserves_frozen_usage() -> anyhow::Result<()> {
    let root = tempfile::tempdir()?;
    let state = StateDir::open(root.path().join("state"))?;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let url = format!("http://{}", listener.local_addr()?);
    let auth = credentials(&state, &url);
    let mut replacement = auth.clone();
    replacement.bearer = format!("abyss-mk1-{}-{}", auth.machine_id, "z".repeat(43));
    assert_ne!(replacement.bearer, auth.bearer);
    let mut engine = Engine::default();
    let (stop, wait) = oneshot::channel();
    let daemon = run(Client::new(&url)?, &state, auth, &mut engine, async {
        let _ = wait.await;
    });
    let server = async {
        let (mut conn, _, _) = accept_request(&listener).await;
        respond(&mut conn, 200, ACTIVE).await;
        let mut first = None;
        for _ in 0..3 {
            let (mut poll, mut report, body) = pending_pair(&listener, "0b0f6f0e.42").await;
            assert_eq!(&body, first.get_or_insert_with(|| body.clone()));
            respond(&mut poll, 401, &[]).await;
            respond(&mut report, 401, &[]).await;
        }
        // The third backoff is 3.2–4.8 seconds. Rotate after both have
        // entered it. Both should resume at the next one-second file check.
        tokio::time::sleep(Duration::from_millis(100)).await;
        state
            .write("credentials.json", &serde_json::to_vec(&replacement).unwrap())
            .unwrap();
        let (_poll, mut report) = timeout(Duration::from_millis(2500), async {
            let mut report = None;
            let mut poll = None;
            for _ in 0..2 {
                let (conn, path, body, token) = panel::authenticated_request(&listener).await;
                assert_eq!(token, replacement.bearer);
                if path.ends_with("/report") {
                    assert_eq!(Some(&body), first.as_ref());
                    report = Some(conn);
                } else {
                    assert_eq!(path, "/api/node/v1/config?after=0b0f6f0e.42");
                    poll = Some(conn);
                }
            }
            (poll.unwrap(), report.unwrap())
        })
        .await
        .expect("a repeated join did not wake both requests");
        respond(&mut report, 204, &[]).await;
        let (mut next, _, body) = accept_request(&listener).await;
        assert_eq!(Report::decode(&body).unwrap().seq, 2);
        respond(&mut next, 204, &[]).await;
        stop.send(()).unwrap();
        loop {
            let (mut conn, _, body) = accept_request(&listener).await;
            respond(&mut conn, 204, &[]).await;
            if Report::decode(&body).unwrap().seq == 3 {
                break;
            }
        }
    };
    let (result, ()) = timeout(Duration::from_secs(15), async { tokio::join!(daemon, server) }).await?;
    result
}

#[tokio::test]
async fn report_log_levels_keep_silent_services_quiet_and_show_acceptance_in_debug() -> anyhow::Result<()> {
    for level in ["error", "debug"] {
        let mut engine = Engine {
            status: Some(abyssd::cli::RuntimeStatus::new(level.into())),
            ..Default::default()
        };
        // The first maintenance fails with a warning. The next report
        // follows immediately after a successful retry of the first.
        let root = tempfile::tempdir()?;
        let state = StateDir::open(root.path().join("state"))?;
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let url = format!("http://{}", listener.local_addr()?);
        let auth = credentials(&state, &url);
        let (stop, wait) = oneshot::channel();
        let daemon = run(Client::new(&url)?, &state, auth, &mut engine, async {
            let _ = wait.await;
        });
        let server = async {
            let (mut start, _, _) = accept_request(&listener).await;
            respond(&mut start, 200, ACTIVE).await;
            let (_poll, mut response, body) = pending_pair(&listener, "0b0f6f0e.42").await;
            let first = Report::decode(&body).unwrap();
            assert_eq!(first.logs.is_empty(), level == "error");
            respond(&mut response, 503, &[]).await;
            let (mut retry, _, repeated) = accept_request(&listener).await;
            assert_eq!(repeated, body);
            respond(&mut retry, 204, &[]).await;
            let (mut next, _, body) = accept_request(&listener).await;
            let second = Report::decode(&body).unwrap();
            assert_eq!(second.logs.is_empty(), level == "error");
            if level == "debug" {
                assert!(
                    second
                        .logs
                        .iter()
                        .any(|l| l.level == "debug" && l.text.contains("report accepted seq=1"))
                );
                assert!(second.logs.iter().any(|l| l.level == "warn" && l.text.contains("503")));
            }
            respond(&mut next, 204, &[]).await;
            stop.send(()).unwrap();
            loop {
                let (mut conn, _, body) = accept_request(&listener).await;
                respond(&mut conn, 204, &[]).await;
                if Report::decode(&body).unwrap().seq == 3 {
                    break;
                }
            }
        };
        let (result, ()) = timeout(Duration::from_secs(10), async { tokio::join!(daemon, server) }).await?;
        result?;
    }
    Ok(())
}
