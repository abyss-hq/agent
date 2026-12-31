//! Loopback Node API used by the control and host integration tests.
use abyss_core::StateDir;
use abyss_panel::{Client, Credentials};
use abyss_protocol::Report;
use abyssd::control::{Runtime, run};
use serde_json::json;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::oneshot,
    time::{Duration, timeout},
};

// Stopping cancels the concurrent config poll. The HTTP client may already
// have connected but sent no request, which is a valid TCP close.
pub async fn accept_request(listener: &TcpListener) -> (TcpStream, String, Vec<u8>) {
    let (conn, path, body, _) = authenticated_request(listener).await;
    (conn, path, body)
}

pub async fn authenticated_request(listener: &TcpListener) -> (TcpStream, String, Vec<u8>, String) {
    loop {
        let (mut conn, _) = listener.accept().await.unwrap();
        match conn.peek(&mut [0]).await {
            Ok(0) => continue,
            Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => continue,
            Err(e) => panic!("reading HTTP request: {e}"),
            Ok(_) => {
                let (path, body, bearer) = request(&mut conn).await;
                return (conn, path, body, bearer);
            }
        }
    }
}

async fn request(conn: &mut TcpStream) -> (String, Vec<u8>, String) {
    let mut header = Vec::new();
    while !header.ends_with(b"\r\n\r\n") {
        header.push(conn.read_u8().await.unwrap());
        assert!(header.len() < 16384);
    }
    let head = String::from_utf8(header).unwrap();
    let len = head
        .lines()
        .filter_map(|line| line.split_once(": "))
        .find(|(h, _)| h.eq_ignore_ascii_case("content-length"))
        .map_or(0, |(_, v)| v.parse::<usize>().unwrap());
    let mut body = vec![0; len];
    conn.read_exact(&mut body).await.unwrap();
    let bearer = head
        .lines()
        .filter_map(|line| line.split_once(": "))
        .find(|(name, _)| name.eq_ignore_ascii_case("authorization"))
        .and_then(|(_, auth)| auth.strip_prefix("Bearer "))
        .expect("missing bearer");
    (head.split_whitespace().nth(1).unwrap().into(), body, bearer.to_owned())
}

pub async fn respond(conn: &mut TcpStream, status: u16, body: &[u8]) {
    let head = format!(
        "HTTP/1.1 {status} API\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    conn.write_all(head.as_bytes()).await.unwrap();
    conn.write_all(body).await.unwrap();
}

pub fn credentials(state: &StateDir, url: &str) -> Credentials {
    let mut value: serde_json::Value = serde_json::from_slice(include_bytes!(
        "../../../../protocol/v1/testdata/enroll-response.machine.json"
    ))
    .unwrap();
    value["url"] = json!(url);
    value["token_sha256"] = json!("0".repeat(64));
    state
        .write("credentials.json", &serde_json::to_vec(&value).unwrap())
        .unwrap();
    Credentials::load(state).unwrap()
}

/// Drive the control loop through the first n reports and acknowledge shutdown.
pub async fn reports(config: &[u8], runtime: &mut impl Runtime, n: usize) -> anyhow::Result<Vec<Report>> {
    let root = tempfile::tempdir()?;
    let state = StateDir::open(root.path().join("state"))?;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let url = format!("http://{}", listener.local_addr()?);
    let auth = credentials(&state, &url);
    let (stop, wait) = oneshot::channel();
    let mut stop = Some(stop);
    let daemon = run(Client::new(&url)?, &state, auth, runtime, async {
        let _ = wait.await;
    });
    tokio::pin!(daemon);
    let mut reports = Vec::new();
    timeout(Duration::from_secs(30), async {
        loop {
            tokio::select! {
                done=&mut daemon => {
                    done?;
                    break;
                }
                (mut conn,path,body)=accept_request(&listener) => {
                    if path=="/api/node/v1/config" {
                        respond(&mut conn,200,config).await;
                    } else if path.starts_with("/api/node/v1/config?") {
                        respond(&mut conn,204,&[]).await;
                    } else {
                        assert_eq!(path,"/api/node/v1/report");
                        if reports.len()<n {
                            reports.push(Report::decode(&body)?);
                        }
                        respond(&mut conn,204,&[]).await;
                        if reports.len()==n && let Some(tx)=stop.take() {
                            let _=tx.send(());
                        }
                    }
                }
            }
        }
        Ok::<_, anyhow::Error>(reports)
    })
    .await?
}
