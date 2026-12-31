//! Local HTTP over the agent's Unix socket, which only its own user and
//! root can open. The internet exit is the only thing it changes.
use super::{Registration, RuntimeStatus};
use crate::exit::Action;
use abyss_core::StateDir;
use anyhow::{Context, Result, bail, ensure};
use http_body_util::{BodyExt, Full, Limited};
use hyper::{
    Method, Request, Response, StatusCode,
    body::{Bytes, Incoming},
    server::conn::http1,
    service::service_fn,
};
use hyper_util::rt::TokioIo;
use serde_json::{Value, json};
use std::{
    convert::Infallible,
    fs, io,
    os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, PermissionsExt},
    path::{Path, PathBuf},
    time::{Duration, Instant},
};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};
use tokio::{
    net::UnixListener,
    task::{JoinHandle, JoinSet},
    time::timeout,
};

pub struct Server {
    bind: PathBuf,
    inode: u64,
    task: JoinHandle<()>,
}

impl Drop for Server {
    fn drop(&mut self) {
        self.task.abort();
        if fs::symlink_metadata(&self.bind).is_ok_and(|m| m.file_type().is_socket() && m.ino() == self.inode) {
            let _ = fs::remove_file(&self.bind);
        }
    }
}

fn listener(path: &Path) -> Result<UnixListener> {
    if let Ok(meta) = fs::symlink_metadata(path) {
        ensure!(meta.file_type().is_socket(), "The status socket path is occupied");
        match std::os::unix::net::UnixStream::connect(path) {
            Ok(_) => bail!("Another daemon is running in this state directory"),
            Err(err) if err.kind() == io::ErrorKind::ConnectionRefused => fs::remove_file(path)?,
            Err(err) if err.kind() == io::ErrorKind::NotFound => (),
            Err(_) => bail!("Cannot check the existing status socket"),
        }
    }
    let dir = path
        .parent()
        .filter(|s| !s.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::DirBuilder::new().recursive(true).mode(0o700).create(dir)?;
    // No interval in which other users could reach the socket before chmod.
    let temp = tempfile::Builder::new()
        .prefix(".s")
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in(dir)?;
    let staged = temp.path().join("s");
    let listener = UnixListener::bind(&staged).context("Cannot bind the local status socket")?;
    fs::set_permissions(&staged, fs::Permissions::from_mode(0o600))?;
    fs::rename(staged, path)?;
    Ok(listener)
}

impl Server {
    pub fn start(state: &StateDir, dir: &Path, status: RuntimeStatus) -> Result<Self> {
        Self::bind(state, &dir.join("status.sock"), status)
    }

    pub fn bind(state: &StateDir, path: &Path, status: RuntimeStatus) -> Result<Self> {
        let start = Instant::now();
        let _lock = state.lock()?;
        let mut base = serde_json::to_value(Registration::read(state)?)?;
        base["started_at"] = json!(OffsetDateTime::now_utc().format(&Rfc3339)?);
        base["version"] = json!(crate::VERSION);
        status.set_info(base);
        let listener = listener(path)?;
        let inode = fs::symlink_metadata(path)?.ino();
        let task = tokio::spawn(async move {
            let mut clients = JoinSet::new();
            loop {
                tokio::select! {
                    _ = clients.join_next(), if !clients.is_empty() => {},
                    accepted = listener.accept(), if clients.len() < 16 => {
                        let Ok((socket, _)) = accepted else { break };
                        let status = status.clone();
                        clients.spawn(async move {
                            let service = service_fn(move |req| response(req, status.clone(), start));
                            let _ = timeout(Duration::from_secs(30), http1::Builder::new().keep_alive(false)
                                .max_buf_size(16384).serve_connection(TokioIo::new(socket), service)).await;
                        });
                    }
                }
            }
        });
        Ok(Self {
            bind: path.to_owned(),
            inode,
            task,
        })
    }
}

async fn response(
    req: Request<Incoming>,
    status: RuntimeStatus,
    start: Instant,
) -> Result<Response<Full<Bytes>>, Infallible> {
    let mut response = Response::new(Full::new(Bytes::new()));
    let mut mime = "application/json";
    let data = if req.method() == Method::POST && req.uri().path().starts_with("/v1/exit/") {
        mime = "text/plain; charset=utf-8";
        match control(req, &status).await {
            Ok(()) => vec![],
            Err(err) => {
                *response.status_mut() = StatusCode::CONFLICT;
                format!("{err:#}").into_bytes()
            }
        }
    } else if !matches!(*req.method(), Method::GET | Method::HEAD) {
        *response.status_mut() = StatusCode::METHOD_NOT_ALLOWED;
        vec![]
    } else {
        match req.uri().path() {
            "/v1/healthz" => {
                mime = "text/plain; charset=utf-8";
                b"ok\n".to_vec()
            }
            "/v1/status" => {
                status.refresh_mesh().await;
                status.refresh_node().await;
                let runtime = status.snapshot(start).await;
                let mut info = status.info.borrow().clone();
                info["runtime"] = json!(runtime);
                if let Some(exit) = status.exit() {
                    info["internet"] = json!(exit.status());
                }
                serde_json::to_vec(&info).unwrap_or_default()
            }
            "/v1/users" if status.info.borrow()["kind"] != "device" => {
                status.refresh_node().await;
                serde_json::to_vec(&*status.users.borrow()).unwrap_or_default()
            }
            _ => {
                *response.status_mut() = StatusCode::NOT_FOUND;
                vec![]
            }
        }
    };
    response.headers_mut().insert(
        hyper::header::CONTENT_TYPE,
        hyper::header::HeaderValue::from_static(mime),
    );
    *response.body_mut() = Full::new(Bytes::from(data));
    Ok(response)
}

async fn control(req: Request<Incoming>, status: &RuntimeStatus) -> Result<()> {
    let action = req.uri().path().trim_start_matches("/v1/exit/").to_owned();
    let body = Limited::new(req.into_body(), 1 << 20)
        .collect()
        .await
        .map_err(|_| anyhow::anyhow!("The request is too large"))?;
    let body = String::from_utf8(body.to_bytes().into())?;
    let action = match action.as_str() {
        "use" => Action::Use(body),
        "auto" => Action::Auto,
        "off" => Action::Off,
        "import" => Action::Import(body),
        _ => bail!("Unknown action"),
    };
    let exit = status.exit().context("This agent is not a Mesh computer")?;
    exit.act(action).await
}

fn client(socket: &Path, limit: Duration) -> Result<reqwest::Client> {
    Ok(reqwest::Client::builder()
        .no_proxy()
        .unix_socket(socket.to_owned())
        .redirect(reqwest::redirect::Policy::none())
        .timeout(limit)
        .build()?)
}

pub(super) async fn post(socket: &Path, path: &str, body: String) -> Result<()> {
    let reply = client(socket, Duration::from_secs(30))?
        .post(format!("http://unix{path}"))
        .body(body)
        .send()
        .await
        .context("The local status socket did not answer")?;
    if reply.status().is_success() {
        return Ok(());
    }
    let error = reply.text().await.unwrap_or_default();
    bail!(
        "{}",
        if error.is_empty() {
            "The agent refused the request"
        } else {
            error.trim()
        }
    )
}

pub(super) async fn read(socket: &Path, users: bool) -> Result<Value> {
    let path = if users { "/v1/users" } else { "/v1/status" };
    let mut reply = client(socket, Duration::from_secs(10))?
        .get(format!("http://unix{path}"))
        .send()
        .await
        .context("The local status socket did not answer")?;
    ensure!(
        reply.status().is_success(),
        "Status request failed with HTTP {}",
        reply.status()
    );
    let mut data = Vec::new();
    while let Some(chunk) = reply.chunk().await? {
        ensure!(chunk.len() <= (16 << 20) - data.len(), "Status response too large");
        data.extend_from_slice(&chunk);
    }
    serde_json::from_slice(&data).context("Invalid response from the local status socket")
}
