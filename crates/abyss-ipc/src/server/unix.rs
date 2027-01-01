//! Atomic publication and ownership of the socket. Keep a bound on open
//! connections and header time, including clients that never send a request.
use super::{Handler, Peer, routes};
use anyhow::{Context, Result, bail, ensure};
use axum::Extension;
use hyper::server::conn::http1;
use hyper_util::{rt::TokioIo, service::TowerToHyperService};
use std::{
    fs, io,
    os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, PermissionsExt},
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};
use tokio::{
    net::UnixListener,
    task::{JoinHandle, JoinSet},
    time::timeout,
};

pub struct Server {
    path: PathBuf,
    inode: u64,
    task: JoinHandle<()>,
}

impl Drop for Server {
    fn drop(&mut self) {
        self.task.abort();
        if fs::symlink_metadata(&self.path).is_ok_and(|m| m.file_type().is_socket() && m.ino() == self.inode) {
            let _ = fs::remove_file(&self.path);
        }
    }
}

fn listener(path: &Path, mode: u32) -> Result<UnixListener> {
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
    // Stage the listener inside a private directory. Its permissions must
    // already be in force when its final name becomes visible.
    let temp = tempfile::Builder::new()
        .prefix(".s")
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in(dir)?;
    let staged = temp.path().join("s");
    let listener = UnixListener::bind(&staged).context("Cannot bind the local status socket")?;
    fs::set_permissions(&staged, fs::Permissions::from_mode(mode))?;
    fs::rename(staged, path)?;
    Ok(listener)
}

impl Server {
    /// The caller must serialize daemon startup and own the socket directory.
    pub fn bind(path: &Path, handler: impl Handler) -> Result<Self> {
        Self::start(path, handler, false)
    }

    /// A desktop can connect without access to the service's private
    /// directory. Each request must pass the handler's peer authorization.
    /// Use a separate, daemon-owned directory with no other writers.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    pub fn bind_desktop(path: &Path, handler: impl Handler) -> Result<Self> {
        Self::start(path, handler, true)
    }

    fn start(path: &Path, handler: impl Handler, desktop: bool) -> Result<Self> {
        let listener = listener(path, if desktop { 0o622 } else { 0o600 })?;
        let inode = fs::symlink_metadata(path)?.ino();
        let router = routes(handler, desktop);
        let task = tokio::spawn(async move {
            let mut clients = JoinSet::new();
            loop {
                tokio::select! {
                    _ = clients.join_next(), if !clients.is_empty() => {},
                    accepted = listener.accept(), if clients.len() < 16 => {
                        let Ok((socket, _)) = accepted else { break };
                        let app = if desktop {
                            let Ok(peer) = Peer::from_socket(&socket) else { continue };
                            router.clone().layer(Extension(Arc::new(peer)))
                        } else {
                            router.clone()
                        };
                        clients.spawn(async move {
                            let service = TowerToHyperService::new(app);
                            let _ = timeout(Duration::from_secs(30), http1::Builder::new().keep_alive(false)
                                .max_buf_size(16384).serve_connection(TokioIo::new(socket), service)).await;
                        });
                    }
                }
            }
        });
        Ok(Self {
            path: path.to_owned(),
            inode,
            task,
        })
    }
}
