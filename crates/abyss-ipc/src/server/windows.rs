//! A fixed set of pipe instances, each for one client at a time. None of them
//! closes before the end, which leaves no place for a foreign one.
use super::{Handler, Peer, routes};
use abyss_win::pipe::{self, Clients};
use anyhow::{Result, anyhow};
use axum::{Extension, Router};
use hyper::server::conn::http1;
use hyper_util::{rt::TokioIo, service::TowerToHyperService};
use std::{io, path::Path, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncReadExt, join, split},
    net::windows::named_pipe::NamedPipeServer,
    task::JoinSet,
    time::{sleep, timeout},
};

const INSTANCES: usize = 16;
const BUFFER: usize = 16384;

pub struct Server(#[expect(dead_code, reason = "ends the tasks when dropped")] JoinSet<()>);

impl Server {
    /// For administrators, or the account that runs an agent by hand.
    pub fn bind(path: &Path, handler: impl Handler) -> Result<Self> {
        Self::start(path, handler, Clients::Private)
    }

    /// For everybody who is logged in to this computer. Each request must
    /// pass the handler's peer authorization.
    pub fn bind_desktop(path: &Path, handler: impl Handler) -> Result<Self> {
        Self::start(path, handler, Clients::Desktop)
    }

    fn start(path: &Path, handler: impl Handler, clients: Clients) -> Result<Self> {
        let desktop = clients == Clients::Desktop;
        let pipes = pipe::listen(crate::pipe(path), clients, INSTANCES).map_err(|err| {
            // All instances of a daemon are there from its start on (ERROR_PIPE_BUSY).
            if err.kind() == io::ErrorKind::PermissionDenied || err.raw_os_error() == Some(231) {
                anyhow!("Another daemon is running in this state directory")
            } else {
                anyhow!("Cannot open the local status pipe")
            }
        })?;
        let router = routes(handler, desktop);
        let mut tasks = JoinSet::new();
        for pipe in pipes {
            tasks.spawn(serve(pipe, router.clone(), desktop));
        }
        Ok(Self(tasks))
    }
}

async fn serve(mut pipe: NamedPipeServer, router: Router, desktop: bool) {
    loop {
        if pipe.connect().await.is_ok() {
            let _ = timeout(Duration::from_secs(30), answer(&mut pipe, &router, desktop)).await;
        } else {
            sleep(Duration::from_millis(100)).await;
        }
        let _ = pipe.disconnect();
    }
}

async fn answer(pipe: &mut NamedPipeServer, router: &Router, desktop: bool) -> Result<()> {
    // The account of a client is known once it has sent something.
    let mut start = vec![0; BUFFER];
    let len = pipe.read(&mut start).await?;
    start.truncate(len);
    let app = if desktop {
        let peer = Peer {
            administrator: pipe::client_is_administrator(pipe)?,
        };
        router.clone().layer(Extension(Arc::new(peer)))
    } else {
        router.clone()
    };
    let (input, output) = split(&mut *pipe);
    let stream = join(io::Cursor::new(start).chain(input), output);
    http1::Builder::new()
        .keep_alive(false)
        .max_buf_size(BUFFER)
        .serve_connection(TokioIo::new(stream), TowerToHyperService::new(app))
        .await?;
    // To disconnect now would discard what the client has yet to read. It
    // closes its end when it has the answer.
    while pipe.read(&mut [0; 64]).await? > 0 {}
    Ok(())
}
