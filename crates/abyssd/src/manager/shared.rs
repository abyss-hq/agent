//! Keep the HTTPS port open when the other TCP role on the port changes.
//! Only Edge reads an owned ClientHello. Other clients reach their original
//! handler, with peer address and all bytes intact.
use abyss_node::edge::EdgeService;
use std::{
    io,
    net::SocketAddr,
    sync::{Arc, RwLock},
    time::Duration,
};
use tokio::{
    net::{TcpListener, TcpStream},
    sync::mpsc,
    task::JoinSet,
    time::sleep,
};

#[derive(Clone, Default)]
struct Routes {
    service: Option<EdgeService>,
    tcp: Option<mpsc::Sender<TcpStream>>,
}

pub(super) struct Shared {
    routes: Arc<RwLock<Routes>>,
    worker: JoinSet<()>,
}

impl Shared {
    pub async fn bind(addr: SocketAddr) -> io::Result<Self> {
        let listener = TcpListener::from_std(abyss_core::listen::tcp(addr)?)?;
        let routes = Arc::new(RwLock::new(Routes::default()));
        let current = routes.clone();
        let mut worker = JoinSet::new();
        worker.spawn(async move {
            let mut clients = JoinSet::new();
            loop {
                tokio::select! {
                    _ = clients.join_next(), if !clients.is_empty() => {}
                    incoming = listener.accept() => {
                        let Ok((socket, _)) = incoming else {
                            sleep(Duration::from_millis(200)).await;
                            continue;
                        };
                        if clients.len() < 4096 {
                            let routes = current.read().unwrap().clone();
                            clients.spawn(dispatch(socket, routes));
                        }
                    }
                }
            }
        });
        Ok(Self { routes, worker })
    }

    pub fn serve_edge(&self, service: Option<EdgeService>) {
        self.routes.write().unwrap().service = service;
    }

    pub fn register(&self) -> mpsc::Receiver<TcpStream> {
        let (tx, rx) = mpsc::channel(512);
        self.routes.write().unwrap().tcp = Some(tx);
        rx
    }

    pub async fn stop(mut self) {
        self.worker.shutdown().await;
    }
}

async fn dispatch(socket: TcpStream, routes: Routes) {
    if let Some(service) = routes.service
        && service.matches(&socket).await
    {
        let _ = service.serve(socket).await;
        return;
    }
    // A queued connection from a removed entrance must never reach its
    // replacement. The old receiver is closed as part of listener shutdown.
    if let Some(target) = routes.tcp {
        let _ = target.try_send(socket);
    }
}
