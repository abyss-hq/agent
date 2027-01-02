//! Keep the HTTPS port open when the other TCP role on the port changes.
//! The name in a ClientHello leads to Edge or to a forwarding path. All other
//! clients reach the listener that has the port. Whoever takes a connection
//! gets it with the peer address and all bytes intact.
use abyss_node::{edge::EdgeService, hello};
use std::{
    collections::HashMap,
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

/// The forwarding path of each name.
pub(super) type Names = HashMap<String, mpsc::Sender<TcpStream>>;

#[derive(Clone, Default)]
struct Routes {
    service: Option<EdgeService>,
    names: Arc<Names>,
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

    /// Connections that are open already stay with their path.
    pub fn lead(&self, names: Names) {
        self.routes.write().unwrap().names = Arc::new(names);
    }

    pub fn leads(&self, name: &str) -> bool {
        self.routes.read().unwrap().names.contains_key(name)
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

enum Way {
    Edge(EdgeService),
    Path(mpsc::Sender<TcpStream>),
}

async fn dispatch(socket: TcpStream, routes: Routes) {
    let Routes { service, names, tcp } = routes;
    let way = if service.is_none() && names.is_empty() {
        None
    } else {
        hello::peek(&socket, |hello| {
            if let Some(service) = service.filter(|s| s.owns(hello)) {
                return Some(Way::Edge(service));
            }
            let name = hello.server_name()?.to_ascii_lowercase();
            names.get(&name).cloned().map(Way::Path)
        })
        .await
        .flatten()
    };
    // A queued connection from a removed entrance must never reach its
    // replacement. The old receiver is closed as part of listener shutdown.
    let target = match way {
        Some(Way::Edge(service)) => {
            let _ = service.serve(socket).await;
            return;
        }
        Some(Way::Path(path)) => Some(path),
        None => tcp,
    };
    if let Some(target) = target {
        let _ = target.try_send(socket);
    }
}
