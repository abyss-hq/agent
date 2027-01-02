//! Programs that listen on this computer alone, open to the Mesh. Only its
//! administrator can expose one. The panel decides who may open the port, as
//! for any other, and never learns what is behind it.
mod certificate;
mod http;
mod stack;

use crate::names::Names;
use abyss_core::StateDir;
pub use abyss_ipc::{ExposeChange, ExposeKind, ExposedService as Service};
use anyhow::{Context, Result, ensure};
pub use certificate::Issuer;
use serde::{Deserialize, Serialize};
pub(crate) use stack::{Front, Intercept, allowed};
use std::{io, net::Ipv4Addr, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncRead, AsyncWrite, copy_bidirectional},
    net::TcpStream,
    sync::watch,
    time::{sleep, timeout},
};
use tokio_rustls::{TlsAcceptor, rustls::ServerConfig};

const FILE: &str = "expose.json";
const MAX_SERVICES: usize = 64;
const HANDSHAKE: Duration = Duration::from_secs(10);

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
struct Config {
    services: Vec<Service>,
}

impl Config {
    fn find(&self, port: u16) -> Option<&Service> {
        self.services.iter().find(|service| service.port == port)
    }
}

/// The exposed services. The control socket changes them, and the Mesh
/// client of the same daemon carries them out.
#[derive(Clone)]
pub struct Exposed {
    state: StateDir,
    config: watch::Sender<Arc<Config>>,
    issuer: watch::Sender<Option<Issuer>>,
    certificate: watch::Sender<certificate::State>,
    directory: Arc<str>,
}

impl Exposed {
    pub fn load(state: &StateDir) -> Result<Self> {
        let config = match state.read(FILE).context("Cannot read expose.json")? {
            Some(data) => serde_json::from_slice(&data).context("expose.json is damaged")?,
            None => Config::default(),
        };
        Ok(Self {
            config: watch::Sender::new(Arc::new(config)),
            ..Self::empty(state)
        })
    }

    /// Without what the file says. It is replaced by the next change.
    pub fn empty(state: &StateDir) -> Self {
        Self {
            state: state.clone(),
            config: watch::Sender::default(),
            issuer: watch::Sender::default(),
            certificate: watch::Sender::default(),
            directory: "".into(),
        }
    }

    /// Another CA than Let's Encrypt.
    pub fn with_directory(mut self, directory: &str) -> Self {
        self.directory = directory.into();
        self
    }

    /// Who can prove the name of this device. Without one `https` has no
    /// certificate, and answers nobody.
    pub fn set_issuer(&self, issuer: Issuer) {
        self.issuer.send_replace(Some(issuer));
    }

    /// Until when the certificate is good, and why there is no newer one.
    pub fn certificate(&self) -> (Option<u64>, Option<&'static str>) {
        let state = self.certificate.borrow();
        (state.until, state.problem)
    }

    pub fn services(&self) -> Vec<Service> {
        self.config.borrow().services.clone()
    }

    pub fn change(&self, change: ExposeChange) -> Result<()> {
        let mut next = Config::clone(&self.config.borrow());
        match change {
            ExposeChange::Open(service) => {
                ensure!(service.port != 0 && service.target != 0, "A port is from 1 to 65535");
                next.services.retain(|other| other.port != service.port);
                next.services.push(service);
                next.services.sort_unstable_by_key(|service| service.port);
                ensure!(
                    next.services.len() <= MAX_SERVICES,
                    "At most {MAX_SERVICES} ports can be exposed"
                );
            }
            ExposeChange::Close(Some(port)) => {
                ensure!(next.find(port).is_some(), "Port {port} is not exposed");
                next.services.retain(|service| service.port != port);
            }
            ExposeChange::Close(None) => next.services.clear(),
        }
        self.state
            .write(FILE, &serde_json::to_vec(&next)?)
            .context("Cannot save the exposed services")?;
        self.config.send_replace(Arc::new(next));
        Ok(())
    }
}

/// Who is behind a connection, and what this computer is called.
#[derive(Clone)]
pub struct Visit {
    pub peer: Ipv4Addr,
    pub own: Ipv4Addr,
    pub names: Arc<Names>,
    /// For the services that need it.
    pub tls: Option<Arc<ServerConfig>>,
}

/// One connection to an exposed port, until either side ends it.
pub async fn connection(
    mut stream: impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
    service: &Service,
    visit: Visit,
) {
    match service.kind {
        ExposeKind::Http => http::serve(stream, service.target, visit, "http").await,
        ExposeKind::Https => {
            let Some(tls) = visit.tls.clone() else {
                // As below. The next attempt may find a certificate.
                return sleep(Duration::from_millis(100)).await;
            };
            if let Ok(Ok(stream)) = timeout(HANDSHAKE, TlsAcceptor::from(tls).accept(stream)).await {
                http::serve(stream, service.target, visit, "https").await;
            }
        }
        ExposeKind::Tcp => match dial(service.target).await {
            Ok(mut target) => {
                let _ = target.set_nodelay(true);
                let _ = copy_bidirectional(&mut stream, &mut target).await;
            }
            // The stack forgets a connection that ends during its handshake,
            // and would leave the peer waiting.
            Err(_) => sleep(Duration::from_millis(100)).await,
        },
    }
}

/// A program can listen on one family alone.
async fn dial(port: u16) -> io::Result<TcpStream> {
    match TcpStream::connect(("127.0.0.1", port)).await {
        Ok(stream) => Ok(stream),
        Err(err) => TcpStream::connect(("::1", port)).await.map_err(|_| err),
    }
}
