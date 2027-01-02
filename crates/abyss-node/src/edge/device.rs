//! The certificate of a device for its own name in the Mesh. No CA can reach
//! the name, so the panel puts the proof into the DNS. The key stays here.
use super::acme::{self, Proof};
use super::cert::Hosts;
use super::dial::Dial;
use abyss_core::StateDir;
use abyss_panel::{Client, Error as PanelError};
use std::{
    io,
    sync::{Arc, Mutex, RwLock},
    time::Duration,
};
use tokio::sync::watch;
use tokio_rustls::rustls::ServerConfig;
use weirdnet_tls::{
    Error, Result,
    challenge::{BoxFuture, DnsChallenge, DnsRecord},
    instant_acme::HttpClient,
};
use zeroize::Zeroizing;

/// Until every name server of the zone has the record. The CA asks them
/// itself, and no resolver in between.
const SPREAD: Duration = Duration::from_secs(15);

/// Asks the panel for the record. The panel knows its name from the bearer.
struct PanelDns {
    panel: Client,
    bearer: Zeroizing<String>,
    problem: Arc<Mutex<Option<&'static str>>>,
}

impl PanelDns {
    async fn publish(&self, value: Option<&str>) -> Result<()> {
        let result = self.panel.device_challenge(&self.bearer, value).await;
        let problem = match &result {
            Ok(()) => None,
            Err(PanelError::Http { status: 404 | 409, .. }) => Some("disabled"),
            Err(_) => Some("panel"),
        };
        // A record that stays goes by itself, and the certificate is there.
        if value.is_some() {
            *self.problem.lock().unwrap() = problem;
        }
        result.map_err(|_| Error::Acme("the panel did not publish the record".into()))
    }
}

impl DnsChallenge for PanelDns {
    fn present<'a>(&'a self, record: &'a DnsRecord) -> BoxFuture<'a, Result<()>> {
        Box::pin(self.publish(Some(&record.value)))
    }

    fn cleanup<'a>(&'a self, _: &'a DnsRecord) -> BoxFuture<'a, Result<()>> {
        Box::pin(self.publish(None))
    }
}

/// Ordered, kept and renewed for as long as this exists.
pub struct Certificate {
    name: String,
    hosts: Arc<RwLock<Hosts>>,
    changes: watch::Receiver<()>,
    problem: Arc<Mutex<Option<&'static str>>>,
    _worker: acme::Worker,
}

impl Certificate {
    /// The CA is reached with `dial`, the panel as ever.
    pub fn start(
        name: &str,
        state: StateDir,
        directory: &str,
        panel: Client,
        bearer: &str,
        dial: Dial,
    ) -> io::Result<Self> {
        Self::with_client(
            name,
            state,
            directory,
            panel,
            bearer,
            (acme::http_client_over(dial)?, SPREAD),
        )
    }

    /// With another way to the CA, and another wait for the record.
    pub fn with_client(
        name: &str,
        state: StateDir,
        directory: &str,
        panel: Client,
        bearer: &str,
        (http, wait): (Arc<dyn HttpClient>, Duration),
    ) -> io::Result<Self> {
        acme::forget_other_devices(&state, directory, name)?;
        let problem = Arc::default();
        let dns = PanelDns {
            panel,
            bearer: Zeroizing::new(bearer.to_owned()),
            problem: Arc::clone(&problem),
        };
        let changes = watch::Sender::new(());
        let receiver = changes.subscribe();
        let (hosts, worker) = acme::start_with(
            vec![name.to_owned()],
            Vec::new(),
            state,
            directory.to_owned(),
            Proof::Dns(Arc::new(dns), wait),
            http,
            changes,
        )?;
        Ok(Self {
            name: name.to_owned(),
            hosts,
            changes: receiver,
            problem,
            _worker: worker,
        })
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    /// For HTTP/1.1. None until there is a certificate that is still good.
    pub fn tls(&self) -> Option<Arc<ServerConfig>> {
        let hosts = self.hosts.read().unwrap();
        let mut config = ServerConfig::clone(hosts.identity(&self.name)?.config());
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        Some(Arc::new(config))
    }

    pub fn until(&self) -> Option<u64> {
        self.hosts.read().unwrap().identity(&self.name).map(|cert| cert.until)
    }

    /// Why the last order failed: `disabled` or `panel` for the panel, and
    /// `limited`, `refused` or `unreachable` for the CA.
    pub fn problem(&self) -> Option<&'static str> {
        let failed = self.hosts.read().unwrap().problems.get(&self.name).copied()?;
        Some(self.problem.lock().unwrap().unwrap_or(failed))
    }

    /// Marks a new certificate and a new problem.
    pub fn changes(&self) -> watch::Receiver<()> {
        self.changes.clone()
    }
}
