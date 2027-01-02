//! One independent renewal schedule per configured name. Client traffic never
//! starts an order. The account and keys stay in the private agent state.
//! A name that the CA cannot reach is proven through the DNS instead.
use super::cert::{self, Hosts, Identity};
use super::dial::{Dial, Dialer};
use abyss_core::StateDir;
use abyss_core::now;
use anyhow::{Context, Result};
use bytes::Bytes;
use hyper::{Request, StatusCode};
use hyper_rustls::{HttpsConnectorBuilder, builderstates::WantsSchemes};
use hyper_util::{client::legacy::Client, rt::TokioExecutor};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    io,
    pin::Pin,
    sync::{Arc, Mutex, RwLock},
    time::Duration,
};
use tokio::{
    sync::{Mutex as AsyncMutex, watch},
    task::JoinHandle,
    time::{sleep, timeout},
};
use tokio_rustls::rustls::{ClientConfig, RootCertStore, pki_types::PrivateKeyDer};
use weirdnet_tls::{
    Acme, AcmeConfig, CertStore, Directory, MemoryStore, Resolver,
    acme::{ChallengeKind, LETS_ENCRYPT},
    challenge::DnsChallenge,
    instant_acme::{Account, AccountCredentials, BodyWrapper, BytesResponse, Error, HttpClient, Key},
    store,
};
use zeroize::Zeroizing;

type Registry = Arc<RwLock<Hosts>>;
type Registration = Arc<Zeroizing<Vec<u8>>>;
pub(super) struct Worker {
    authority: Arc<Authority>,
    tasks: BTreeMap<String, JoinHandle<()>>,
}

impl Drop for Worker {
    fn drop(&mut self) {
        for task in self.tasks.values() {
            task.abort();
        }
    }
}

/// How the CA learns that a name is ours.
#[derive(Clone)]
pub(super) enum Proof {
    /// It connects to the name on port 443.
    Tls,
    /// It looks into the DNS. Names of devices, apart from those of an Edge
    /// that the same computer may be. The wait is for its name servers.
    Dns(Arc<dyn DnsChallenge>, Duration),
}

impl Proof {
    fn prefix(&self) -> &'static str {
        match self {
            Self::Tls => "acme-",
            Self::Dns(..) => DEVICE_PREFIX,
        }
    }
}

const DEVICE_PREFIX: &str = "expose-";

/// The certificates of a device for names that it had before.
pub(super) fn forget_other_devices(state: &StateDir, directory: &str, name: &str) -> io::Result<()> {
    let directory = if directory.is_empty() { LETS_ENCRYPT } else { directory };
    let keep = format!("{DEVICE_PREFIX}{}", digest(directory, name));
    for file in state.files()? {
        if file != keep && abyss_core::is_device_certificate(&file) {
            state.remove(&file)?;
        }
    }
    Ok(())
}

struct Authority {
    proof: Proof,
    directory: String,
    account: AsyncMutex<Option<Registration>>,
    state: StateDir,
    registry: Registry,
    changes: watch::Sender<()>,
    http: Arc<dyn HttpClient>,
}

pub(super) fn start(
    names: Vec<String>,
    extra: Vec<String>,
    state: StateDir,
    directory: String,
    roots: Option<RootCertStore>,
    changes: watch::Sender<()>,
) -> io::Result<(Registry, Worker)> {
    let http = http_client(roots)?;
    start_with(names, extra, state, directory, Proof::Tls, http, changes)
}

fn http_client(roots: Option<RootCertStore>) -> io::Result<Arc<dyn HttpClient>> {
    let https = encrypted(roots)?.https_only().enable_http1().enable_http2().build();
    Ok(Arc::new(Client::builder(TokioExecutor::new()).build(https)))
}

/// Every request asks for its own connection, as the way can change between
/// two of them.
pub(super) fn http_client_over(dial: Dial) -> io::Result<Arc<dyn HttpClient>> {
    let https = encrypted(None)?
        .https_only()
        .enable_http1()
        .wrap_connector(Dialer(dial));
    let client = Client::builder(TokioExecutor::new())
        .pool_max_idle_per_host(0)
        .build(https);
    Ok(Arc::new(client))
}

fn encrypted(roots: Option<RootCertStore>) -> io::Result<HttpsConnectorBuilder<WantsSchemes>> {
    let provider = weirdnet_tls::crypto_provider();
    let connector = HttpsConnectorBuilder::new();
    Ok(match roots {
        None => connector.with_provider_and_platform_verifier(provider)?,
        Some(roots) => connector.with_tls_config(
            ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .map_err(io::Error::other)?
                .with_root_certificates(roots)
                .with_no_client_auth(),
        ),
    })
}

pub(super) fn start_with(
    names: Vec<String>,
    extra: Vec<String>,
    state: StateDir,
    mut directory: String,
    proof: Proof,
    http: Arc<dyn HttpClient>,
    changes: watch::Sender<()>,
) -> io::Result<(Registry, Worker)> {
    if directory.is_empty() {
        directory = LETS_ENCRYPT.into();
    }
    if !directory.parse::<hyper::Uri>().is_ok_and(|uri| {
        uri.scheme_str() == Some("https") && uri.authority().is_some_and(|a| !a.as_str().contains('@'))
    }) {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "invalid ACME settings"));
    }
    let registry = Registry::default();
    let authority = Arc::new(Authority {
        proof,
        directory,
        state,
        account: AsyncMutex::new(None),
        registry: registry.clone(),
        changes,
        http,
    });
    let mut worker = Worker {
        authority,
        tasks: BTreeMap::new(),
    };
    worker.add(names, extra)?;
    Ok((registry, worker))
}

impl Worker {
    // Keep retries, in-flight issuance and TLS sessions for unchanged hosts.
    fn add(&mut self, names: Vec<String>, extra: Vec<String>) -> io::Result<BTreeSet<String>> {
        if names.len() > 8 || extra.len() > 15 || names.is_empty() && extra.is_empty() {
            return Err(cert::invalid_cert());
        }
        let all: BTreeSet<_> = names.iter().cloned().chain(extra).collect();
        let mut loaded = Vec::new();
        for host in all.iter().filter(|h| !self.tasks.contains_key(*h)) {
            if !abyss_protocol::valid_dns_name(host) {
                return Err(cert::invalid_cert());
            }
            let file = self.authority.file(host);
            let cached = self.authority.state.read(&file)?;
            loaded.push((host.clone(), cached.and_then(|bytes| cached_identity(host, bytes))));
        }
        let mut hosts = self.authority.registry.write().unwrap();
        hosts.names = names.into_iter().collect();
        for (host, cached) in loaded {
            if let Some(id) = cached {
                hosts.certs.insert(host.clone(), Arc::new(id));
            }
            self.tasks
                .insert(host.clone(), tokio::spawn(self.authority.clone().keep(host)));
        }
        drop(hosts);
        self.authority.changes.send_replace(());
        Ok(all)
    }

    pub async fn replace(&mut self, names: Vec<String>, extra: Vec<String>) -> io::Result<()> {
        let keep = self.add(names, extra)?;
        self.stop_except(&keep).await;
        Ok(())
    }

    pub async fn stop_except(&mut self, keep: &BTreeSet<String>) {
        // A cancelled task may still be writing a PEM. Wait before the
        // manager sweeps the cache or hands the node to another network.
        let removed: Vec<_> = self.tasks.keys().filter(|h| !keep.contains(*h)).cloned().collect();
        for name in &removed {
            self.tasks[name].abort();
        }
        for name in &removed {
            let _ = self.tasks.get_mut(name).unwrap().await;
            self.tasks.remove(name);
        }
        let mut hosts = self.authority.registry.write().unwrap();
        for name in removed {
            hosts.certs.remove(&name);
            hosts.problems.remove(&name);
            hosts.challenges.remove(&name);
        }
    }
}

/// Called with the agent state lock after orders for old names have stopped.
pub fn retain_certificates(state: &StateDir, directory: &str, names: &BTreeSet<String>) -> io::Result<()> {
    let directory = if directory.is_empty() { LETS_ENCRYPT } else { directory };
    let mut keep: BTreeSet<_> = names.iter().map(|name| filename(directory, name)).collect();
    keep.insert(filename(directory, ""));
    for file in state.files()? {
        if file
            .strip_prefix("acme-")
            .is_some_and(|s| s.len() == 64 && s.bytes().all(|c| c.is_ascii_hexdigit()))
            && !keep.contains(&file)
        {
            state.remove(&file)?;
        }
    }
    Ok(())
}

// The chain comes first, then its key.
fn cached_identity(host: &str, data: Vec<u8>) -> Option<Identity> {
    let data = Zeroizing::new(data);
    let key = b"-----BEGIN PRIVATE KEY-----";
    let (chain, private) = data.split_at(data.windows(key.len()).position(|w| w == key)?);
    if chain.windows(b"PRIVATE KEY".len()).any(|w| w == b"PRIVATE KEY") {
        return None;
    }
    Identity::from_pem(&[host.to_owned()], chain, private).ok()
}

// One account for each CA, and one certificate for each CA and name.
fn filename(directory: &str, host: &str) -> String {
    format!("acme-{}", digest(directory, host))
}

fn digest(directory: &str, host: &str) -> String {
    format!("{:x}", Sha256::digest(format!("{directory}\n{host}")))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Problem {
    Limited,
    Refused,
    MissingAccount,
}

// Capture the HTTP status and RFC 8555 problem before weirdnet-tls converts
// them to strings. Never pass the CA's error text to the panel.
#[derive(Clone)]
struct ReportingClient {
    http: Arc<dyn HttpClient>,
    host: Arc<str>,
    problem: Arc<Mutex<Option<Problem>>>,
}

impl HttpClient for ReportingClient {
    fn request(
        &self,
        req: Request<BodyWrapper<Bytes>>,
    ) -> Pin<Box<dyn Future<Output = Result<BytesResponse, Error>> + Send>> {
        let request = self.http.request(req);
        let host = self.host.clone();
        let problem = self.problem.clone();
        Box::pin(async move {
            *problem.lock().unwrap() = None;
            let mut response = request.await?;
            let bytes = response.body.into_bytes().await.map_err(Error::Other)?;
            *problem.lock().unwrap() = classify(response.parts.status, &bytes, &host)?;
            response.body = Box::new(bytes);
            Ok(response)
        })
    }
}

fn classify(status: StatusCode, body: &[u8], host: &str) -> Result<Option<Problem>, Error> {
    let doc: serde_json::Value = serde_json::from_slice(body).unwrap_or_default();
    if status.is_success() && doc["error"].is_null() {
        // Check the authorization before the client publishes a challenge.
        if let Some(id) = doc.get("identifier")
            && (id["type"] != "dns" || id["value"] != host || doc["wildcard"] == true)
        {
            return Err(Error::Other("unexpected ACME identifier".into()));
        }
        return Ok(None);
    }
    let error = doc.get("error").unwrap_or(&doc);
    let kind = error["type"]
        .as_str()
        .and_then(|kind| kind.rsplit(':').next())
        .unwrap_or_default();
    if status == StatusCode::TOO_MANY_REQUESTS || error["status"] == 429 || kind.eq_ignore_ascii_case("rateLimited") {
        Ok(Some(Problem::Limited))
    } else if kind.eq_ignore_ascii_case("accountDoesNotExist") {
        Ok(Some(Problem::MissingAccount))
    } else if !kind.is_empty() && !kind.eq_ignore_ascii_case("serverInternal") {
        Ok(Some(Problem::Refused))
    } else {
        Ok(None)
    }
}

impl Authority {
    /// Where the certificate of a name is kept.
    fn file(&self, name: &str) -> String {
        format!("{}{}", self.proof.prefix(), digest(&self.directory, name))
    }

    async fn keep(self: Arc<Self>, name: String) {
        let mut due = self
            .registry
            .read()
            .unwrap()
            .identity(&name)
            .map_or(0, |cert| cert.renew);
        let mut failures = 0;
        loop {
            let delay = due.saturating_sub(now());
            if delay > 0 {
                sleep(Duration::from_secs(delay.min(86400))).await;
                continue;
            }
            // Each attempt owns its resolver. A cancelled order cannot leave a
            // stale challenge accessible on the shared TLS listener.
            let resolver = Arc::new(Resolver::new());
            self.registry
                .write()
                .unwrap()
                .challenges
                .insert(name.clone(), resolver.clone());
            let problem = Arc::new(Mutex::new(None));
            let client = ReportingClient {
                http: self.http.clone(),
                host: name.as_str().into(),
                problem: problem.clone(),
            };
            let result = timeout(Duration::from_secs(180), self.issue(&name, resolver, client)).await;
            let mut hosts = self.registry.write().unwrap();
            hosts.challenges.remove(&name);
            if let Ok(Ok(identity)) = result {
                due = identity.renew.max(now() + 86400);
                failures = 0;
                hosts.problems.remove(&name);
                hosts.certs.insert(name.clone(), Arc::new(identity));
                drop(hosts);
                self.changes.send_replace(());
                continue;
            }
            let failure = match *problem.lock().unwrap() {
                Some(Problem::Limited) => "limited",
                Some(Problem::Refused | Problem::MissingAccount) => "refused",
                None => "unreachable",
            };
            let previous = hosts.problems.insert(name.clone(), failure);
            drop(hosts);
            if previous != Some(failure) {
                self.changes.send_replace(());
            }
            due = now()
                + if failure == "limited" {
                    3600
                } else {
                    [60, 300, 1800, 3600][failures]
                };
            failures = (failures + 1).min(3);
        }
    }

    // Resolve the account URL against the configured CA on first use, even
    // when the file predates a directory move. Concurrent orders that lost
    // the same registration must share one replacement.
    async fn registration(&self, client: &ReportingClient, lost: Option<&Registration>) -> Result<Registration> {
        let mut current = self.account.lock().await;
        if let Some(active) = &*current
            && lost.is_none_or(|old| !Arc::ptr_eq(active, old))
        {
            return Ok(active.clone());
        }
        let file = filename(&self.directory, "");
        let saved = self.state.read(&file)?.map(Zeroizing::new);
        let key = saved
            .and_then(|data| serde_json::from_slice::<AccountCredentials>(&data).ok())
            .map(|account| account.private_key().clone_key())
            .and_then(|der| Key::from_pkcs8_der(der.clone_key()).ok().map(|key| (key, der)));
        let (key, der) = match key {
            Some(pair) => pair,
            None => Key::generate_pkcs8()?,
        };
        let (_, credentials) = Account::builder_with_http(Box::new(client.clone()))
            .create_from_key((key, PrivateKeyDer::Pkcs8(der)), self.directory.clone())
            .await?;
        let bytes = Arc::new(Zeroizing::new(serde_json::to_vec(&credentials)?));
        let _guard = self.state.lock()?;
        self.state.write(&file, &bytes)?;
        *current = Some(bytes.clone());
        Ok(bytes)
    }

    async fn issue(&self, name: &str, resolver: Arc<Resolver>, client: ReportingClient) -> Result<Identity> {
        let mut cfg = AcmeConfig::new("edge", vec![name.to_owned()]);
        cfg.directory = Directory::Custom(self.directory.clone());
        cfg.private_names = true;
        cfg.ari = false;
        let store = Arc::new(MemoryStore::new());
        let requests = client.clone();
        if let Proof::Dns(_, wait) = self.proof {
            cfg.challenge = ChallengeKind::Dns01;
            cfg.dns_wait = wait;
        }
        let mut acme = Acme::new(cfg, store.clone(), resolver)?.with_http_client(move || Box::new(requests.clone()));
        if let Proof::Dns(dns, _) = &self.proof {
            acme = acme.with_dns(dns.clone());
        }
        let key = store::account_key(&self.directory);
        let credentials = self.registration(&client, None).await?;
        store.put(&key, &credentials)?;
        if let Err(error) = acme.issue().await {
            // Only a forgotten account warrants an immediate second order.
            // Refusals and rate limits keep the normal per-name backoff.
            if *client.problem.lock().unwrap() != Some(Problem::MissingAccount) {
                return Err(error.into());
            }
            let fresh = self.registration(&client, Some(&credentials)).await?;
            store.put(&key, &fresh)?;
            acme.issue().await?;
        }
        let pair = store::load_cert(&*store, "edge")?.context("missing ACME certificate")?;
        let identity = Identity::new(&acme.config().names, pair)?;
        let mut bytes = Zeroizing::new(identity.cert.clone());
        if !bytes.ends_with(b"\n") {
            bytes.push(b'\n');
        }
        bytes.extend_from_slice(&identity.key);
        let _guard = self.state.lock()?;
        self.state.write(&self.file(name), &bytes)?;
        Ok(identity)
    }
}
