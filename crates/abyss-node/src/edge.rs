//! Opens subscription links on explicitly configured SNI names. The path is
//! a secret. The only upstream URL is the panel's authenticated POST /links.
use std::{
    collections::{HashMap, HashSet},
    convert::Infallible,
    io::{self, Write},
    net::{IpAddr, Ipv6Addr, SocketAddr},
    sync::{Arc, Mutex, RwLock},
    time::Duration,
};

use abyss_core::StateDir;
use abyss_panel::Client;
use abyss_protocol::{LinkAnswer, LinkHeader, LinkRequest, ReportEdge};
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::{
    HeaderMap, Method, Request, Response, StatusCode,
    body::Incoming,
    header::{self, HeaderName, HeaderValue},
    http::uri::Authority,
    service::service_fn,
};
use hyper_util::{
    rt::{TokioExecutor, TokioIo, TokioTimer},
    server::conn::auto::Builder,
};
use tokio::{
    io::AsyncWriteExt,
    net::TcpStream,
    sync::watch,
    time::{sleep, timeout},
};
use tokio_rustls::{LazyConfigAcceptor, rustls::server::Acceptor};

mod acme;
pub use acme::retain_certificates;
mod cert;
mod deadline;
use cert::Hosts;
use zeroize::Zeroizing;

use crate::listener::{Listener, Source};

const MAX_HEADERS: usize = 64;
const HEADER_TIMEOUT: Duration = Duration::from_secs(10);
const PEEK_TIMEOUT: Duration = Duration::from_secs(4);
const MAX_HEADER_BYTES: usize = 16 << 10;
const MAX_CONNECTIONS: usize = 1024;
type Reply = Response<Full<Bytes>>;

pub struct EdgeConfig {
    pub listen: SocketAddr,
    pub hosts: Vec<String>,
    cert_pem: Vec<u8>,
    key_pem: Zeroizing<Vec<u8>>,
    panel_base: String,
    bearer: Zeroizing<String>,
}

impl EdgeConfig {
    pub fn new(
        listen: SocketAddr,
        hosts: Vec<String>,
        cert_pem: Vec<u8>,
        key_pem: Vec<u8>,
        panel_base: String,
        bearer: String,
    ) -> Self {
        Self {
            listen,
            hosts,
            cert_pem,
            key_pem: Zeroizing::new(key_pem),
            panel_base,
            bearer: Zeroizing::new(bearer),
        }
    }
}

pub struct Edge {
    listener: Listener,
    service: EdgeService,
}

impl Edge {
    pub async fn start(cfg: EdgeConfig) -> io::Result<Self> {
        let listen = cfg.listen;
        let service = EdgeService::new(cfg)?;
        Self::bind(listen, service).await
    }

    pub async fn bind(listen: SocketAddr, service: EdgeService) -> io::Result<Self> {
        let edge = service.clone();
        let (addr, source) = Source::bind(listen).await?;
        let listener = Listener::tcp(addr, source, MAX_CONNECTIONS, move |socket| {
            let handler = edge.clone();
            async move { handler.serve(socket).await }
        });
        Ok(Self { listener, service })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.listener.addr
    }
    pub fn service(&self) -> &EdgeService {
        &self.service
    }
    pub fn is_finished(&self) -> bool {
        self.listener.is_finished()
    }

    pub async fn shutdown(self) -> io::Result<()> {
        self.listener.shutdown().await
    }
}

/// Can be used independently on a shared TCP port, for example before REALITY.
#[derive(Clone)]
pub struct EdgeService(Arc<Inner>);

struct Inner {
    hosts: Arc<RwLock<Hosts>>,
    worker: Option<tokio::sync::Mutex<acme::Worker>>,
    changes: watch::Sender<()>,
    panel: Client,
    bearer: RwLock<Zeroizing<String>>,
    connections: Arc<Quota>,
    requests: Arc<Quota>,
    large: Arc<Quota>,
}

impl EdgeService {
    pub fn new(cfg: EdgeConfig) -> io::Result<Self> {
        let base = cfg.panel_base.trim_end_matches('/');
        let panel = Client::new(base.strip_suffix("/api/node/v1").unwrap_or(base))
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid panel address"))?;
        Self::with_client(cfg, panel)
    }

    pub fn with_client(cfg: EdgeConfig, panel: Client) -> io::Result<Self> {
        if cfg.bearer.trim().is_empty() {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "missing Edge credentials"));
        }
        Ok(Self(Arc::new(Inner {
            hosts: Arc::new(RwLock::new(Hosts::new(&cfg.hosts, &cfg.cert_pem, &cfg.key_pem)?)),
            worker: None,
            changes: watch::channel(()).0,
            panel,
            bearer: RwLock::new(cfg.bearer),
            connections: Quota::new(MAX_CONNECTIONS, 128),
            requests: Quota::new(64, 16),
            large: Quota::new(8, 4),
        })))
    }

    /// Starts TLS-ALPN-01 issuance. Only explicit calls may contact an authority.
    /// Additional names receive a certificate but may never serve a link.
    pub fn acme(
        panel: Client,
        bearer: String,
        hosts: Vec<String>,
        extra: Vec<String>,
        state: StateDir,
        directory: String,
    ) -> io::Result<Self> {
        Self::acme_with_roots(panel, bearer, hosts, extra, state, directory, None)
    }

    /// A private ACME directory can have its own trust store. The supplied
    /// roots replace system roots only on this directory's HTTPS client.
    pub fn acme_with_roots(
        panel: Client,
        bearer: String,
        hosts: Vec<String>,
        extra: Vec<String>,
        state: StateDir,
        directory: String,
        roots: Option<tokio_rustls::rustls::RootCertStore>,
    ) -> io::Result<Self> {
        if bearer.trim().is_empty() {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "missing Edge credentials"));
        }
        let changes = watch::channel(()).0;
        let (hosts, worker) = acme::start(hosts, extra, state, directory, roots, changes.clone())?;
        Ok(Self(Arc::new(Inner {
            hosts,
            worker: Some(tokio::sync::Mutex::new(worker)),
            changes,
            panel,
            bearer: RwLock::new(Zeroizing::new(bearer)),
            connections: Quota::new(MAX_CONNECTIONS, 128),
            requests: Quota::new(64, 16),
            large: Quota::new(8, 4),
        })))
    }

    /// Return the current PEM chain and key for a sibling listener (Hysteria).
    pub fn certificate(&self, name: &str) -> Option<(Vec<u8>, Vec<u8>)> {
        let hosts = self.0.hosts.read().unwrap();
        let id = hosts.identity(name)?;
        Some((id.cert.clone(), id.key.to_vec()))
    }

    /// Includes certificate-only names such as Hysteria 2 profiles.
    pub fn problem(&self, name: &str) -> Option<&'static str> {
        self.0.hosts.read().unwrap().problems.get(name).copied()
    }

    /// Re-read report and certificate after the channel changes. Subscribe
    /// before the initial read to cover a concurrent renewal.
    pub fn changes(&self) -> watch::Receiver<()> {
        self.0.changes.subscribe()
    }

    pub fn report(&self) -> Vec<ReportEdge> {
        self.0.hosts.read().unwrap().report()
    }

    /// Existing HTTP/2 streams and keep-alive sockets share the updated credential.
    pub fn replace_bearer(&self, bearer: String) -> io::Result<()> {
        if bearer.trim().is_empty() {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "missing Edge credentials"));
        }
        *self.0.bearer.write().unwrap() = Zeroizing::new(bearer);
        Ok(())
    }

    pub async fn replace_managed_hosts(&self, names: Vec<String>, extra: Vec<String>) -> io::Result<()> {
        let worker = self.0.worker.as_ref().ok_or_else(cert::invalid_cert)?;
        worker.lock().await.replace(names, extra).await
    }

    /// Stop serving all names, including on open HTTP connections. Wait
    /// for the last ACME write before the caller removes any credentials.
    pub async fn retire(&self) {
        self.0.hosts.write().unwrap().names.clear();
        self.0.changes.send_replace(());
        if let Some(worker) = &self.0.worker {
            worker.lock().await.stop_except(&Default::default()).await;
        }
    }

    /// Check every hostname against the new certificate before replacing any.
    pub fn replace_hosts(&self, hosts: &[String], cert_pem: &[u8], key_pem: &[u8]) -> io::Result<()> {
        if self.0.worker.is_some() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "cannot replace a managed identity",
            ));
        }
        let next = Hosts::new(hosts, cert_pem, key_pem)?;
        *self.0.hosts.write().unwrap() = next;
        self.0.changes.send_replace(());
        Ok(())
    }

    /// Recognize a TLS ClientHello without consuming bytes from another role.
    pub async fn matches(&self, socket: &TcpStream) -> bool {
        self.matched_host(socket).await.is_some()
    }

    /// Peek without taking any bytes from the next protocol on a shared port.
    /// The caller can track the name and retire only connections to removed hosts.
    pub async fn matched_host(&self, socket: &TcpStream) -> Option<String> {
        timeout(PEEK_TIMEOUT, self.peek(socket)).await.ok().flatten()
    }

    async fn peek(&self, socket: &TcpStream) -> Option<String> {
        let mut bytes = vec![0_u8; MAX_HEADER_BYTES];
        let mut acceptor = Acceptor::default();
        let mut consumed = 0;
        while consumed < bytes.len() {
            let Ok(size) = socket.peek(&mut bytes).await else {
                return None;
            };
            if size == 0 || bytes[0] != 22 {
                return None;
            }
            if size <= consumed {
                // peek stays readable while an incomplete record is buffered.
                sleep(Duration::from_millis(5)).await;
                continue;
            }
            let mut input = &bytes[consumed..size];
            while !input.is_empty() {
                match acceptor.read_tls(&mut input) {
                    Ok(0) | Err(_) => return None,
                    Ok(n) => consumed += n,
                }
                match acceptor.accept() {
                    Ok(Some(accepted)) => {
                        let hello = accepted.client_hello();
                        let name = hello.server_name()?.to_ascii_lowercase();
                        return self.0.hosts.read().unwrap().owns(hello).then_some(name);
                    }
                    Ok(None) => {}
                    Err(_) => return None,
                }
            }
        }
        None
    }

    pub async fn serve(&self, socket: TcpStream) -> io::Result<()> {
        let ip = socket.peer_addr()?.ip().to_canonical();
        let Some(_connection) = self.0.connections.acquire(ip) else {
            return Ok(());
        };
        let (mut tls, challenge) = timeout(HEADER_TIMEOUT, async {
            let start = LazyConfigAcceptor::new(Acceptor::default(), socket).await?;
            let (cfg, challenge) = self
                .0
                .hosts
                .read()
                .unwrap()
                .select(start.client_hello())
                .ok_or_else(|| io::Error::new(io::ErrorKind::PermissionDenied, "unavailable Edge host"))?;
            Ok::<_, io::Error>((start.into_stream(cfg).await?, challenge))
        })
        .await?
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "Edge TLS handshake failed"))?;
        if challenge {
            return tls.shutdown().await;
        }
        let sni = tls
            .get_ref()
            .1
            .server_name()
            .ok_or_else(cert::invalid_cert)?
            .to_ascii_lowercase();
        let edge = self.clone();
        let h2 = tls.get_ref().1.alpn_protocol() == Some(b"h2");
        let timer = deadline::Connection::new(h2);
        let incoming = timer.clone();
        let tls = tokio_util::io::InspectReader::new(tls, move |bytes: &[u8]| {
            if !h2 && !bytes.is_empty() {
                incoming.header();
            }
        });
        let requests = timer.clone();
        let host = sni.clone();
        let handler = service_fn(move |request| {
            let window = requests.request();
            let hostname = sni.clone();
            let this = edge.clone();
            async move { Ok::<_, Infallible>(this.answer(request, ip, &hostname, window).await) }
        });
        let mut http = Builder::new(TokioExecutor::new());
        http.http1()
            .max_buf_size(MAX_HEADER_BYTES)
            .timer(TokioTimer::new())
            .header_read_timeout(None);
        http.http2()
            .max_header_list_size(MAX_HEADER_BYTES as u32)
            .max_concurrent_streams(16)
            .timer(TokioTimer::new());
        // A name can keep its certificate for Hysteria after its public
        // links are removed. A change to a different name keeps this HTTP
        // connection alive, even on a port shared with another role.
        let mut changes = self.changes();
        let revoked = async {
            while self.0.hosts.read().unwrap().names.contains(&host) {
                if changes.changed().await.is_err() {
                    break;
                }
            }
        };
        tokio::select! {
            biased;
            _ = revoked => Ok(()),
            _ = timer.expired() => Err(io::ErrorKind::TimedOut.into()),
            result = http.serve_connection(TokioIo::new(tls), handler) => {
                result.map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid Edge HTTP stream"))
            }
        }
    }

    async fn answer(&self, mut req: Request<Incoming>, ip: IpAddr, sni: &str, window: deadline::Request) -> Reply {
        if !matches!(*req.method(), Method::GET | Method::HEAD) {
            let mut res = empty(StatusCode::METHOD_NOT_ALLOWED);
            res.headers_mut()
                .insert(header::ALLOW, HeaderValue::from_static("GET, HEAD"));
            return res;
        }
        if !matches_host(&req, sni) || !self.0.hosts.read().unwrap().names.contains(sni) {
            return empty(StatusCode::NOT_FOUND);
        }
        let headers = request_headers(req.headers());
        if headers.len() > MAX_HEADERS {
            return empty(StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE);
        }
        let request = LinkRequest {
            v: 1,
            host: sni.to_owned(),
            client: ip.to_string(),
            method: req.method().to_string(),
            path: req.uri().path().to_owned(),
            headers,
        };
        // Schema validation rejects encoded paths, extra segments and non-link URLs.
        if request.validate().is_err() {
            return empty(StatusCode::NOT_FOUND);
        }
        // GET and HEAD have no body in the panel protocol. Read any body
        // without collecting it, under the same deadline as the request.
        while let Some(frame) = req.body_mut().frame().await {
            if frame.is_err() {
                return empty(StatusCode::BAD_REQUEST);
            }
        }
        window.panel();
        let Some(slot) = self.0.requests.acquire(ip) else {
            return unavailable();
        };
        if !self.0.hosts.read().unwrap().names.contains(sni) {
            return empty(StatusCode::NOT_FOUND);
        }
        let bearer = self.0.bearer.read().unwrap().clone();
        let Ok((answer, large)) = self
            .0
            .panel
            .links_with_budget(&bearer, &request, || self.0.large.acquire(ip))
            .await
        else {
            return unavailable();
        };
        if !self.0.hosts.read().unwrap().names.contains(sni) {
            return empty(StatusCode::NOT_FOUND);
        }
        let gzip = accepts_gzip(req.headers());
        let head = req.method() == Method::HEAD;
        // Compression of a multi-MiB subscription must not block other sockets.
        let reply = if gzip && answer.body.len() >= 1024 {
            tokio::task::spawn_blocking(move || response(answer, head, gzip, slot, large, window))
                .await
                .ok()
                .flatten()
        } else {
            response(answer, head, gzip, slot, large, window)
        };
        reply.unwrap_or_else(unavailable)
    }
}

fn matches_host(req: &Request<Incoming>, sni: &str) -> bool {
    let host = req.headers().get_all(header::HOST);
    let mut values = host.iter();
    let matches = |a: &Authority| a.host().eq_ignore_ascii_case(sni) && !a.as_str().contains('@');
    let valid_host = match values.next() {
        None => req.uri().authority().is_some(),
        Some(raw) => raw
            .to_str()
            .ok()
            .and_then(|s| s.parse::<Authority>().ok())
            .as_ref()
            .is_some_and(matches),
    };
    valid_host && values.next().is_none() && req.uri().authority().is_none_or(matches)
}

fn hop_by_hop(name: &str) -> bool {
    matches!(
        name,
        "connection"
            | "proxy-connection"
            | "keep-alive"
            | "te"
            | "trailer"
            | "transfer-encoding"
            | "upgrade"
            | "content-length"
    )
}

fn request_headers(headers: &HeaderMap) -> Vec<LinkHeader> {
    let named: HashSet<_> = headers
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .map(|s| s.trim().to_ascii_lowercase())
        .collect();
    let mut sent = Vec::new();
    for key in headers.keys() {
        let name = key.as_str();
        if name.len() > 64
            || hop_by_hop(name)
            || named.contains(name)
            || matches!(name, "host" | "cookie" | "authorization" | "proxy-authorization")
        {
            continue;
        }
        let value = headers
            .get_all(key)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .collect::<Vec<_>>()
            .join(", ");
        if value.len() <= 2048 {
            sent.push(LinkHeader {
                name: name.to_owned(),
                value,
            });
        }
    }
    sent.sort_by(|a, b| a.name.cmp(&b.name));
    sent
}

fn empty(status: StatusCode) -> Reply {
    let mut reply = Response::new(Full::new(Bytes::new()));
    *reply.status_mut() = status;
    reply
}

fn unavailable() -> Reply {
    let mut reply = empty(StatusCode::SERVICE_UNAVAILABLE);
    reply
        .headers_mut()
        .insert(header::RETRY_AFTER, HeaderValue::from_static("30"));
    reply
}

fn accepts_gzip(headers: &HeaderMap) -> bool {
    headers
        .get_all(header::ACCEPT_ENCODING)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .any(|item| {
            let mut fields = item.split(';');
            let gzip = fields
                .next()
                .is_some_and(|name| name.trim().eq_ignore_ascii_case("gzip"));
            gzip && fields.all(|param| {
                param.split_once('=').is_some_and(|(key, value)| {
                    key.trim().eq_ignore_ascii_case("q")
                        && value.trim().parse::<f32>().is_ok_and(|q| q > 0.0 && q <= 1.0)
                })
            })
        })
}

fn response(
    answer: LinkAnswer,
    head: bool,
    gzip: bool,
    slot: Permit,
    large: Option<Permit>,
    window: deadline::Request,
) -> Option<Reply> {
    let mut reply = empty(StatusCode::from_u16(answer.status).ok()?);
    let named: HashSet<_> = answer
        .headers
        .iter()
        .filter(|h| h.name == "connection")
        .flat_map(|h| h.value.split(','))
        .map(|s| s.trim().to_ascii_lowercase())
        .collect();
    for header in answer.headers {
        if hop_by_hop(&header.name) || named.contains(&header.name) {
            continue;
        }
        reply.headers_mut().append(
            HeaderName::from_bytes(header.name.as_bytes()).ok()?,
            HeaderValue::from_str(&header.value).ok()?,
        );
    }
    if !matches!(answer.status, 204 | 304) {
        let mut data = answer.body.into_bytes();
        if data.len() >= 1024 && !reply.headers().contains_key(header::CONTENT_ENCODING) {
            reply
                .headers_mut()
                .append(header::VARY, HeaderValue::from_static("Accept-Encoding"));
            if gzip {
                if !head {
                    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
                    encoder.write_all(&data).ok()?;
                    data = encoder.finish().ok()?;
                }
                reply
                    .headers_mut()
                    .insert(header::CONTENT_ENCODING, HeaderValue::from_static("gzip"));
            }
        }
        if head {
            return Some(reply);
        }
        window.writing(data.len());
        let content = HeldBody {
            data,
            _window: window,
            _slot: slot,
            _large: large,
        };
        *reply.body_mut() = Full::new(Bytes::from_owner(content));
    }
    Some(reply)
}

// The quota follows the bytes while hyper writes to slow clients.
struct HeldBody {
    data: Vec<u8>,
    _window: deadline::Request,
    _slot: Permit,
    _large: Option<Permit>,
}

impl AsRef<[u8]> for HeldBody {
    fn as_ref(&self) -> &[u8] {
        &self.data
    }
}

struct Quota {
    max: usize,
    each: usize,
    counts: Mutex<(usize, HashMap<IpAddr, usize>)>,
}

impl Quota {
    fn new(max: usize, each: usize) -> Arc<Self> {
        Arc::new(Self {
            max,
            each,
            counts: Mutex::default(),
        })
    }

    fn acquire(self: &Arc<Self>, ip: IpAddr) -> Option<Permit> {
        let key = match ip {
            IpAddr::V6(v6) => IpAddr::V6(Ipv6Addr::from(u128::from(v6) & (u128::MAX << 64))),
            v4 => v4,
        };
        let mut counts = self.counts.lock().unwrap();
        if counts.0 >= self.max || counts.1.get(&key).copied().unwrap_or_default() >= self.each {
            return None;
        }
        counts.0 += 1;
        *counts.1.entry(key).or_default() += 1;
        Some(Permit {
            quota: self.clone(),
            key,
        })
    }
}

struct Permit {
    quota: Arc<Quota>,
    key: IpAddr,
}

impl Drop for Permit {
    fn drop(&mut self) {
        let mut counts = self.quota.counts.lock().unwrap();
        counts.0 -= 1;
        let n = counts.1.get_mut(&self.key).unwrap();
        *n -= 1;
        if *n == 0 {
            counts.1.remove(&self.key);
        }
    }
}
