use crate::{Accounts, Target, Transport, decode_short, egress, exits::Exits, udp};
use abyss_wire::vless;
use anyhow::{Context, Result, ensure};
use meow_proxy::vless_inbound::{
    VisionServerConn, VisionServerMode, VlessAddr, VlessRequestCommand, read_vless_request,
};
pub use meow_transport::Stream;
use meow_transport::reality_server::{RealityServer, RealityServerAccept, RealityServerConfig};
use std::{
    collections::{HashMap, HashSet, VecDeque},
    net::{IpAddr, SocketAddr},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
use tokio::{
    io::AsyncWriteExt,
    net::{TcpListener, TcpStream},
    sync::{mpsc, oneshot},
    task::JoinSet,
    time::{Instant, sleep, timeout},
};
use tokio_util::task::{AbortOnDropHandle, TaskTracker};
use uuid::Uuid;

const HANDSHAKE: Duration = Duration::from_secs(12);
const LIMIT: usize = 4096;
const PATIENCE: Duration = Duration::from_secs(15);
const MAX_WAIT: Duration = Duration::from_secs(10);
const REMEMBER: Duration = Duration::from_secs(24 * 60 * 60);
const BURST: u32 = 250;
const EVERY_SOURCE: Duration = Duration::from_millis(5); // 200 per second in total
const ONE_SOURCE: Duration = Duration::from_millis(20); // 50 per second per source
const MAX_SOURCES: usize = 8192;
const MAX_WAITING: usize = 2000;

pub(crate) fn source(peer: IpAddr) -> IpAddr {
    match peer.to_canonical() {
        IpAddr::V4(a) => IpAddr::V4(a),
        IpAddr::V6(a) => IpAddr::V6((u128::from(a) & (u128::MAX << 64)).into()),
    }
}

/// Time at which a full burst is available again.
struct Bucket(Instant);

impl Bucket {
    fn wait(&self, now: Instant, step: Duration) -> Duration {
        self.0.saturating_duration_since(now).saturating_sub(step * (BURST - 1))
    }

    fn spend(&mut self, now: Instant, step: Duration) {
        self.0 = self.0.max(now) + step;
    }
}

struct Source<T> {
    pending: VecDeque<(Instant, T)>,
    bucket: Bucket,
    authenticated: Arc<AtomicBool>,
    remembered_until: Option<Instant>,
}

impl<T> Source<T> {
    // A single Forwarder can carry a whole mesh. Once the source has
    // authenticated it gets the capacity of the listener.
    fn refresh(&mut self, now: Instant) {
        if self.authenticated.swap(false, Ordering::Relaxed) {
            if self.remembered_until.is_none() {
                self.bucket = Bucket(now);
            }
            self.remembered_until = Some(now + REMEMBER);
        } else if self.remembered_until.is_some_and(|until| until <= now) {
            self.remembered_until = None;
        }
    }
}

/// Waiters own a socket, not a task. On a shared port only unknown
/// sources wait. A dedicated Relay has an aggregate limit as well.
struct RelayGate<T> {
    all: Bucket,
    sources: HashMap<IpAddr, Source<T>>,
    turns: VecDeque<IpAddr>,
    waiting: usize,
    swept: Instant,
}

enum Admission<T> {
    Empty,
    Wait(Duration),
    Ready(T, Arc<AtomicBool>),
}

impl<T> RelayGate<T> {
    fn new(now: Instant) -> Self {
        Self {
            all: Bucket(now),
            sources: HashMap::new(),
            turns: VecDeque::new(),
            waiting: 0,
            swept: now,
        }
    }

    fn push(&mut self, peer: IpAddr, item: T, now: Instant, entrances: Option<&HashSet<IpAddr>>) -> bool {
        if now.duration_since(self.swept) >= Duration::from_secs(1) {
            self.swept = now;
            self.sources.retain(|_, s| {
                s.refresh(now);
                !s.pending.is_empty()
                    || s.remembered_until.is_some()
                    || s.bucket.0 > now
                    || Arc::strong_count(&s.authenticated) > 1
            });
        }
        let key = source(peer);
        if self.waiting >= MAX_WAITING || (self.sources.len() >= MAX_SOURCES && !self.sources.contains_key(&key)) {
            return false;
        }
        let s = self.sources.entry(key).or_insert_with(|| Source {
            pending: VecDeque::new(),
            bucket: Bucket(now),
            authenticated: Arc::default(),
            remembered_until: None,
        });
        s.refresh(now);
        let known = s.remembered_until.is_some() || entrances.is_some_and(|peers| peers.contains(&key));
        let cap = if known { MAX_WAITING } else { 500 };
        if s.pending.len() >= cap {
            return false;
        }
        if s.pending.is_empty() {
            self.turns.push_back(key);
        }
        s.pending.push_back((now, item));
        self.waiting += 1;
        true
    }

    fn next(&mut self, now: Instant, entrances: Option<&HashSet<IpAddr>>) -> Admission<T> {
        if self.waiting == 0 {
            return Admission::Empty;
        }
        let global = self.all.wait(now, EVERY_SOURCE);
        if entrances.is_none() && !global.is_zero() {
            return Admission::Wait(global);
        }
        let mut delay = ONE_SOURCE;
        for _ in 0..self.turns.len() {
            let key = self.turns.pop_front().unwrap();
            let s = self.sources.get_mut(&key).unwrap();
            while s
                .pending
                .front()
                .is_some_and(|(at, _)| now.duration_since(*at) >= MAX_WAIT)
            {
                s.pending.pop_front();
                self.waiting -= 1;
            }
            if s.pending.is_empty() {
                continue;
            }
            s.refresh(now);
            let step = if s.remembered_until.is_some() {
                EVERY_SOURCE
            } else {
                ONE_SOURCE
            };
            let shared_known = entrances.is_some_and(|peers| s.remembered_until.is_some() || peers.contains(&key));
            let wait = if shared_known {
                Duration::ZERO
            } else {
                s.bucket.wait(now, step)
            };
            if !wait.is_zero() {
                self.turns.push_back(key);
                delay = delay.min(wait);
                continue;
            }
            let (_, item) = s.pending.pop_front().unwrap();
            self.waiting -= 1;
            if !s.pending.is_empty() {
                self.turns.push_back(key);
            }
            if entrances.is_none() {
                self.all.spend(now, EVERY_SOURCE);
            }
            if !shared_known {
                s.bucket.spend(now, step);
            }
            return Admission::Ready(item, s.authenticated.clone());
        }
        if self.waiting == 0 {
            Admission::Empty
        } else {
            Admission::Wait(delay)
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct Reality {
    pub private: [u8; 32],
    pub short_ids: Vec<String>,
    pub names: Vec<String>,
    pub target: String,
    pub max_time_diff_sec: u64,
}

impl Reality {
    fn acceptor(&self) -> Result<RealityServer> {
        ensure!(
            !self.names.is_empty()
                && self.names.iter().all(|n| !n.is_empty())
                && !self.short_ids.is_empty()
                && self.private != [0; 32],
            "missing REALITY credentials"
        );
        ensure!(
            self.target.parse::<SocketAddr>().is_ok_and(|addr| addr.port() != 0)
                || self.target.rsplit_once(':').is_some_and(|(host, p)| {
                    !host.contains(':') && meow_common::is_valid_host(host) && p.parse::<u16>().is_ok_and(|p| p > 0)
                }),
            "invalid REALITY target"
        );
        Ok(RealityServer::new(&RealityServerConfig {
            private_key: self.private,
            server_names: self.names.iter().cloned().collect(),
            short_ids: self.short_ids.iter().map(|s| decode_short(s)).collect::<Result<_>>()?,
            max_time_difference: Some(Duration::from_secs(self.max_time_diff_sec)),
            now: None,
            require_x25519_mlkem768: false,
        })?)
    }
}

pub type Handler<S> = Arc<dyn Fn(S) -> std::pin::Pin<Box<dyn Future<Output = Result<()>> + Send>> + Send + Sync>;
pub type RelayHandler = Handler<Box<dyn Stream>>;
pub type EdgeHandler =
    Arc<dyn Fn(TcpStream) -> std::pin::Pin<Box<dyn Future<Output = Result<Option<TcpStream>>> + Send>> + Send + Sync>;

enum Incoming {
    Direct(TcpListener),
    Shared(mpsc::Receiver<TcpStream>),
}

impl Incoming {
    async fn accept(&mut self) -> std::io::Result<Option<(TcpStream, SocketAddr)>> {
        match self {
            Self::Direct(listener) => listener.accept().await.map(Some),
            Self::Shared(rx) => {
                let Some(socket) = rx.recv().await else {
                    return Ok(None);
                };
                let peer = socket.peer_addr()?;
                Ok(Some((socket, peer)))
            }
        }
    }
}

#[derive(Clone)]
pub struct Listener {
    /// Every transport has it, except for a WebSocket.
    pub reality: Option<Reality>,
    pub accounts: Accounts,
    /// This credential can enter the relay only. The requested destination is ignored.
    pub relay: Option<(Uuid, RelayHandler)>,
    pub edge: Option<EdgeHandler>,
    pub exit: bool,
    pub transport: Transport,
    /// More transports on the same REALITY port, whether `exit` or not. The
    /// caller sees to it that no request fits two of them.
    pub profiles: Vec<Transport>,
    exits: Exits,
}

impl Listener {
    pub fn new(reality: Reality, accounts: Accounts) -> Self {
        Self::open(Some(reality), Default::default(), accounts)
    }

    /// Plain HTTP behind a server that ends TLS. Every client has the address
    /// of that server here. A relay is found at its credential as well.
    pub fn websocket(path: String, accounts: Accounts) -> Self {
        Self::open(None, Transport::WebSocket { path }, accounts)
    }

    fn open(reality: Option<Reality>, transport: Transport, accounts: Accounts) -> Self {
        Self {
            reality,
            accounts,
            relay: None,
            edge: None,
            exit: true,
            transport,
            profiles: Vec::new(),
            exits: Default::default(),
        }
    }

    pub fn validate(&self) -> Result<()> {
        self.acceptor().map(drop)
    }

    fn acceptor(&self) -> Result<Option<RealityServer>> {
        if let Some((id, _)) = &self.relay {
            ensure!(!self.accounts.contains(*id), "relay identity conflicts with a device");
        }
        self.transport.validate()?;
        let websocket = matches!(self.transport, Transport::WebSocket { .. });
        ensure!(websocket == self.reality.is_none(), "invalid transport security");
        for profile in &self.profiles {
            profile.validate()?;
            let shares = !websocket && !matches!(profile, Transport::WebSocket { .. });
            ensure!(shares, "only REALITY profiles share a port");
        }
        self.reality.as_ref().map(Reality::acceptor).transpose()
    }

    pub async fn bind(self, addr: SocketAddr) -> Result<Server> {
        let listener = TcpListener::from_std(abyss_core::listen::tcp(addr)?)?;
        let addr = listener.local_addr()?;
        self.start(addr, Incoming::Direct(listener))
    }

    /// The caller owns the listening socket and routes classified TCP
    /// connections here. ACLs use the kernel peer address of each socket.
    pub fn serve_incoming(self, addr: SocketAddr, incoming: mpsc::Receiver<TcpStream>) -> Result<Server> {
        self.start(addr, Incoming::Shared(incoming))
    }

    fn start(mut self, addr: SocketAddr, mut listener: Incoming) -> Result<Server> {
        let acceptor = self.acceptor()?;
        self.accounts = self.accounts.listener();
        self.exits = Exits::default();
        let own = self.exit.then(|| self.transport.clone());
        for transport in own.into_iter().chain(self.profiles.drain(..)) {
            self.exits.open(transport);
        }
        let exits = self.exits.clone();
        let transport = self.transport.clone();
        let tasks = self.accounts.tasks.clone();
        let opts = Arc::new(self);
        let task = tokio::spawn(async move {
            let mut connections = JoinSet::new();
            let mut gate = opts.relay.is_some().then(|| RelayGate::new(Instant::now()));
            loop {
                let mut wait = None;
                let mut waiting = 0;
                if let Some(gate) = &mut gate {
                    let entrances = (!opts.exits.is_empty()).then(|| opts.accounts.entrance_sources());
                    match gate.next(Instant::now(), entrances.as_deref()) {
                        Admission::Ready((socket, peer), known) => {
                            let config = opts.clone();
                            let receiver = acceptor.clone();
                            connections.spawn(opts.accounts.tasks.track_future(async move {
                                let (tx, rx) = oneshot::channel();
                                let run = config.connection(socket, peer, receiver, Some(tx));
                                tokio::pin!(run);
                                // Bound the combined handshake and any unauthenticated
                                // fallback. A verified relay lane can live indefinitely.
                                tokio::select! {
                                    _ = &mut run => {}
                                    Ok(()) = rx => {
                                        known.store(true, Ordering::Relaxed);
                                        let _ = run.await;
                                    }
                                    _ = sleep(PATIENCE) => {}
                                }
                            }));
                            continue;
                        }
                        Admission::Wait(delay) => wait = Some(delay),
                        Admission::Empty => {}
                    }
                    waiting = gate.waiting;
                }
                tokio::select! {
                    // A task panic ends just that connection. Tokio already invokes
                    // the panic hook, and no peer information needs to be logged.
                    Some(_) = connections.join_next(), if !connections.is_empty() => {}
                    _ = sleep(wait.unwrap_or_default()), if wait.is_some() => {}
                    incoming = listener.accept(), if connections.len() + waiting < LIMIT => {
                        let (socket,peer) = match incoming {
                            Ok(Some(pair)) => pair,
                            Ok(None) => break,
                            Err(_) => {
                                sleep(Duration::from_millis(100)).await;
                                continue;
                            }
                        };
                        if let Some(gate) = &mut gate {
                            let entrances = (!opts.exits.is_empty()).then(|| opts.accounts.entrance_sources());
                            gate.push(peer.ip(), (socket, peer.ip()), Instant::now(), entrances.as_deref());
                            continue;
                        }
                        let config = opts.clone();
                        let receiver = acceptor.clone();
                        connections.spawn(opts.accounts.tasks.track_future(async move {
                            let _ = config.connection(socket,peer.ip(),receiver,None).await;
                        }));
                    }
                }
            }
        });
        Ok(Server {
            addr,
            tasks,
            exits,
            transport,
            task: AbortOnDropHandle::new(task),
        })
    }

    async fn connection(
        &self,
        socket: TcpStream,
        peer: IpAddr,
        receiver: Option<RealityServer>,
        mut verified: Option<oneshot::Sender<()>>,
    ) -> Result<()> {
        socket.set_nodelay(true)?;
        let socket = if let Some(handler) = &self.edge {
            let Some(socket) = handler(socket).await? else {
                return Ok(());
            };
            socket
        } else {
            socket
        };
        // A multiplexed carrier may stay idle between requests indefinitely.
        // Discover a vanished client even when no stream is writing to it.
        let mut carrier = None;
        if self.transport != Transport::Tcp {
            keep_alive(&socket2::SockRef::from(&socket));
        } else if self.exits.has_http() {
            // Next to Vision only an authenticated client that speaks HTTP/2
            // gets the probes. A stranger sees the port as it is without it.
            carrier = socket2::SockRef::from(&socket).try_clone().ok();
        }
        let Some((receiver, reality)) = receiver.zip(self.reality.as_ref()) else {
            return self.websocket_connection(socket, peer, verified).await;
        };
        let mut stream = match timeout(HANDSHAKE, receiver.accept(Box::new(socket))).await?? {
            RealityServerAccept::Authenticated(s) => s,
            RealityServerAccept::Cover(cover) => {
                drop(carrier);
                let origin = timeout(HANDSHAKE, TcpStream::connect(&reality.target)).await??;
                cover.relay(Box::new(origin)).await?;
                return Ok(());
            }
        };
        // A shared exit may carry an idle HTTP/2 session before its first
        // VLESS stream. REALITY ends the admission timeout, while every
        // stream must still authenticate its own credential below.
        if !self.exits.is_empty()
            && let Some(tx) = verified.take()
        {
            let _ = tx.send(());
        }
        use tokio::io::AsyncReadExt;
        let first = timeout(HANDSHAKE, stream.read_u8()).await??;
        let head = [first];
        if first == b'P' && self.exits.has_http() {
            if let Some(socket) = carrier.take() {
                keep_alive(&socket);
            }
            let (reader, writer) = tokio::io::split(stream);
            let joined = tokio::io::join(head.as_slice().chain(reader), writer);
            return crate::http2::serve(joined, peer, self.accounts.clone(), self.exits.clone()).await;
        }
        drop(carrier);
        let request = timeout(HANDSHAKE, read_vless_request(&mut head.as_slice().chain(&mut stream))).await??;
        let id = Uuid::from_bytes(request.uuid);
        let mode = match request.command {
            VlessRequestCommand::Tcp { .. } => VisionServerMode::Tcp,
            VlessRequestCommand::Mux => VisionServerMode::Xudp,
        };
        let io = VisionServerConn::new(stream, request.uuid, mode);
        if let Some((relay, handler)) = &self.relay
            && id == *relay
        {
            ensure!(mode == VisionServerMode::Tcp, "relay requires TCP");
            if let Some(tx) = verified {
                let _ = tx.send(());
            }
            return handler(Box::new(io)).await;
        }
        let exit = self.exits.find(&Transport::Tcp).context("no TCP exit")?;
        let lease = self.accounts.grant(Ok(id), peer)?;
        let run = async {
            match request.command {
                VlessRequestCommand::Tcp { port, target } => {
                    let host = match target {
                        VlessAddr::Ipv4(a) => IpAddr::from(a).to_string(),
                        VlessAddr::Ipv6(a) => IpAddr::from(a).to_string(),
                        VlessAddr::Domain(a) => a.to_string(),
                    };
                    egress::tcp(io, &lease, Target { host, port }).await
                }
                VlessRequestCommand::Mux => udp::xudp(io, &lease, &exit.sessions.udp).await,
            }
        };
        tokio::select! {biased; _=exit.stop.cancelled()=>Ok(()), _=lease.revoked()=>Ok(()), res=run=>res}
    }

    async fn websocket_connection(
        &self,
        socket: TcpStream,
        peer: IpAddr,
        verified: Option<oneshot::Sender<()>>,
    ) -> Result<()> {
        let accept = async {
            let Some(mut stream) = crate::websocket::accept(socket, |path| self.serves(path)).await? else {
                return anyhow::Ok(None);
            };
            let id = Uuid::from_bytes(vless::credential(&mut stream).await?);
            let relay = self.relay.as_ref().filter(|(known, _)| id == *known);
            let exit = match relay {
                Some(_) => None,
                None => Some((
                    self.exits.find(&self.transport).context("exit paused")?,
                    self.accounts.grant(Ok(id), peer)?,
                )),
            };
            let request = vless::request(&mut stream).await?;
            Ok(Some((stream, relay, exit, request)))
        };
        let Some((mut stream, relay, exit, request)) = timeout(HANDSHAKE, accept).await?? else {
            return Ok(());
        };
        if let Some(tx) = verified {
            let _ = tx.send(());
        }
        if let Some((_, handler)) = relay {
            ensure!(matches!(request, vless::Request::Tcp(..)), "relay requires TCP");
            stream.write_all(&vless::ACCEPTED).await?;
            return handler(stream).await;
        }
        let Some((exit, lease)) = exit else { return Ok(()) };
        let serve = egress::serve(stream, &lease, request, &exit.sessions.udp);
        tokio::select! {biased; _=exit.stop.cancelled()=>Ok(()), res=serve=>res}
    }

    fn serves(&self, path: &str) -> bool {
        let relay = self.relay.as_ref().map(|(id, _)| format!("/{id}"));
        relay.as_deref() == Some(path) || matches!(&self.transport, Transport::WebSocket { path: own } if own == path)
    }
}

fn keep_alive(socket: &socket2::Socket) {
    let probes = socket2::TcpKeepalive::new()
        .with_time(Duration::from_secs(300))
        .with_interval(Duration::from_secs(15))
        .with_retries(9);
    let _ = socket.set_tcp_keepalive(&probes);
}

/// Dropping the listener drops every accepted connection, including half-open handshakes.
pub struct Server {
    addr: SocketAddr,
    task: AbortOnDropHandle<()>,
    exits: Exits,
    transport: Transport,
    tasks: TaskTracker,
}
impl Server {
    pub fn local_addr(&self) -> SocketAddr {
        self.addr
    }
    pub fn is_running(&self) -> bool {
        !self.task.is_finished()
    }
    /// Pause or resume the transport of the listener itself, independently of
    /// co-located Relay lanes and profiles.
    pub fn set_exit(&self, enabled: bool) {
        if enabled {
            self.exits.open(self.transport.clone());
        } else {
            self.exits.close(|t| *t == self.transport);
        }
    }

    /// Replace the other profiles on this port. Those that stay keep their connections.
    pub fn set_profiles(&self, profiles: Vec<Transport>) {
        self.exits.close(|t| *t != self.transport && !profiles.contains(t));
        for transport in profiles {
            self.exits.open(transport);
        }
    }

    pub async fn shutdown(self) {
        // Release queued split uploads and their expiry tasks before waiting
        // for the last transport worker.
        self.exits.close(|_| true);
        self.task.abort();
        let _ = self.task.await;
        self.tasks.close();
        // JoinSet drop aborts the children but does not wait for their
        // destructors. Wait for stream sockets and meters to be released.
        let _ = timeout(Duration::from_millis(250), self.tasks.wait()).await;
    }
}
