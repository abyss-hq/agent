//! A fixed destination for each TCP or UDP listener. The client never supplies
//! the destination. New sessions follow DNS changes. Open sessions keep their
//! own checked upstream until they end.
use std::{
    collections::HashMap,
    io,
    net::{IpAddr, SocketAddr},
    sync::{Arc, atomic::Ordering::Relaxed},
    time::Duration,
};

use abyss_core::egress::{connect, destination_allowed};
use tokio::{
    io::copy_bidirectional,
    net::{TcpStream, UdpSocket, lookup_host},
    sync::{Mutex, OwnedSemaphorePermit, Semaphore, mpsc, oneshot},
    task::JoinSet,
    time::{Instant, sleep, timeout},
};
use tokio_util::io::InspectWriter;

use crate::{
    Traffic, Usage,
    listener::{Listener, Source},
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Protocol {
    Tcp,
    Udp,
}

#[derive(Debug, Clone)]
pub struct ForwardConfig {
    pub protocol: Protocol,
    pub listen: SocketAddr,
    pub upstream_host: String,
    pub upstream_port: u16,
    /// Public addresses of this machine, also denied after DNS resolution.
    pub own: Vec<IpAddr>,
    /// Lab override for loopback, RFC 1918 and ULA only.
    pub allow_private: bool,
    pub max_sessions: usize,
    pub idle_timeout: Duration,
}

impl ForwardConfig {
    pub fn new(protocol: Protocol, listen: SocketAddr, upstream_host: impl Into<String>, upstream_port: u16) -> Self {
        Self {
            protocol,
            listen,
            upstream_host: upstream_host.into(),
            upstream_port,
            own: Vec::new(),
            allow_private: false,
            max_sessions: match protocol {
                Protocol::Tcp => 4096,
                Protocol::Udp => 1024,
            },
            idle_timeout: match protocol {
                Protocol::Tcp => Duration::from_secs(300),
                Protocol::Udp => Duration::from_secs(120),
            },
        }
    }

    fn validate(&self) -> io::Result<()> {
        if self.upstream_port == 0
            || self.upstream_host.trim().is_empty()
            || self.max_sessions == 0
            || self.idle_timeout.is_zero()
        {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "invalid forwarding path"));
        }
        Ok(())
    }

    fn permitted(&self, addresses: impl IntoIterator<Item = IpAddr>) -> io::Result<Arc<[SocketAddr]>> {
        let mut allowed = Vec::new();
        for addr in addresses {
            let ip = addr.to_canonical();
            let looping = self.upstream_port == self.listen.port()
                && (self.listen.ip().to_canonical() == ip
                    || self.listen.ip().is_unspecified() && (ip.is_loopback() || self.own.contains(&ip)));
            if !looping && destination_allowed(ip, &self.own, self.allow_private) {
                allowed.push(SocketAddr::new(ip, self.upstream_port));
            }
        }
        if allowed.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "no permitted upstream address",
            ));
        }
        Ok(allowed.into())
    }
}

async fn machine_dns(host: String) -> io::Result<Vec<IpAddr>> {
    Ok(lookup_host((host, 0)).await?.map(|a| a.ip()).collect())
}

type Lookup = dyn Fn(String) -> std::pin::Pin<Box<dyn Future<Output = io::Result<Vec<IpAddr>>> + Send>> + Send + Sync;

struct Cached {
    at: Instant,
    result: Result<Arc<[SocketAddr]>, io::ErrorKind>,
}

struct Upstream {
    cfg: ForwardConfig,
    fixed: Option<IpAddr>,
    lookup: Box<Lookup>,
    cached: Mutex<Option<Cached>>,
}

impl Upstream {
    fn new<F, R>(cfg: ForwardConfig, lookup: F) -> io::Result<Arc<Self>>
    where
        F: Fn(String) -> R + Send + Sync + 'static,
        R: Future<Output = io::Result<Vec<IpAddr>>> + Send + 'static,
    {
        cfg.validate()?;
        let fixed = cfg.upstream_host.parse().ok();
        Ok(Arc::new(Self {
            cfg,
            fixed,
            lookup: Box::new(move |host| Box::pin(lookup(host))),
            cached: Mutex::default(),
        }))
    }

    async fn addresses(&self) -> io::Result<Arc<[SocketAddr]>> {
        // Listener readiness is independent of egress. Check every
        // configured literal just before opening its TCP or UDP socket.
        if let Some(ip) = self.fixed {
            return self.cfg.permitted([ip]);
        }
        // A single query per path covers a burst of connections. A blocked
        // answer or resolver outage must replace the last successful result.
        let mut cached = self.cached.lock().await;
        if let Some(item) = &*cached
            && item.at.elapsed() < Duration::from_secs(1)
        {
            return item.result.clone().map_err(io::Error::from);
        }
        let result = timeout(Duration::from_secs(10), (self.lookup)(self.cfg.upstream_host.clone()))
            .await
            .map_err(io::Error::from)
            .and_then(|r| r)
            .and_then(|ips| self.cfg.permitted(ips));
        *cached = Some(Cached {
            at: Instant::now(),
            result: result.as_ref().map(Arc::clone).map_err(io::Error::kind),
        });
        result
    }
}

pub struct Forwarder {
    listener: Listener,
    usage: Arc<Usage>,
    queue: Option<mpsc::Sender<TcpStream>>,
}

impl Forwarder {
    pub async fn start(cfg: ForwardConfig) -> io::Result<Self> {
        Self::start_with_resolver(cfg, machine_dns).await
    }

    /// Resolve a configured name with the caller's DNS policy. The resolver
    /// cannot choose a port or bypass the path's destination checks.
    pub async fn start_with_resolver<F, R>(cfg: ForwardConfig, lookup: F) -> io::Result<Self>
    where
        F: Fn(String) -> R + Send + Sync + 'static,
        R: Future<Output = io::Result<Vec<IpAddr>>> + Send + 'static,
    {
        Self::run(cfg, lookup, None).await
    }

    /// Accept already classified connections from a shared TCP port. The
    /// sender keeps the listening socket while upstreams are reconfigured.
    pub async fn start_incoming(cfg: ForwardConfig, incoming: mpsc::Receiver<TcpStream>) -> io::Result<Self> {
        if cfg.protocol != Protocol::Tcp {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "shared port requires TCP"));
        }
        Self::run(cfg, machine_dns, Some(incoming)).await
    }

    async fn run<F, R>(cfg: ForwardConfig, lookup: F, incoming: Option<mpsc::Receiver<TcpStream>>) -> io::Result<Self>
    where
        F: Fn(String) -> R + Send + Sync + 'static,
        R: Future<Output = io::Result<Vec<IpAddr>>> + Send + 'static,
    {
        let upstream = Upstream::new(cfg, lookup)?;
        let cfg = &upstream.cfg;
        let usage = Arc::new(Usage::default());
        let counter = usage.clone();
        let mut queue = None;
        let listener = match cfg.protocol {
            Protocol::Tcp => {
                let (addr, source) = if let Some(shared) = incoming {
                    (cfg.listen, Source::shared(shared))
                } else {
                    let (addr, mut source) = Source::bind(cfg.listen).await?;
                    queue = Some(source.join());
                    (addr, source)
                };
                Listener::tcp(addr, source, cfg.max_sessions, move |client| {
                    tcp_session(client, upstream.clone(), counter.clone())
                })
            }
            Protocol::Udp => {
                let sock = Arc::new(UdpSocket::from_std(abyss_core::listen::udp(cfg.listen)?)?);
                Listener::new(sock.local_addr()?, |stop| udp_loop(sock, upstream, counter, stop))
            }
        };
        Ok(Self { listener, usage, queue })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.listener.addr
    }

    pub fn is_finished(&self) -> bool {
        self.listener.is_finished()
    }

    /// Where a shared port sends the connections that it has accepted for
    /// this path. Of a TCP path with a port of its own.
    pub fn queue(&self) -> Option<mpsc::Sender<TcpStream>> {
        self.queue.clone()
    }

    /// Active client TCP connections or UDP associations, including idle ones.
    pub fn online(&self) -> usize {
        self.usage.online.load(Relaxed)
    }

    /// Bytes since the last call, including open connections.
    pub fn take_usage(&self) -> Traffic {
        self.usage.take()
    }

    pub async fn shutdown(self) -> io::Result<Traffic> {
        self.listener.shutdown().await?;
        Ok(self.usage.take())
    }
}

// The same idle deadline applies to both directions. A long unidirectional
// download must not be closed for lack of uploads.
#[derive(Default)]
struct Activity {
    last: std::sync::Mutex<Option<Instant>>,
}

impl Activity {
    fn touch(&self) {
        *self.last.lock().unwrap() = Some(Instant::now());
    }

    async fn idle(&self, duration: Duration) {
        let start = Instant::now();
        let mut remaining = duration;
        loop {
            sleep(remaining).await;
            let elapsed = self.last.lock().unwrap().unwrap_or(start).elapsed();
            if elapsed >= duration {
                return;
            }
            remaining = duration - elapsed;
        }
    }
}

async fn tcp_session(client: TcpStream, upstream: Arc<Upstream>, usage: Arc<Usage>) -> io::Result<()> {
    let _session = usage.session();
    let destinations = upstream.addresses().await?;
    let peer = timeout(Duration::from_secs(10), connect(&destinations)).await??;
    client.set_nodelay(true)?;
    peer.set_nodelay(true)?;
    let activity = Activity::default();
    let mut incoming = InspectWriter::new(client, |bytes| {
        usage.down.fetch_add(bytes.len() as u64, Relaxed);
        activity.touch();
    });
    let mut outgoing = InspectWriter::new(peer, |bytes| {
        usage.up.fetch_add(bytes.len() as u64, Relaxed);
        activity.touch();
    });
    tokio::select! {
        result = copy_bidirectional(&mut incoming, &mut outgoing) => result.map(|_| ()),
        () = activity.idle(upstream.cfg.idle_timeout) => Ok(()),
    }
}

struct Datagram {
    body: Vec<u8>,
    _memory: OwnedSemaphorePermit,
}

async fn udp_session(
    listener: Arc<UdpSocket>,
    peer: SocketAddr,
    mut outgoing: mpsc::Receiver<Datagram>,
    upstream: Arc<Upstream>,
    usage: Arc<Usage>,
) -> io::Result<()> {
    let destination = upstream.addresses().await?[0];
    // A connected UDP socket only receives replies from this upstream.
    let socket = abyss_core::uplink::udp(destination).await?;
    let activity = Activity::default();
    let requests = async {
        while let Some(packet) = outgoing.recv().await {
            if let Ok(sent) = socket.send(&packet.body).await {
                usage.up.fetch_add(sent as u64, Relaxed);
                activity.touch();
            }
        }
    };
    let mut packet = vec![0_u8; 65535];
    let replies = async {
        while let Ok(n) = socket.recv(&mut packet).await {
            if let Ok(sent) = listener.send_to(&packet[..n], peer).await {
                usage.down.fetch_add(sent as u64, Relaxed);
                activity.touch();
            }
        }
    };
    tokio::select! {
        () = requests => {},
        () = replies => {},
        () = activity.idle(upstream.cfg.idle_timeout) => {},
    }
    Ok(())
}

async fn udp_loop(
    listener: Arc<UdpSocket>,
    upstream: Arc<Upstream>,
    usage: Arc<Usage>,
    mut stop: oneshot::Receiver<()>,
) -> io::Result<()> {
    let mut packets = vec![0_u8; 65535];
    // Keep established flows moving during DNS outages. Both the per-peer
    // queue and total queued bytes are bounded, including pending lookups.
    let mut flows = HashMap::<SocketAddr, mpsc::Sender<Datagram>>::new();
    let memory = Arc::new(Semaphore::new(8 << 20));
    let mut readers = JoinSet::new();
    loop {
        tokio::select! {
            biased;
            _ = &mut stop => break,
            Some(result) = readers.join_next(), if !readers.is_empty() => {
                let peer = result.map_err(io::Error::other)?;
                flows.remove(&peer);
            }
            recv = listener.recv_from(&mut packets) => {
                let (size, peer) = recv?;
                if !flows.contains_key(&peer) && flows.len() < upstream.cfg.max_sessions {
                    let (tx, rx) = mpsc::channel(32);
                    flows.insert(peer, tx);
                    let count = usage.clone();
                    let session = usage.session();
                    let incoming = listener.clone();
                    let backend = upstream.clone();
                    readers.spawn(async move {
                        let _session = session;
                        let _ = udp_session(incoming, peer, rx, backend, count).await;
                        peer
                    });
                }
                if let Some(flow) = flows.get(&peer)
                    && let Ok(slot) = flow.try_reserve()
                    && let Ok(permit) = memory.clone().try_acquire_many_owned(size as u32)
                {
                    slot.send(Datagram {body: packets[..size].to_vec(), _memory: permit });
                }
            }
        }
    }
    readers.shutdown().await;
    Ok(())
}
