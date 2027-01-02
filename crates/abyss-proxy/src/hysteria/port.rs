//! Route the datagram before Quinn looks up the connection ID. One QUIC
//! endpoint owns Direct and each assigned Forwarder address has its own
//! endpoint. NAT port changes still work within an entrance. Moving to
//! another one requires a new handshake and a fresh access check.
use crate::access::Entrances;
use quinn::{
    AsyncTimer, AsyncUdpSocket, Endpoint, EndpointConfig, Incoming, Runtime, ServerConfig, TokioRuntime, UdpPoller,
    udp::{RecvMeta, Transmit},
};
use std::{
    collections::HashMap,
    fmt,
    io::{self, IoSliceMut},
    net::{IpAddr, SocketAddr, UdpSocket},
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll, ready},
    time::Instant,
};
use tokio::sync::{mpsc, watch};
use tokio_util::{
    sync::CancellationToken,
    task::{AbortOnDropHandle, TaskTracker},
};

// All sessions and entrances share this socket. Leave room for bursts while
// the UDP driver is descheduled. The Linux service has CAP_NET_ADMIN, but a
// local run can still ask for the largest buffers the system permits.
fn socket_buffers(socket: &UdpSocket) {
    const BYTES: usize = 4 << 20;
    let options = socket2::SockRef::from(socket);
    if options.recv_buffer_size().is_ok_and(|size| size < BYTES) {
        let _ = options.set_recv_buffer_size(BYTES);
    }
    if options.send_buffer_size().is_ok_and(|size| size < BYTES) {
        let _ = options.set_send_buffer_size(BYTES);
    }
    #[cfg(target_os = "linux")]
    {
        use nix::sys::socket::{setsockopt, sockopt};
        if options.recv_buffer_size().is_ok_and(|size| size < BYTES) {
            let _ = setsockopt(socket, sockopt::RcvBufForce, &BYTES);
        }
        if options.send_buffer_size().is_ok_and(|size| size < BYTES) {
            let _ = setsockopt(socket, sockopt::SndBufForce, &BYTES);
        }
    }
}

type Pending = (Incoming, Arc<str>);
type Datagram = (RecvMeta, Box<[u8]>);

// Endpoint::wait_idle does not wait for the UDP driver or for endpoints
// retired by previous assignments. Track those tasks for the lifetime of
// the physical port, including connections still draining after a CLOSE.
#[derive(Debug)]
pub(super) struct Drivers {
    pub tasks: TaskTracker,
    pub stop: CancellationToken,
}

impl Runtime for Drivers {
    fn new_timer(&self, at: Instant) -> Pin<Box<dyn AsyncTimer>> {
        TokioRuntime.new_timer(at)
    }

    fn now(&self) -> Instant {
        TokioRuntime.now()
    }

    fn wrap_udp_socket(&self, socket: UdpSocket) -> io::Result<Arc<dyn AsyncUdpSocket>> {
        TokioRuntime.wrap_udp_socket(socket)
    }

    fn spawn(&self, future: Pin<Box<dyn Future<Output = ()> + Send>>) {
        let stop = self.stop.clone();
        self.tasks.spawn(async move {
            tokio::select! {
                _ = stop.cancelled() => {}
                _ = future => {}
            }
        });
    }
}

#[derive(Clone)]
pub(super) struct Port {
    direct: Endpoint,
    forwarders: Arc<Forwarders>,
}

pub(super) struct Listener {
    port: Port,
    pending: mpsc::Receiver<Pending>,
    changes: watch::Receiver<Arc<Entrances>>,
}

impl Listener {
    pub async fn accept(&mut self) -> Option<Pending> {
        loop {
            tokio::select! {
                incoming = self.port.direct.accept() => return incoming.map(|conn| (conn, Arc::from(""))),
                incoming = self.pending.recv() => return incoming,
                changed = self.changes.changed() => {
                    changed.ok()?;
                    let entries = self.changes.borrow_and_update().clone();
                    self.port.forwarders.state.lock().unwrap().paths.retain(|ip, path| {
                        entries.get(ip).and_then(|ids| ids.first()).is_some_and(|id| id == path.via.as_ref())
                    });
                }
            }
        }
    }
}

impl Port {
    pub fn new(
        socket: UdpSocket,
        config: ServerConfig,
        changes: watch::Receiver<Arc<Entrances>>,
        drivers: Arc<Drivers>,
    ) -> io::Result<(Self, Listener)> {
        socket_buffers(&socket);
        let (tx, pending) = mpsc::channel(256);
        let forwarders = Arc::new(Forwarders {
            entries: changes.clone(),
            drivers: drivers.clone(),
            pending: tx,
            state: Mutex::new(State {
                config: Some(config.clone()),
                paths: HashMap::new(),
            }),
        });
        let direct = Socket::bind(
            drivers.wrap_udp_socket(socket)?,
            config,
            Source::Direct(forwarders.clone()),
            drivers,
        )?;
        let port = Self { direct, forwarders };
        let listener = Listener {
            port: port.clone(),
            pending,
            changes,
        };
        Ok((port, listener))
    }

    pub fn replace(&self, config: ServerConfig) {
        self.direct.set_server_config(Some(config.clone()));
        let mut state = self.forwarders.state.lock().unwrap();
        for path in state.paths.values() {
            path.endpoint.set_server_config(Some(config.clone()));
        }
        state.config = Some(config);
    }

    pub fn close(&self) {
        self.direct.close(super::CLOSE.into(), b"");
        let mut state = self.forwarders.state.lock().unwrap();
        state.config = None;
        state.paths.clear();
    }
}

struct Forwarders {
    entries: watch::Receiver<Arc<Entrances>>,
    drivers: Arc<Drivers>,
    pending: mpsc::Sender<Pending>,
    state: Mutex<State>,
}

struct State {
    config: Option<ServerConfig>,
    paths: HashMap<IpAddr, Path>,
}

struct Path {
    via: Arc<str>,
    endpoint: Endpoint,
    sender: mpsc::Sender<Datagram>,
    _accept: AbortOnDropHandle<()>,
}

impl Drop for Path {
    fn drop(&mut self) {
        self.endpoint.close(super::CLOSE.into(), b"");
    }
}

impl Forwarders {
    // Only addresses listed by the panel can allocate a path. A full
    // packet queue drops traffic on that address alone.
    fn dispatch(&self, raw: &Arc<dyn AsyncUdpSocket>, via: &str, meta: RecvMeta, data: &[u8]) {
        let ip = meta.addr.ip().to_canonical();
        let mut state = self.state.lock().unwrap();
        let Some(config) = &state.config else { return };
        if state.paths.get(&ip).is_none_or(|path| path.via.as_ref() != via) {
            let (sender, rx) = mpsc::channel(256);
            let Ok(endpoint) = Socket::bind(
                raw.clone(),
                config.clone(),
                Source::Forwarded(Mutex::new(rx)),
                self.drivers.clone(),
            ) else {
                return;
            };
            let via = Arc::<str>::from(via);
            let (listener, tx, name) = (endpoint.clone(), self.pending.clone(), via.clone());
            let accept = tokio::spawn(async move {
                while let Some(conn) = listener.accept().await {
                    if tx.send((conn, name.clone())).await.is_err() {
                        break;
                    }
                }
            });
            state.paths.insert(
                ip,
                Path {
                    via,
                    endpoint,
                    sender,
                    _accept: AbortOnDropHandle::new(accept),
                },
            );
        }
        // Split GRO batches before enqueueing to bound memory per path.
        // Preserve ECN and destination IP for wildcard and dual-stack ports.
        let path = &state.paths[&ip];
        for bytes in data.chunks(meta.stride.max(1)) {
            let Ok(slot) = path.sender.try_reserve() else { return };
            let meta = RecvMeta {
                len: bytes.len(),
                stride: bytes.len(),
                ..meta
            };
            slot.send((meta, bytes.into()));
        }
    }
}

enum Source {
    Direct(Arc<Forwarders>),
    Forwarded(Mutex<mpsc::Receiver<Datagram>>),
}

struct Socket {
    raw: Arc<dyn AsyncUdpSocket>,
    source: Source,
}

impl Socket {
    fn bind(
        raw: Arc<dyn AsyncUdpSocket>,
        config: ServerConfig,
        source: Source,
        drivers: Arc<Drivers>,
    ) -> io::Result<Endpoint> {
        Endpoint::new_with_abstract_socket(
            EndpointConfig::default(),
            Some(config),
            Arc::new(Self { raw, source }),
            drivers,
        )
    }
}

impl fmt::Debug for Socket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Hysteria UDP socket")
    }
}

impl AsyncUdpSocket for Socket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        self.raw.clone().create_io_poller()
    }

    fn try_send(&self, transmit: &Transmit<'_>) -> io::Result<()> {
        self.raw.try_send(transmit)
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.raw.local_addr()
    }

    fn max_transmit_segments(&self) -> usize {
        self.raw.max_transmit_segments()
    }

    fn max_receive_segments(&self) -> usize {
        match self.source {
            Source::Direct(_) => self.raw.max_receive_segments(),
            Source::Forwarded(_) => 1,
        }
    }

    fn may_fragment(&self) -> bool {
        self.raw.may_fragment()
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        match &self.source {
            Source::Direct(forwarders) => {
                let n = ready!(self.raw.poll_recv(cx, bufs, meta))?;
                let entries = forwarders.entries.borrow().clone();
                if entries.is_empty() {
                    return Poll::Ready(Ok(n));
                }
                // Keep direct packets in Quinn's own buffers without copying.
                let mut kept = 0;
                for i in 0..n {
                    let m = meta[i];
                    if let Some(via) = entries.get(&m.addr.ip().to_canonical()).and_then(|ids| ids.first()) {
                        forwarders.dispatch(&self.raw, via, m, &bufs[i][..m.len]);
                    } else {
                        bufs.swap(i, kept);
                        meta[kept] = m;
                        kept += 1;
                    }
                }
                if kept == 0 {
                    cx.waker().wake_by_ref();
                    Poll::Pending
                } else {
                    Poll::Ready(Ok(kept))
                }
            }
            Source::Forwarded(queue) => {
                let mut queue = queue.lock().unwrap();
                let mut count = 0;
                while count < bufs.len() {
                    let Poll::Ready(Some((m, data))) = queue.poll_recv(cx) else {
                        break;
                    };
                    if m.len <= bufs[count].len() {
                        bufs[count][..m.len].copy_from_slice(&data);
                        meta[count] = m;
                        count += 1;
                    }
                }
                if count == 0 {
                    Poll::Pending
                } else {
                    Poll::Ready(Ok(count))
                }
            }
        }
    }
}
