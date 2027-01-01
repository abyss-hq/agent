//! Name resolution while an exit is selected. The kernel hands all queries
//! of this computer to a loopback listener, which sends them through the
//! exit to a public resolver. The answer from the local network, which can
//! name the sites a user visits, is never asked for.
//!
//! The only exception are the names that the agent itself needs before the
//! exit works: the panel, the relays and the exits.
use abyss_proxy::{Client, ProxyPacketConn, Target};
use anyhow::{Context, Result};
use futures_util::{StreamExt, stream};
use std::{
    collections::{HashMap, HashSet},
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    pin::pin,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpListener, UdpSocket},
    sync::{mpsc, oneshot, watch},
    task::JoinSet,
    time::{Instant, sleep, sleep_until, timeout},
};

pub(super) const PUBLIC: [Ipv4Addr; 2] = [Ipv4Addr::new(1, 1, 1, 1), Ipv4Addr::new(9, 9, 9, 9)];
const PUBLIC_V6: Ipv6Addr = Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111);
const ANSWER: Duration = Duration::from_secs(4);
const AAAA: u16 = 28;

/// The first question of a query, in the wire format of RFC 1035.
struct Question {
    name: String,
    kind: u16,
    end: usize,
}

impl Question {
    fn read(packet: &[u8]) -> Option<Self> {
        if packet.get(4..6)? != [0, 1] || packet[2] & 0x80 != 0 {
            return None;
        }
        let mut at = 12;
        let mut name = String::new();
        loop {
            let len = usize::from(*packet.get(at)?);
            at += 1;
            if len == 0 {
                break;
            }
            // A question has no earlier name to point to.
            if len > 63 || name.len() > 255 {
                return None;
            }
            let label = packet.get(at..at + len)?;
            if !name.is_empty() {
                name.push('.');
            }
            name.extend(label.iter().map(|b| char::from(b.to_ascii_lowercase())));
            at += len;
        }
        let kind = packet.get(at..at + 2)?;
        Some(Self {
            name,
            kind: u16::from_be_bytes([kind[0], kind[1]]),
            end: at + 4,
        })
    }

    /// Answer without records: 0 for a name that has none of this kind, 2
    /// for a failure that the application should not wait for.
    fn empty(&self, packet: &[u8], code: u8) -> Option<Vec<u8>> {
        let mut out = packet.get(..self.end)?.to_vec();
        out[2] = 0x80 | (packet[2] & 0x79);
        out[3] = 0x80 | code;
        out[6..12].fill(0);
        Some(out)
    }
}

/// `. NS`, which every resolver can answer.
fn probe() -> Vec<u8> {
    vec![0, 0, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 2, 0, 1]
}

struct Query {
    packet: Vec<u8>,
    server: SocketAddr,
    answer: oneshot::Sender<Vec<u8>>,
}

/// Queries of all applications share one datagram channel to the exit.
pub struct Channel {
    client: Client,
    queries: mpsc::Sender<Query>,
    v6: AtomicBool,
    _worker: JoinSet<()>,
}

impl Channel {
    pub fn new(client: Client) -> Self {
        let (queries, input) = mpsc::channel(256);
        let mut worker = JoinSet::new();
        worker.spawn(forward(client.clone(), input));
        Self {
            client,
            queries,
            v6: AtomicBool::new(false),
            _worker: worker,
        }
    }

    /// Whether the exit itself has a working IPv6 connection.
    pub fn v6(&self) -> bool {
        self.v6.load(Ordering::Relaxed)
    }

    async fn ask(&self, packet: &[u8], server: IpAddr) -> Option<Vec<u8>> {
        let (answer, wait) = oneshot::channel();
        let query = Query {
            packet: packet.to_vec(),
            server: SocketAddr::new(server, 53),
            answer,
        };
        self.queries.try_send(query).ok()?;
        timeout(ANSWER, wait).await.ok()?.ok()
    }

    async fn resolve(&self, packet: &[u8]) -> Option<Vec<u8>> {
        let mut first = pin!(self.ask(packet, PUBLIC[0].into()));
        let mut second = pin!(async {
            sleep(Duration::from_millis(1500)).await;
            self.ask(packet, PUBLIC[1].into()).await
        });
        tokio::select! {
            Some(answer) = &mut first => Some(answer),
            Some(answer) = &mut second => Some(answer),
            else => None,
        }
    }

    /// A resolver behind the exit answers. This covers the whole path that
    /// applications use, including the connection of the exit itself.
    pub async fn alive(&self) -> bool {
        self.resolve(&probe()).await.is_some()
    }

    pub async fn check_v6(&self) {
        let works = self.ask(&probe(), PUBLIC_V6.into()).await.is_some();
        self.v6.store(works, Ordering::Relaxed);
    }

    async fn over_tcp(&self, packet: &[u8]) -> Result<Vec<u8>> {
        let target = Target {
            host: PUBLIC[0].to_string(),
            port: 53,
        };
        let mut conn = self.client.connect(target).await?;
        write_frame(&mut conn, packet).await?;
        Ok(read_frame(&mut conn).await?)
    }
}

async fn forward(client: Client, mut queries: mpsc::Receiver<Query>) {
    while let Some(query) = queries.recv().await {
        // Applications have given up on what waited for a slow connection.
        if !query.answer.is_closed()
            && let Ok(conn) = client.udp(query.server).await
        {
            exchange(&*conn, query, &mut queries).await;
        }
    }
}

/// Runs until the channel breaks or stops answering.
async fn exchange(conn: &dyn ProxyPacketConn, first: Query, queries: &mut mpsc::Receiver<Query>) {
    let mut pending: HashMap<u16, (Query, Instant)> = HashMap::new();
    let mut next = Some(first);
    let mut replies = pin!(stream::unfold(vec![0; 65535], |mut buf| async {
        let (n, _) = conn.read_packet(&mut buf).await.ok()?;
        Some((buf[..n].to_vec(), buf))
    }));
    let mut heard = Instant::now();
    loop {
        if let Some(query) = next.take() {
            // Two applications can choose the same id at the same time.
            let id = loop {
                let id = rand::random();
                if !pending.contains_key(&id) {
                    break id;
                }
            };
            let mut packet = query.packet.clone();
            packet[..2].copy_from_slice(&id.to_be_bytes());
            if conn.write_packet(&packet, &query.server).await.is_err() {
                return;
            }
            pending.insert(id, (query, Instant::now()));
        }
        pending.retain(|_, (query, _)| !query.answer.is_closed());
        let oldest = pending.values().map(|(_, at)| *at).min();
        let silent = oldest.unwrap_or(heard).max(heard) + ANSWER;
        tokio::select! {
            query = queries.recv() => match query {
                Some(query) => next = Some(query),
                None => return,
            },
            reply = replies.next() => {
                let Some(mut reply) = reply else { return };
                heard = Instant::now();
                if let Some(id) = reply.first_chunk::<2>()
                    && let Some((query, _)) = pending.remove(&u16::from_be_bytes(*id))
                {
                    reply[..2].copy_from_slice(&query.packet[..2]);
                    let _ = query.answer.send(reply);
                }
            }
            _ = sleep_until(silent), if oldest.is_some() => return,
        }
    }
}

async fn read_frame(conn: &mut (impl AsyncReadExt + Unpin)) -> io::Result<Vec<u8>> {
    let mut data = vec![0; conn.read_u16().await?.into()];
    conn.read_exact(&mut data).await?;
    Ok(data)
}

async fn write_frame(conn: &mut (impl AsyncWriteExt + Unpin), data: &[u8]) -> io::Result<()> {
    let len = u16::try_from(data.len()).map_err(io::Error::other)?;
    let mut frame = len.to_be_bytes().to_vec();
    frame.extend_from_slice(data);
    conn.write_all(&frame).await?;
    conn.flush().await
}

/// The resolvers of the current network card, besides what Windows makes up
/// for a card without any.
#[cfg(windows)]
fn upstream() -> Vec<IpAddr> {
    let uplink = abyss_core::uplink::current().unwrap_or_default();
    let cards = [uplink.v4.map(|card| card.index), uplink.v6.map(|card| card.index)];
    netdev::get_interfaces()
        .into_iter()
        .filter(|card| cards.contains(&Some(card.index)))
        .flat_map(|card| card.dns_servers)
        .filter(|ip| !ip.is_loopback() && !matches!(ip, IpAddr::V6(v6) if v6.segments()[0] & 0xffc0 == 0xfec0))
        .collect()
}

/// The resolvers of the current network. Local forwarders are skipped:
/// their queries come back to our own listener.
#[cfg(not(windows))]
fn upstream() -> Vec<IpAddr> {
    [
        "/run/systemd/resolve/resolv.conf",
        "/run/NetworkManager/no-stub-resolv.conf",
        "/etc/resolv.conf",
    ]
    .iter()
    .filter_map(|path| std::fs::read_to_string(path).ok())
    .map(|text| {
        text.lines()
            .filter_map(|line| line.trim().strip_prefix("nameserver")?.trim().parse().ok())
            .filter(|ip: &IpAddr| !ip.is_loopback() && !ip.is_unspecified())
            .collect::<Vec<_>>()
    })
    .find(|servers| !servers.is_empty())
    .unwrap_or_default()
}

/// Ask the local network, for a name that the agent needs itself.
async fn directly(packet: &[u8]) -> Option<Vec<u8>> {
    for server in tokio::task::spawn_blocking(upstream).await.ok()? {
        let ask = async {
            let socket = abyss_core::uplink::udp((server, 53).into()).await?;
            socket.send(packet).await?;
            let mut buf = vec![0; 65535];
            loop {
                let n = socket.recv(&mut buf).await?;
                if n >= 12 && buf[..2] == packet[..2] {
                    buf.truncate(n);
                    return Ok::<_, io::Error>(buf);
                }
            }
        };
        if let Ok(Ok(answer)) = timeout(Duration::from_secs(2), ask).await {
            return Some(answer);
        }
    }
    None
}

/// Answers for the listener, and for queries that arrive in the TUN.
#[derive(Clone)]
pub struct Resolver {
    pub exit: watch::Receiver<Option<Arc<Channel>>>,
    pub names: watch::Receiver<HashSet<String>>,
}

impl Resolver {
    pub async fn answer(&self, packet: &[u8], tcp: bool) -> Option<Vec<u8>> {
        let question = Question::read(packet)?;
        let own = self.names.borrow().contains(&question.name);
        let exit = self.exit.borrow().clone();
        let answer = match exit {
            _ if own => directly(packet).await,
            // Applications see a completed TCP handshake before the exit
            // tries to connect, and would not fall back to IPv4.
            Some(exit) if question.kind == AAAA && !exit.v6() => question.empty(packet, 0),
            Some(exit) if tcp => exit.over_tcp(packet).await.ok(),
            Some(exit) => exit.resolve(packet).await,
            None => None,
        };
        answer.or_else(|| question.empty(packet, 2))
    }

    /// Queries over one TCP connection.
    pub async fn converse(&self, mut conn: impl AsyncRead + AsyncWrite + Unpin) -> Result<()> {
        loop {
            let packet = timeout(Duration::from_secs(10), read_frame(&mut conn)).await??;
            let answer = self.answer(&packet, true).await.context("invalid query")?;
            write_frame(&mut conn, &answer).await?;
        }
    }
}

pub struct Listener {
    pub port: u16,
    _tasks: JoinSet<()>,
}

impl Listener {
    pub async fn bind(resolver: Resolver) -> Result<Self> {
        let udp = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let port = udp.local_addr()?.port();
        let tcp = TcpListener::bind((Ipv4Addr::LOCALHOST, port))
            .await
            .context("Cannot open the DNS listener")?;
        let mut tasks = JoinSet::new();
        tasks.spawn(serve_udp(udp, resolver.clone()));
        tasks.spawn(serve_tcp(tcp, resolver.clone()));
        // Without IPv6 there are no such queries to redirect either.
        if let Ok(udp) = UdpSocket::bind((Ipv6Addr::LOCALHOST, port)).await {
            tasks.spawn(serve_udp(udp, resolver.clone()));
        }
        if let Ok(tcp) = TcpListener::bind((Ipv6Addr::LOCALHOST, port)).await {
            tasks.spawn(serve_tcp(tcp, resolver));
        }
        Ok(Self { port, _tasks: tasks })
    }
}

async fn serve_udp(socket: UdpSocket, resolver: Resolver) {
    let socket = Arc::new(socket);
    let mut work = JoinSet::new();
    let mut buf = vec![0; 4096];
    loop {
        tokio::select! {
            _ = work.join_next(), if !work.is_empty() => {}
            // An unreachable client is reported on the next call.
            packet = socket.recv_from(&mut buf), if work.len() < 512 => {
                let Ok((n, from)) = packet else { continue };
                let (packet, resolver, socket) = (buf[..n].to_vec(), resolver.clone(), socket.clone());
                work.spawn(async move {
                    if let Some(answer) = resolver.answer(&packet, false).await {
                        let _ = socket.send_to(&answer, from).await;
                    }
                });
            }
        }
    }
}

async fn serve_tcp(listener: TcpListener, resolver: Resolver) {
    let mut work = JoinSet::new();
    loop {
        tokio::select! {
            _ = work.join_next(), if !work.is_empty() => {}
            conn = listener.accept(), if work.len() < 64 => match conn {
                Ok((conn, _)) => {
                    let resolver = resolver.clone();
                    work.spawn(async move { let _ = resolver.converse(conn).await; });
                }
                Err(_) => sleep(Duration::from_millis(100)).await,
            }
        }
    }
}
