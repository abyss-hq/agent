//! Carries the flows of this computer to an Exit node. A user space
//! network stack ends TCP here, and each connection continues as its own
//! VLESS stream. Datagrams of one local socket share a channel.
use super::{
    MTU,
    dns::{Channel, Resolver},
};
use crate::packets::{Binding, Port};
use abyss_core::egress::destination_allowed;
use abyss_proxy::{Client, Target};
use anyhow::{Context, Result};
use futures_util::{SinkExt, StreamExt};
use netstack_smoltcp::{StackBuilder, TcpListener, TcpStream, UdpSocket, udp::UdpMsg};
use std::{collections::HashMap, io, net::SocketAddr, sync::Arc, time::Duration};
use tokio::{
    io::copy_bidirectional_with_sizes,
    sync::{mpsc, watch},
    task::JoinSet,
    time::{Instant, sleep, sleep_until, timeout},
};

const TCP_WINDOW: u32 = 128 << 10;
const UDP_IDLE: Duration = Duration::from_secs(60);
const PROBE: Duration = Duration::from_secs(5);
const RETRY: Duration = Duration::from_secs(1);

/// Two failed checks in a row. One can be a lost packet.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Health {
    Starting,
    Up,
    Down,
}

pub struct Tunnel {
    pub channel: Arc<Channel>,
    pub health: watch::Receiver<Health>,
    tasks: JoinSet<()>,
    _binding: Option<Binding>,
}

struct Exit {
    client: Client,
    channel: Arc<Channel>,
    resolver: Resolver,
}

impl Exit {
    /// The exit cannot reach this computer's local network. A connection
    /// to some private address there would only confuse.
    fn serves(&self, to: SocketAddr) -> bool {
        destination_allowed(to.ip(), &[], false) && (to.is_ipv4() || self.channel.v6())
    }
}

enum Input {
    Native(Arc<super::Device>),
    Shared(mpsc::Receiver<Vec<u8>>),
}

enum Output {
    Native(Arc<super::Device>),
    Shared(mpsc::Sender<Vec<u8>>),
}

impl Tunnel {
    pub fn start(tun: Arc<super::Device>, client: Client, resolver: Resolver) -> Result<Self> {
        // Packets queued without a reader are out of date.
        let mut old = [0; MTU as usize];
        for _ in 0..1024 {
            if tun.try_recv(&mut old).is_err() {
                break;
            }
        }
        Self::open(client, resolver, Input::Native(tun.clone()), Output::Native(tun))
    }

    pub fn shared(port: &Port, client: Client, resolver: Resolver) -> Result<Self> {
        let (binding, packets) = port.bind(None);
        let replies = port.replies.clone();
        let mut tunnel = Self::open(client, resolver, Input::Shared(packets), Output::Shared(replies))?;
        tunnel._binding = Some(binding);
        Ok(tunnel)
    }

    fn open(client: Client, resolver: Resolver, mut input: Input, output: Output) -> Result<Self> {
        let mtu = match input {
            Input::Native(_) => MTU as usize,
            Input::Shared(_) => abyss_device::MTU,
        };
        let (stack, runner, udp, tcp) = StackBuilder::default()
            .enable_tcp(true)
            .enable_udp(true)
            .tcp_recv_buffer_size(TCP_WINDOW)
            .tcp_send_buffer_size(TCP_WINDOW)
            .mtu(mtu)
            .build()?;
        let (mut to_stack, mut from_stack) = stack.split();
        let channel = Arc::new(Channel::new(client.clone()));
        let exit = Arc::new(Exit {
            client,
            channel: channel.clone(),
            resolver,
        });
        let (report, health) = watch::channel(Health::Starting);
        let mut tasks = JoinSet::new();
        let pump = async move {
            let mut buf = vec![0; mtu];
            loop {
                let packet = match &mut input {
                    Input::Native(tun) => {
                        let n = tun.recv(&mut buf).await?;
                        buf[..n].to_vec()
                    }
                    Input::Shared(packets) => packets.recv().await.ok_or(io::ErrorKind::BrokenPipe)?,
                };
                match to_stack.send(packet).await {
                    Err(err) if err.kind() != io::ErrorKind::InvalidInput => return Err(err),
                    _ => {}
                }
            }
        };
        let deliver = async move {
            while let Some(packet) = from_stack.next().await {
                let packet = packet?;
                match &output {
                    Output::Native(tun) => {
                        tun.send(&packet).await?;
                    }
                    Output::Shared(replies) => replies.send(packet).await.map_err(|_| io::ErrorKind::BrokenPipe)?,
                }
            }
            Ok::<(), io::Error>(())
        };
        let runner = runner.context("no TCP stack")?;
        let tcp = tcp.context("no TCP listener")?;
        let udp = udp.context("no UDP socket")?;
        // Whichever part ends, the tunnel is over. The dropped sender of
        // health reports tells the owner.
        tasks.spawn(async move {
            tokio::select! {
                _ = async { let end: io::Result<()> = pump.await; end } => {}
                _ = deliver => {}
                _ = runner => {}
                _ = accept(tcp, exit.clone()) => {}
                _ = datagrams(udp, exit.clone()) => {}
                _ = watch_health(exit.clone(), report) => {}
            }
        });
        Ok(Self {
            channel,
            health,
            tasks,
            _binding: None,
        })
    }

    /// Ends all flows before another tunnel reads the same interface.
    pub async fn stop(mut self) {
        self.tasks.shutdown().await;
    }
}

async fn watch_health(exit: Arc<Exit>, report: watch::Sender<Health>) {
    let mut misses = 0;
    loop {
        if exit.channel.alive().await {
            if misses > 0 || *report.borrow() != Health::Up {
                exit.channel.check_v6().await;
            }
            misses = 0;
            report.send_replace(Health::Up);
            sleep(PROBE).await;
        } else {
            misses += 1;
            if misses >= 2 {
                report.send_replace(Health::Down);
            }
            sleep(RETRY).await;
        }
    }
}

async fn accept(mut listener: TcpListener, exit: Arc<Exit>) {
    let mut flows = JoinSet::new();
    loop {
        tokio::select! {
            _ = flows.join_next(), if !flows.is_empty() => {}
            flow = listener.next() => {
                let Some((stream, _, to)) = flow else { return };
                // Dropping the stream closes the connection at once.
                if (to.port() == 53 || exit.serves(to)) && flows.len() < 4096 {
                    flows.spawn(connection(stream, to, exit.clone()));
                }
            }
        }
    }
}

async fn connection(mut local: TcpStream, to: SocketAddr, exit: Arc<Exit>) {
    if to.port() == 53 {
        let _ = exit.resolver.converse(local).await;
        return;
    }
    let target = Target {
        host: to.ip().to_string(),
        port: to.port(),
    };
    match exit.client.connect(target).await {
        Ok(mut remote) => {
            let _ = copy_bidirectional_with_sizes(&mut local, &mut remote, 32 << 10, 32 << 10).await;
        }
        // Without a network this takes no time. The stack would forget a
        // connection that ends during its own handshake, and leave the
        // application waiting.
        Err(_) => sleep(Duration::from_millis(100)).await,
    }
}

async fn datagrams(socket: UdpSocket, exit: Arc<Exit>) {
    let (mut input, mut output) = socket.split();
    let (replies, mut ready) = mpsc::channel::<UdpMsg>(256);
    let mut sockets: HashMap<SocketAddr, mpsc::Sender<(Vec<u8>, SocketAddr)>> = HashMap::new();
    let (mut work, mut queries) = (JoinSet::new(), JoinSet::new());
    let send = async {
        while let Some(reply) = ready.recv().await {
            if output.send(reply).await.is_err() {
                return;
            }
        }
    };
    let receive = async {
        loop {
            tokio::select! {
                Some(done) = work.join_next(), if !work.is_empty() => {
                    if let Ok(from) = done {
                        sockets.remove(&from);
                    }
                }
                _ = queries.join_next(), if !queries.is_empty() => {}
                packet = input.next() => {
                    let Some((data, from, to)) = packet else { return };
                    // Linux redirects queries before they get here.
                    if to.port() == 53 {
                        if queries.len() < 512 {
                            let (exit, replies) = (exit.clone(), replies.clone());
                            queries.spawn(async move {
                                if let Some(answer) = exit.resolver.answer(&data, false).await {
                                    let _ = replies.send((answer, to, from)).await;
                                }
                            });
                        }
                        continue;
                    }
                    // QUIC in a TCP stream is slower than the HTTP/2 that a
                    // browser falls back to. Xray with Vision refuses it too.
                    if to.port() == 443 || !exit.serves(to) {
                        continue;
                    }
                    if let Some(socket) = sockets.get(&from) {
                        // A full queue loses the datagram, as any network.
                        let _ = socket.try_send((data, to));
                    } else if sockets.len() < 512 {
                        let (queue, packets) = mpsc::channel(64);
                        let _ = queue.try_send((data, to));
                        sockets.insert(from, queue);
                        let (exit, replies) = (exit.clone(), replies.clone());
                        work.spawn(async move {
                            association(from, packets, replies, &exit.client).await;
                            from
                        });
                    }
                }
            }
        }
    };
    tokio::select! {
        () = send => {}
        () = receive => {}
    }
}

/// One local socket, until it has been silent in both directions.
async fn association(
    from: SocketAddr,
    mut packets: mpsc::Receiver<(Vec<u8>, SocketAddr)>,
    replies: mpsc::Sender<UdpMsg>,
    client: &Client,
) {
    let Some((data, to)) = packets.recv().await else { return };
    let Ok(conn) = client.udp(to).await else { return };
    if conn.write_packet(&data, &to).await.is_err() {
        return;
    }
    let (touch, mut touched) = watch::channel(Instant::now());
    let send = async {
        while let Some((data, to)) = packets.recv().await {
            touch.send_replace(Instant::now());
            // An oversized datagram fails alone, a broken channel as well
            // as the reader below.
            let _ = conn.write_packet(&data, &to).await;
        }
    };
    let receive = async {
        let mut buf = vec![0; 65535];
        while let Ok((n, source)) = conn.read_packet(&mut buf).await {
            touch.send_replace(Instant::now());
            // The stack builds packets for one address family.
            if source.is_ipv4() == from.is_ipv4() && replies.send((buf[..n].to_vec(), source, from)).await.is_err() {
                return;
            }
        }
    };
    let idle = async {
        loop {
            let end = *touched.borrow_and_update() + UDP_IDLE;
            if Instant::now() >= end {
                return;
            }
            sleep_until(end).await;
        }
    };
    tokio::select! {
        () = send => {}
        () = receive => {}
        () = idle => {}
    }
}

/// Whether an exit that is not in use could take over.
pub async fn works(client: Client) -> bool {
    timeout(Duration::from_secs(8), Channel::new(client).alive())
        .await
        .unwrap_or(false)
}
