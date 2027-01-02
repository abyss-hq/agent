//! Takes the connections to exposed ports out of the Mesh interface before
//! the kernel sees them. A port can so be exposed while another program has
//! it on all addresses, as an Exit node has 443. The packets have passed the
//! port rules already, and the answers pass them like any other.
use super::{Config, Service, Visit, certificate, connection};
use crate::names::Names;
use anyhow::{Context, Result};
use futures_util::{SinkExt, StreamExt};
use netstack_smoltcp::StackBuilder;
use std::{
    collections::HashMap,
    io,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};
use tokio::{
    net::TcpListener,
    sync::{Semaphore, mpsc, watch},
    task::{JoinHandle, JoinSet},
    time::sleep,
};
use tokio_util::sync::CancellationToken;

const WINDOW: u32 = 256 << 10;
const MAX_CONNECTIONS: usize = 1024;
const TCP: u8 = 6;

/// What the interface hands over instead of passing it to the kernel.
#[derive(Clone)]
pub(crate) struct Intercept {
    ports: Arc<[u16]>,
    packets: mpsc::Sender<Vec<u8>>,
}

impl Intercept {
    /// True if the packet belongs to an exposed port. A full queue loses it,
    /// as any network.
    pub fn take(&self, packet: &[u8]) -> bool {
        let start = usize::from(packet[0] & 15) * 4;
        // A later fragment has no port. Mesh peers do not fragment TCP.
        let first = packet[6] & 0x1f == 0 && packet[7] == 0;
        let Some(port) = packet.get(start + 2..start + 4).filter(|_| packet[9] == TCP && first) else {
            return false;
        };
        let ours = self.ports.contains(&u16::from_be_bytes([port[0], port[1]]));
        if ours {
            let _ = self.packets.try_send(packet.to_vec());
        }
        ours
    }
}

/// An exposed port, until it is closed or leads elsewhere.
#[derive(Clone)]
struct Open {
    service: Service,
    end: CancellationToken,
}

#[derive(Default)]
struct Ports(HashMap<u16, Open>);

impl Ports {
    fn sync(&mut self, config: &Config) {
        self.0.retain(|port, open| {
            let kept = config.find(*port) == Some(&open.service);
            if !kept {
                open.end.cancel();
            }
            kept
        });
        for service in &config.services {
            self.0.entry(service.port).or_insert_with(|| Open {
                service: service.clone(),
                end: CancellationToken::new(),
            });
        }
    }
}

impl Drop for Ports {
    fn drop(&mut self) {
        for open in self.0.values() {
            open.end.cancel();
        }
    }
}

/// The services on one Mesh interface. They end with it.
pub(crate) struct Front {
    _tasks: JoinSet<()>,
}

impl Front {
    /// `intercept` puts the set of ports into the interface, and `to_mesh`
    /// takes packets as if the kernel had sent them.
    pub fn start(
        exposed: &super::Exposed,
        names: watch::Receiver<Arc<Names>>,
        to_mesh: mpsc::Sender<Vec<u8>>,
        intercept: impl Fn(Option<Intercept>) + Send + 'static,
    ) -> Result<Self> {
        let (stack, runner, _, listener) = StackBuilder::default()
            .enable_tcp(true)
            .tcp_recv_buffer_size(WINDOW)
            .tcp_send_buffer_size(WINDOW)
            .mtu(abyss_device::MTU)
            .build()?;
        let (mut to_stack, mut from_stack) = stack.split();
        let runner = runner.context("no TCP stack")?;
        let mut listener = listener.context("no TCP listener")?;
        let (packets, mut input) = mpsc::channel(1024);
        let mut config = exposed.config.subscribe();
        let ports = watch::Sender::new(Arc::new(HashMap::new()));
        let connections = Arc::new(Semaphore::new(MAX_CONNECTIONS));

        let feed = async move {
            while let Some(packet) = input.recv().await {
                match to_stack.send(packet).await {
                    Err(err) if err.kind() != io::ErrorKind::InvalidInput => return,
                    _ => {}
                }
            }
        };
        let deliver = async move {
            while let Some(Ok(packet)) = from_stack.next().await {
                if to_mesh.send(packet).await.is_err() {
                    return;
                }
            }
        };
        let secrets = exposed.certificate.subscribe();
        let certify = certificate::keep(exposed.clone(), names.clone());
        let known = Known {
            names: names.clone(),
            certificate: secrets,
        };
        let here = known.clone();
        let (open, limit) = (ports.subscribe(), connections.clone());
        let accept = async move {
            let mut flows = JoinSet::new();
            loop {
                tokio::select! {
                    _ = flows.join_next(), if !flows.is_empty() => {}
                    flow = listener.next() => {
                        let Some((stream, from, to)) = flow else { return };
                        let found: Option<Open> = open.borrow().get(&to.port()).cloned();
                        // Dropping the stream closes the connection at once.
                        if let (Some(open), Some(visit)) = (found, known.visit(from, to))
                            && let Ok(permit) = limit.clone().try_acquire_owned()
                        {
                            flows.spawn(async move {
                                open.end.run_until_cancelled(connection(stream, &open.service, visit)).await;
                                drop(permit);
                            });
                        }
                    }
                }
            }
        };
        let control = async move {
            let mut current = Ports::default();
            let mut names = names;
            let mut local = HashMap::<(Ipv4Addr, u16), (Service, JoinHandle<()>)>::new();
            loop {
                let wanted = config.borrow_and_update().clone();
                let own = names.borrow_and_update().own();
                current.sync(&wanted);
                ports.send_replace(Arc::new(current.0.clone()));
                intercept((!wanted.services.is_empty()).then(|| Intercept {
                    ports: wanted.services.iter().map(|service| service.port).collect(),
                    packets: packets.clone(),
                }));
                // A program of this computer does not go through the interface.
                // Another one may have the port, and then answers here.
                let gone = local.extract_if(|(address, port), (service, task)| {
                    Some(*address) != own || wanted.find(*port) != Some(service) || task.is_finished()
                });
                for (_, (_, task)) in gone.collect::<Vec<_>>() {
                    task.abort();
                    let _ = task.await;
                }
                for open in current.0.values() {
                    let Some(own) = own else { break };
                    let (at, service) = ((own, open.service.port), open.service.clone());
                    if !local.contains_key(&at)
                        && let Ok(listener) = TcpListener::bind(at).await
                    {
                        let task = listen(listener, open.clone(), here.clone(), connections.clone());
                        local.insert(at, (service, tokio::spawn(task)));
                    }
                }
                tokio::select! {
                    changed = config.changed() => if changed.is_err() { return },
                    changed = names.changed() => if changed.is_err() { return },
                }
            }
        };
        let mut tasks = JoinSet::new();
        tasks.spawn(async move {
            tokio::select! {
                () = feed => {}
                () = deliver => {}
                _ = runner => {}
                () = accept => {}
                () = control => {}
                () = certify => {}
            }
        });
        Ok(Self { _tasks: tasks })
    }
}

/// What a connection has to know, as of its beginning.
#[derive(Clone)]
struct Known {
    names: watch::Receiver<Arc<Names>>,
    certificate: watch::Receiver<certificate::State>,
}

impl Known {
    fn visit(&self, from: SocketAddr, to: SocketAddr) -> Option<Visit> {
        let (IpAddr::V4(peer), IpAddr::V4(own)) = (from.ip(), to.ip()) else {
            return None;
        };
        Some(Visit {
            peer,
            own,
            names: self.names.borrow().clone(),
            tls: self.certificate.borrow().tls.clone(),
        })
    }
}

/// Connections from programs of this computer to its own Mesh address.
async fn listen(listener: TcpListener, open: Open, known: Known, limit: Arc<Semaphore>) {
    let mut flows = JoinSet::new();
    loop {
        tokio::select! {
            () = open.end.cancelled() => return,
            _ = flows.join_next(), if !flows.is_empty() => {}
            accepted = listener.accept() => {
                let Ok((stream, from)) = accepted else {
                    sleep(Duration::from_millis(100)).await;
                    continue;
                };
                if let Ok(to) = stream.local_addr()
                    && let Some(visit) = known.visit(from, to)
                    && let Ok(permit) = limit.clone().try_acquire_owned()
                {
                    let service = open.service.clone();
                    flows.spawn(async move {
                        connection(stream, &service, visit).await;
                        drop(permit);
                    });
                }
            }
        }
    }
}

/// For the status: whether a device with these port rules may open a port.
pub(crate) fn allowed(rules: &[String], port: u16) -> bool {
    rules
        .iter()
        .filter_map(|rule| abyss_mesh::acl::Rule::parse(rule))
        .any(|rule| rule.allows(TCP, port))
}
