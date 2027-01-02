//! Device mode. Only signed, identity-bound manifests can change the live
//! mesh. A stale response never advances the revision we poll with.
mod calls;
pub mod hardware;
#[cfg(target_os = "linux")]
mod mesh_nft;
#[cfg(target_os = "macos")]
mod mesh_pf;
mod poll;
mod portmap;
mod report;
mod system_dns;
#[cfg(not(target_os = "android"))]
mod tun;
mod uplink;
pub mod usage;
use crate::{
    VERSION,
    expose::{Front, Issuer},
    names::Names,
    packets::{Binding, Port},
};
use abyss_core::{StateDir, now};
use abyss_device::{Call, Device, DeviceHandle, MTU};
use abyss_panel::{Client, DeviceCredentials, Wireguard};
use abyss_protocol::{DeviceMap, DeviceMapAnswer, DeviceMapRelay, VerifiedMap};
use abyss_proxy::Carrier;
use anyhow::{Context, Result, ensure};
#[cfg(target_os = "linux")]
use mesh_nft::MeshNft as Firewall;
#[cfg(target_os = "macos")]
use mesh_pf::MeshPf as Firewall;
use std::{
    collections::HashMap,
    future::Future,
    net::Ipv4Addr,
    num::{NonZeroU16, NonZeroU32},
    sync::Arc,
    time::Duration,
};
use system_dns::{Link, SystemDns};
use tokio::{
    net::UdpSocket,
    sync::{mpsc, watch},
    task::{AbortHandle, JoinSet},
    time::Instant,
};
use usage::Usage;

pub use report::peer_status;
#[cfg(not(target_os = "android"))]
pub use tun::MeshTun;

/// The caller owns the interface and binds sockets to one physical network.
/// Its addresses include their IP prefix lengths, as in Android LinkProperties.
pub struct Embedded {
    pub port: Port,
    pub addresses: Vec<String>,
}

enum Interface {
    #[cfg(not(target_os = "android"))]
    Native(Arc<MeshTun>),
    Shared(Binding),
}

/// Windows gives no program a say over the blocks of another one. The status
/// tells about them instead.
#[cfg(not(any(target_os = "linux", target_os = "macos")))]
#[derive(Default)]
struct Firewall {}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
impl Firewall {
    async fn clear(&mut self) {}
    async fn sync(&mut self, _: &str, _: &DeviceMap, _: Option<&uplink::Tunnel>) {}
}

const REFRESH_AFTER: Duration = Duration::from_secs(86_400);

async fn reconnect(handle: DeviceHandle, path: u8, interface: Option<NonZeroU32>) {
    let _ = handle
        .maintain_monitored(path, |relay: DeviceMapRelay, index| async move {
            let proxy = if let Some((host, port, path)) = relay.websocket() {
                abyss_proxy::Client {
                    server: host.into(),
                    port,
                    name: host.into(),
                    uuid: path[1..].parse()?,
                    carrier: Carrier::WebSocket {
                        path: path.into(),
                        roots: Vec::new(),
                    },
                }
            } else {
                let reality = relay.reality.context("unknown kind of relay")?;
                let (server, port) = if index == 0 {
                    (reality.address, reality.port)
                } else {
                    let e = &relay.entrances[index - 1];
                    (e.address.clone(), e.port)
                };
                abyss_proxy::Client {
                    server,
                    port,
                    name: reality.server_name,
                    uuid: uuid::Uuid::parse_str(&reality.uuid)?,
                    carrier: Carrier::Reality {
                        public_key: abyss_proxy::decode_key(&reality.public_key)?,
                        short_id: reality.short_id,
                    },
                }
            };
            if let Some(index) = interface {
                return proxy.relay_monitored_on(index).await;
            }
            proxy.relay_monitored().await
        })
        .await;
}

struct Runtime {
    status: crate::cli::RuntimeStatus,
    interface: String,
    vpn: Option<uplink::Tunnel>,
    /// Lets Mesh through the rules of that VPN.
    firewall: Firewall,
    host: Option<Embedded>,
    tun: Option<Interface>,
    io: JoinSet<Result<()>>,
    connections: JoinSet<()>,
    paths: HashMap<u8, AbortHandle>,
    portmap: Option<portmap::PortMap>,
    // The last signed map is independent of the TUN lifetime. A failed
    // bind must never keep an older set of permissions in force.
    map: Option<Box<DeviceMap>>,
    names: watch::Sender<Arc<Names>>,
    /// The exposed programs. They go before the interface.
    front: Option<Front>,
    system_dns: Option<SystemDns>,
    handle: watch::Sender<Option<DeviceHandle>>,
    // CALLs of whichever device is running, on their way to the panel.
    outbox: mpsc::Sender<Call>,
    ended: bool,
    retry: Option<Instant>,
    tunnel_error: Option<&'static str>,
}

impl Runtime {
    fn new(status: crate::cli::RuntimeStatus, outbox: mpsc::Sender<Call>, host: Option<Embedded>) -> Self {
        Self {
            status,
            interface: String::new(),
            vpn: None,
            firewall: Firewall::default(),
            // Android asks the VPN service, which belongs to the host.
            system_dns: host.is_none().then(SystemDns::start),
            host,
            tun: None,
            io: JoinSet::new(),
            connections: JoinSet::new(),
            paths: HashMap::new(),
            portmap: None,
            map: None,
            names: watch::Sender::default(),
            front: None,
            handle: watch::Sender::new(None),
            outbox,
            ended: false,
            retry: None,
            tunnel_error: None,
        }
    }

    fn handle(&self) -> Option<DeviceHandle> {
        self.handle.borrow().clone()
    }

    async fn stop_connections(&mut self) {
        self.paths.clear();
        self.connections.shutdown().await;
        if let Some(lease) = self.portmap.take() {
            lease.stop().await;
        }
    }

    async fn suspend(&mut self) {
        self.status.waiting();
        self.io.shutdown().await;
        self.handle.send_replace(None);
        self.stop_connections().await;
        if self.host.is_none() {
            self.firewall.clear().await;
        }
    }

    async fn stop(&mut self) {
        self.suspend().await;
        if let Some(exit) = self.status.exit() {
            exit.set_mesh(None);
        }
        if let Some(system) = &self.system_dns {
            system.set(None);
        }
        self.front.take();
        self.tun.take();
        self.interface.clear();
    }

    /// Before the system hears about an interface, this one can answer.
    fn publish_names(&mut self, map: &DeviceMap) {
        let names = Arc::new(Names::new(map));
        self.names.send_if_modified(|current| {
            let changed = *current != names;
            current.clone_from(&names);
            changed
        });
        if let Some(exit) = self.status.exit() {
            exit.set_mesh_names(names.clone());
        }
        #[cfg(not(target_os = "android"))]
        if let Some(Interface::Native(tun)) = &self.tun {
            tun.set_names(names.clone());
            if let (Some(system), Ok(index), Ok(address)) = (&self.system_dns, tun.index(), map.this.ipv4.parse()) {
                let suffix = names.suffix().to_owned();
                system.set(Some(Link { index, address, suffix }));
            }
        }
    }

    async fn open(&mut self, key: &Wireguard, map: &DeviceMap) -> Result<DeviceHandle> {
        let mut device = Device::new(key.private_key, map)?;
        device.call_through(self.outbox.clone());
        let socket = match &self.vpn {
            Some(vpn) => vpn.socket(key.listen_port).await,
            None => UdpSocket::bind((Ipv4Addr::UNSPECIFIED, key.listen_port)).await,
        };
        let socket = socket.context("bind Mesh UDP socket")?;
        let handle = device.handle();
        let (from_tun, to_tun) = if let Some(host) = &self.host {
            device.set_local_addresses(&host.addresses);
            let (binding, input) = host.port.bind(Some(device.ipv4()));
            self.interface = "VPN".into();
            self.tun = Some(Interface::Shared(binding));
            (input, host.port.replies.clone())
        } else {
            #[cfg(target_os = "android")]
            anyhow::bail!("Android requires a VPN service");
            #[cfg(not(target_os = "android"))]
            {
                let tun = if let Some(vpn) = &self.vpn {
                    eprintln!("Mesh goes through the VPN on {}", vpn.name);
                    device.restrict_to_vpn();
                    MeshTun::inside_vpn(device.ipv4(), MTU as u16)?
                } else {
                    MeshTun::open(device.ipv4(), MTU as u16)?
                };
                let (to_device, from_tun) = mpsc::channel(512);
                // What a fast connection over a long distance has on the way arrives
                // in bursts, and the sender takes each loss for a full network.
                let (to_tun, from_device) = mpsc::channel(4096);
                self.interface = tun.name()?;
                if let Some(exit) = self.status.exit() {
                    exit.set_mesh(Some((self.interface.clone(), tun.index()?)));
                }
                self.tun = Some(Interface::Native(tun.clone()));
                if let Some(exposed) = self.status.exposed() {
                    let (interface, names) = (tun.clone(), self.names.subscribe());
                    let open = move |ports| interface.set_exposed(ports);
                    self.front = Some(Front::start(&exposed, names, to_device.clone(), open)?);
                }
                eprintln!("Mesh interface {} is ready", self.interface);
                self.io.spawn(tun.run(to_device, from_device));
                (from_tun, to_tun)
            }
        };
        self.status.set_mesh(device.ipv4(), handle.clone());
        self.io.spawn(device.run(socket, from_tun, to_tun));
        Ok(handle)
    }

    fn failed(&mut self, reason: &'static str) {
        if self.tunnel_error != Some(reason) {
            eprintln!("{reason}, retrying");
        }
        self.tunnel_error = Some(reason);
        self.retry = Some(Instant::now() + Duration::from_secs(5));
    }

    async fn update(&self, handle: &DeviceHandle, map: &DeviceMap) -> Result<()> {
        // Validate all peers and switch the packet filter before allowing
        // the kernel to originate traffic with the new source address.
        handle.apply(map.clone()).await?;
        if self.map.as_ref().is_none_or(|old| old.this.ipv4 != map.this.ipv4) {
            let address = map.this.ipv4.parse()?;
            match self.tun.as_ref().context("missing Mesh TUN")? {
                Interface::Shared(port) => port.set_address(address),
                #[cfg(not(target_os = "android"))]
                Interface::Native(tun) => {
                    tun.set_address(address)?;
                    if let Some(exit) = self.status.exit() {
                        exit.set_mesh(Some((self.interface.clone(), tun.index()?)));
                    }
                }
            }
            self.status.set_mesh(address, handle.clone());
        }
        Ok(())
    }

    fn uplink(&self, map: &DeviceMap) -> Result<Option<uplink::Tunnel>> {
        if self.host.is_some() {
            // The host already chose the physical network of the VPN.
            return Ok(None);
        }
        uplink::detect(map)
    }

    async fn apply(&mut self, key: &Wireguard, map: Box<DeviceMap>) {
        if self.ended || self.map.as_ref().is_some_and(|old| old.expires_at <= now()) {
            self.stop_connections().await;
        }
        self.ended = false;
        self.retry = None;
        if let Some(exit) = self.status.exit() {
            let entrances = map.relays.iter().flat_map(|relay| &relay.entrances);
            let entrances = entrances.map(|entrance| &*entrance.address);
            let relays = map.relays.iter().filter_map(DeviceMapRelay::websocket);
            exit.add_names(entrances.chain(relays.map(|(host, ..)| host)));
        }
        let Ok(next) = self.uplink(&map) else {
            // Keep the private route while paused. Never forward its
            // pending packets after a different network takes over.
            self.suspend().await;
            self.map = Some(map);
            self.failed("Waiting for a usable Mesh uplink");
            return;
        };
        if next != self.vpn || (self.tun.is_some() && self.handle().is_none()) {
            self.stop().await;
            self.vpn = next;
        }
        let mut running = self.handle();
        if let Some(handle) = &running
            && self.update(handle, &map).await.is_err()
        {
            self.stop().await;
            running = None;
        }
        let handle = match running {
            Some(handle) => handle,
            None => match self.open(key, &map).await {
                Ok(handle) => {
                    self.handle.send_replace(Some(handle.clone()));
                    handle
                }
                Err(_) => {
                    self.map = Some(map);
                    self.failed("Cannot start the Mesh tunnel");
                    return;
                }
            },
        };
        self.tunnel_error = None;
        self.publish_names(&map);
        if self.host.is_none() {
            self.firewall.sync(&self.interface, &map, self.vpn.as_ref()).await;
        }
        if self.host.is_none()
            && self.vpn.is_none()
            && self.portmap.is_none()
            && let Some(port) = NonZeroU16::new(key.listen_port)
        {
            self.portmap = Some(portmap::PortMap::start(handle.clone(), port));
        }
        self.paths.retain(|path, worker| {
            if map.relays.iter().any(|r| r.path == *path) {
                !worker.is_finished()
            } else {
                worker.abort();
                false
            }
        });
        while self.connections.try_join_next().is_some() {}
        let interface = self.vpn.as_ref().map(|vpn| vpn.index);
        for relay in &map.relays {
            self.paths
                .entry(relay.path)
                .or_insert_with(|| self.connections.spawn(reconnect(handle.clone(), relay.path, interface)));
        }
        self.map = Some(map);
    }

    // Wall time may advance across sleep, or be corrected after boot. The
    // device independently enforces expiry on every packet.
    async fn tend(&mut self, key: &Wireguard) {
        let Some(map) = self.map.as_ref() else { return };
        if map.expires_at <= now() {
            if !self.ended {
                self.ended = true;
                self.stop_connections().await;
                if self.host.is_none() {
                    self.firewall.clear().await;
                }
            }
            return;
        }
        if !self.ended && self.retry.is_none() {
            if self.uplink(map).is_ok_and(|next| next == self.vpn) {
                if self.vpn.is_some() {
                    self.firewall.sync(&self.interface, map, self.vpn.as_ref()).await;
                }
                return;
            }
            // Existing Direct candidates and Relay workers belong to the
            // old interface. Recreate both from the verified map.
            self.retry = Some(Instant::now());
        }
        if self.ended || self.retry.is_some_and(|at| Instant::now() >= at) {
            let map = self.map.take().unwrap();
            self.apply(key, map).await;
        }
    }
}

/// Tell the panel once that this computer goes, so nobody waits for it to
/// fall silent, and what it has not heard of yet. A removed computer has
/// nothing to say.
async fn say_stopping(state: &StateDir, client: &Client, credentials: &DeviceCredentials, usage: &mut Usage) {
    // A join may have changed the bearer while the daemon was running.
    if let Ok(current) = DeviceCredentials::load(state)
        && current.same_identity(credentials)
        && !current.removed(state)
    {
        // A closed kill switch lets no answer in, so neither waits for the other.
        let _ = tokio::join!(
            client.device_stopping(&current.bearer),
            usage.last(client, &current.bearer)
        );
    }
}

/// A panel that does not answer must not hold up the teardown. A closed kill
/// switch lets no answer in, so the farewell goes out first, on the connection
/// of the last poll, and nobody waits for it after that.
async fn close(runtime: &mut Runtime, farewell: impl Future<Output = ()>) {
    let teardown = async {
        runtime.stop().await;
        if let Some(system) = runtime.system_dns.take() {
            system.stop().await;
        }
        let Some(exit) = runtime.status.exit() else {
            return false;
        };
        let blocked = exit.status().kill_switch;
        exit.stop().await;
        blocked
    };
    tokio::pin!(farewell, teardown);
    tokio::select! {
        biased;
        () = &mut farewell => {
            teardown.await;
        }
        blocked = &mut teardown => {
            if !blocked {
                farewell.await;
            }
        }
    }
}

/// A network outage retains a previously authenticated map until expiry.
/// Expiry removes all grants while keeping the private interface. Only a
/// signed Gone document can remove the computer from the network.
pub async fn run(
    state: &StateDir,
    client: Client,
    credentials: DeviceCredentials,
    status: crate::cli::RuntimeStatus,
    stop: impl Future<Output = ()>,
) -> Result<()> {
    run_with_port(state, client, credentials, status, None, stop).await
}

/// Use the host's shared packet interface instead of opening a private TUN.
/// The host owns routes, DNS, network changes and any system VPN policy.
pub async fn run_with_port(
    state: &StateDir,
    client: Client,
    credentials: DeviceCredentials,
    status: crate::cli::RuntimeStatus,
    host: Option<Embedded>,
    stop: impl Future<Output = ()>,
) -> Result<()> {
    ensure!(client.url() == credentials.url, "device belongs to a different panel");
    let (outbox, calls) = mpsc::channel(64);
    if let (Some(exposed), Some(exit)) = (status.exposed(), status.exit()) {
        exposed.set_issuer(Issuer {
            state: state.clone(),
            panel: client.clone(),
            credentials: credentials.clone(),
            dial: exit.dialer(),
        });
    }
    let mut runtime = Runtime::new(status, outbox, host);
    if runtime.host.is_none() {
        runtime.firewall.clear().await;
    }
    let mut usage = Usage::new(runtime.status.discreet);
    let result = poll::run(
        &mut runtime,
        state,
        client.clone(),
        credentials.clone(),
        calls,
        &mut usage,
        stop,
    )
    .await;
    if let Some(device) = runtime.handle()
        && let Ok(details) = device.details().await
    {
        usage.sample(&details.peers);
    }
    let farewell = async {
        // Only a stop from outside ends the loop without an error.
        if result.is_ok() {
            say_stopping(state, &client, &credentials, &mut usage).await;
        }
    };
    close(&mut runtime, farewell).await;
    runtime.status.set_info(serde_json::json!({
        "name":"","address":"","panel":{},"map":{},"peers":[],"relays":[],"notes":[],"mesh":null,"names":null
    }));
    result
}
