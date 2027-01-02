//! Native L3 Mesh interface. The only network it installs is the v1 Mesh
//! address range. Normal Internet routes and the system DNS stay unchanged.
//! Queries for names of the Mesh end here as well.
use crate::{
    expose::Intercept,
    names::{Names, SERVER},
};
use anyhow::{Context, Result, ensure};
use std::{
    net::Ipv4Addr,
    sync::{
        Arc, RwLock,
        atomic::{AtomicU32, Ordering},
    },
};
use tokio::sync::mpsc;
#[cfg(not(windows))]
use tun_rs::AsyncDevice as Device;
use tun_rs::DeviceBuilder;

#[cfg(windows)]
use crate::wintun::Device;

pub struct MeshTun {
    device: Device,
    address: AtomicU32,
    mtu: u16,
    names: RwLock<Arc<Names>>,
    exposed: RwLock<Option<Intercept>>,
}

impl MeshTun {
    /// Creates a transient TUN (utun on macOS, Wintun on Windows). Its OS
    /// handle and connected route are released when the owner is cancelled or
    /// completes.
    pub fn open(address: Ipv4Addr, mtu: u16) -> Result<Arc<Self>> {
        Self::create(address, mtu, DeviceBuilder::new())
    }

    pub(super) fn inside_vpn(address: Ipv4Addr, mtu: u16) -> Result<Arc<Self>> {
        let builder = DeviceBuilder::new();
        #[cfg(target_os = "macos")]
        let builder = builder.name(super::mesh_pf::MESH_TUN);
        Self::create(address, mtu, builder)
    }

    fn create(address: Ipv4Addr, mtu: u16, builder: DeviceBuilder) -> Result<Arc<Self>> {
        ensure!(
            matches!(address.octets(), [100, 64..=127, _, _]),
            "address is outside of Mesh"
        );
        ensure!((1280..=1400).contains(&mtu), "unsupported Mesh MTU");
        let builder = builder.mtu(mtu).enable(true);
        #[cfg(target_os = "linux")]
        // The same for what the kernel passes to us, 500 packets by default.
        let builder = builder.name("abyss%d").tx_queue_len(4096);
        // tun-rs logs a failed route addition on macOS but returns a usable
        // file descriptor. Install the route explicitly to make it part of
        // readiness. Closing the utun releases only routes on that device.
        #[cfg(target_os = "macos")]
        let builder = builder.associate_route(false);
        #[cfg(windows)]
        let builder = builder
            .name("Abyss Mesh")
            .description("Abyss Mesh")
            .device_guid(0x2f1f_4d5a_6a3e_4c0b_9f35_0ab7_55e5_1789);
        let destination = cfg!(target_os = "macos").then_some(address);
        let builder = builder.ipv4(address, 10, destination);
        #[cfg(windows)]
        let device = crate::wintun::open(builder);
        #[cfg(not(windows))]
        let device = builder.build_async();
        let device = device.context("cannot set up Mesh TUN")?;
        let tun = Arc::new(Self {
            device,
            address: AtomicU32::new(address.into()),
            mtu,
            names: RwLock::default(),
            exposed: RwLock::default(),
        });
        #[cfg(target_os = "macos")]
        tun.ensure_route()?;
        Ok(tun)
    }
    pub fn index(&self) -> Result<u32> {
        Ok(self.device.if_index()?)
    }
    pub fn name(&self) -> Result<String> {
        Ok(self.device.name()?)
    }

    #[cfg(target_os = "macos")]
    fn ensure_route(&self) -> Result<()> {
        use route_manager::{Route, RouteManager};
        let range = Ipv4Addr::new(100, 64, 0, 0);
        let route = Route::new(range.into(), 10).with_if_index(self.device.if_index()?);
        let mut manager = RouteManager::new()?;
        // Removing the previous address may also remove the route. Never
        // delete or adopt a route to the same range on another interface.
        if !manager.list()?.iter().any(|r| {
            r.destination() == route.destination() && r.prefix() == route.prefix() && r.if_index() == route.if_index()
        }) {
            manager.add(&route).context("cannot install Mesh route")?;
        }
        Ok(())
    }

    /// The devices that this interface answers for, at `names::SERVER`.
    pub fn set_names(&self, names: Arc<Names>) {
        *self.names.write().unwrap() = names;
    }

    /// Connections that the kernel never sees.
    pub(crate) fn set_exposed(&self, ports: Option<Intercept>) {
        *self.exposed.write().unwrap() = ports;
    }

    fn address(&self) -> Ipv4Addr {
        self.address.load(Ordering::Relaxed).into()
    }

    /// The signed map can reassign the overlay IP while the reader and
    /// writer are active. The device and its routes stay on the same fd.
    pub fn set_address(&self, address: Ipv4Addr) -> Result<()> {
        if self.address() == address {
            return Ok(());
        }
        ensure!(
            matches!(address.octets(), [100, 64..=127, _, _]),
            "address is outside of Mesh"
        );
        let destination = cfg!(target_os = "macos").then_some(address);
        self.device
            .set_network_address(address, 10, destination)
            .context("cannot update Mesh TUN address")?;
        #[cfg(target_os = "macos")]
        self.ensure_route()?;
        self.address.store(address.into(), Ordering::Relaxed);
        Ok(())
    }

    /// The two directions run independently so a full outgoing queue cannot
    /// prevent the local host from receiving a packet.
    pub async fn run(self: Arc<Self>, tx: mpsc::Sender<Vec<u8>>, mut rx: mpsc::Receiver<Vec<u8>>) -> Result<()> {
        let incoming = async {
            let mut packet = vec![0; usize::from(self.mtu) + 1];
            loop {
                let len = self.device.recv(&mut packet).await.context("read Mesh TUN")?;
                if len == 0 {
                    return Ok::<(), anyhow::Error>(());
                }
                if len > usize::from(self.mtu) || len < 20 || packet[0] >> 4 != 4 {
                    continue;
                }
                let bytes = &packet[..len];
                let own = self.address().octets();
                if cfg!(target_os = "macos") && bytes[12..16] == own && bytes[16..20] == own {
                    // macOS delivers packets to our own utun address here.
                    self.device.send(bytes).await?;
                } else if bytes[16..20] == SERVER.octets() {
                    // No device has this address, so nothing goes further.
                    let reply = self.names.read().unwrap().reply(bytes);
                    if let Some(reply) = reply {
                        self.device.send(&reply).await.context("write Mesh TUN")?;
                    }
                } else if tx.send(bytes.to_vec()).await.is_err() {
                    return Ok(());
                }
            }
        };
        let outgoing = async {
            while let Some(bytes) = rx.recv().await {
                if bytes.len() < 20
                    || bytes.len() > usize::from(self.mtu)
                    || bytes[0] >> 4 != 4
                    || bytes[16..20] != self.address().octets()
                {
                    continue;
                }
                let exposed = self.exposed.read().unwrap().clone();
                if exposed.is_some_and(|ports| ports.take(&bytes)) {
                    continue;
                }
                let n = self.device.send(&bytes).await.context("write Mesh TUN")?;
                ensure!(n == bytes.len(), "partial Mesh TUN write");
            }
            Ok(())
        };
        tokio::select! {result=incoming=>result,result=outgoing=>result}
    }
}
