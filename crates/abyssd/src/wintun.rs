//! Network interfaces on Windows: how to create one, and a thread that reads
//! it. The asynchronous device of the crate hands each wait for a packet to
//! another thread, which costs more than the packet.
use anyhow::{Context, Result, ensure};
use std::{
    io,
    net::{IpAddr, Ipv4Addr},
    sync::{Arc, Mutex, PoisonError},
    thread,
};
use tokio::sync::{Mutex as AsyncMutex, mpsc};
use tun_rs::{DeviceBuilder, SyncDevice};

pub struct Device {
    device: Arc<SyncDevice>,
    packets: AsyncMutex<mpsc::Receiver<io::Result<Vec<u8>>>>,
}

/// Bytes that wait in each direction, as in WireGuard. The 2 MiB of the crate
/// lose packets of a single fast connection.
const RING: u32 = 8 << 20;

/// The driver comes as a library next to the program. Nothing else may
/// supply it: the agent has all rights of the system.
pub fn open(builder: DeviceBuilder) -> Result<Device> {
    // After a start of the computer, or once a network card was off, Windows
    // refuses an interface that it remembers from before. That lasts for more
    // than a minute, or until it has seen another one.
    static FIRST: Mutex<()> = Mutex::new(());
    let library = std::env::current_exe()?.with_file_name("wintun.dll");
    ensure!(library.is_file(), "wintun.dll is missing next to the agent");
    let library = library.to_string_lossy();
    {
        let _one = FIRST.lock().unwrap_or_else(PoisonError::into_inner);
        let _ = DeviceBuilder::new()
            .wintun_file(library.to_string())
            .name("Abyss Start")
            .device_guid(0x2f1f_4d5a_6a3e_4c0b_9f35_0ab7_55e5_178a)
            .build_sync();
    }
    let device = Arc::new(builder.wintun_file(library.into()).ring_capacity(RING).build_sync()?);
    let (tx, packets) = mpsc::channel(512);
    let reader = device.clone();
    thread::Builder::new().name("tun".into()).spawn(move || {
        let mut packet = vec![0; 65_535];
        loop {
            let read = reader.recv(&mut packet).map(|len| packet[..len].to_vec());
            let end = read.is_err();
            if tx.blocking_send(read).is_err() || end {
                return;
            }
        }
    })?;
    Ok(Device {
        device,
        packets: packets.into(),
    })
}

impl Device {
    pub async fn recv(&self, packet: &mut [u8]) -> io::Result<usize> {
        let read = self.packets.lock().await.recv().await;
        copy(read.ok_or(io::ErrorKind::UnexpectedEof)??, packet)
    }

    pub fn try_recv(&self, packet: &mut [u8]) -> io::Result<usize> {
        let mut packets = self.packets.try_lock().map_err(|_| io::ErrorKind::WouldBlock)?;
        copy(packets.try_recv().map_err(|_| io::ErrorKind::WouldBlock)??, packet)
    }

    /// Windows takes the packets from a queue. One that finds it full is
    /// lost, as on any network card.
    pub async fn send(&self, packet: &[u8]) -> io::Result<usize> {
        match self.device.try_send(packet) {
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => Ok(packet.len()),
            result => result,
        }
    }

    pub fn if_index(&self) -> io::Result<u32> {
        self.device.if_index()
    }

    pub fn name(&self) -> io::Result<String> {
        self.device.name()
    }

    pub fn set_network_address(&self, address: Ipv4Addr, prefix: u8, destination: Option<Ipv4Addr>) -> io::Result<()> {
        self.device.set_network_address(address, prefix, destination)
    }

    pub fn add_address_v6(&self, address: &str, prefix: u8) -> io::Result<()> {
        self.device.add_address_v6(address, prefix)
    }

    pub fn set_dns_servers(&self, servers: &[IpAddr]) -> Result<()> {
        self.device.set_dns_servers(servers).context("Cannot set the resolver")
    }
}

fn copy(from: Vec<u8>, to: &mut [u8]) -> io::Result<usize> {
    to.get_mut(..from.len())
        .ok_or(io::ErrorKind::InvalidInput)?
        .copy_from_slice(&from);
    Ok(from.len())
}

impl Drop for Device {
    fn drop(&mut self) {
        // Ends the wait of the thread, and with it the last use of the interface.
        let _ = self.device.shutdown();
    }
}
