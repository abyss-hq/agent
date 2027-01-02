//! The service passes a descriptor exactly once per Builder.establish().
//! Android keeps its ParcelFileDescriptor until the replacement is active.
//! Receiving SCM_RIGHTS gives us an owned descriptor without trusting a raw
//! integer or copying a packet through Java.
use abyss_device::MTU;
use abyssd::packets::Route;
use async_io::Async;
use rustix::{
    fs::{OFlags, fcntl_getfl},
    net::{RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, recvmsg, sockopt::socket_peercred},
    process::{geteuid, getpid},
};
use serde::{Deserialize, Serialize};
use std::{
    fs,
    io::{self, IoSliceMut},
    mem::MaybeUninit,
    net::{Ipv4Addr, Ipv6Addr},
    os::{
        fd::OwnedFd,
        unix::{fs::FileTypeExt, net::UnixListener},
    },
    path::{Path, PathBuf},
    sync::Arc,
};
use tokio::{
    sync::{mpsc, watch},
    task::JoinHandle,
};

/// This path lives under a private, non-backed-up StateDir. Accept only
/// descriptors sent by the VPN service in this very process.
pub struct Handoff {
    listener: UnixListener,
    _lock: fs::File,
    path: PathBuf,
}

impl Handoff {
    pub fn new(dir: &Path) -> io::Result<Self> {
        let state = abyss_core::StateDir::open(dir)?;
        let _guard = state.lock()?;
        let lock = state.claim("vpn.lock", true)?.ok_or(io::ErrorKind::AddrInUse)?;
        let path = dir.join("vpn.sock");
        match fs::symlink_metadata(&path) {
            Ok(file) if file.file_type().is_socket() => fs::remove_file(&path)?,
            Ok(_) => return Err(io::ErrorKind::AlreadyExists.into()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
        let listener = UnixListener::bind(&path)?;
        listener.set_nonblocking(true)?;
        Ok(Self {
            listener,
            path,
            _lock: lock,
        })
    }

    pub fn accept(&self) -> io::Result<OwnedFd> {
        let (socket, _) = self.listener.accept()?;
        let peer = socket_peercred(&socket)?;
        if peer.uid != geteuid() || peer.pid != getpid() {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let mut data = [0];
        let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
        let mut control = RecvAncillaryBuffer::new(&mut space);
        let message = recvmsg(
            &socket,
            &mut [IoSliceMut::new(&mut data)],
            &mut control,
            RecvFlags::CMSG_CLOEXEC | RecvFlags::DONTWAIT,
        )?;
        if message.bytes != 1 || data[0] != 1 || message.flags.intersects(rustix::net::ReturnFlags::CTRUNC) {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let mut found = None;
        for entry in control.drain() {
            if let RecvAncillaryMessage::ScmRights(fds) = entry {
                for fd in fds {
                    if found.is_some() || !fcntl_getfl(&fd)?.contains(OFlags::NONBLOCK) {
                        return Err(io::ErrorKind::InvalidData.into());
                    }
                    found = Some(fd);
                }
            }
        }
        found.ok_or(io::ErrorKind::InvalidData.into())
    }
}

impl Drop for Handoff {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub address: Option<Ipv4Addr>,
    pub internet: bool,
}

impl Config {
    /// A pending map must never give the OS an unauthenticated Mesh address.
    pub fn ipv4(self) -> Ipv4Addr {
        self.address.unwrap_or(Ipv4Addr::new(192, 0, 2, 1))
    }

    pub const IPV6: Ipv6Addr = Ipv6Addr::new(0xfd00, 0xab, 0, 0, 0, 0, 0, 1);

    pub fn route(self, packet: &[u8]) -> Option<Destination> {
        if packet.len() > MTU {
            return None;
        }
        match packet.first()? >> 4 {
            4 if packet.len() >= 20 && packet[12..16] == self.ipv4().octets() => {
                // A stale packet from a replaced VPN, an unknown peer or
                // an expired map must never fall through to the exit.
                if packet[16] == 100 && (64..=127).contains(&packet[17]) {
                    return self.address.map(Destination::Mesh);
                }
            }
            6 if packet.len() >= 40 && packet[8..24] == Self::IPV6.octets() => {}
            _ => return None,
        }
        self.internet.then_some(Destination::Internet)
    }

    fn addressed_to_us(self, packet: &[u8]) -> bool {
        if packet.is_empty() || packet.len() > MTU {
            return false;
        }
        match packet[0] >> 4 {
            4 => packet.len() >= 20 && packet[16..20] == self.ipv4().octets(),
            6 => self.internet && packet.len() >= 40 && packet[24..40] == Self::IPV6.octets(),
            _ => false,
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum Destination {
    Mesh(Ipv4Addr),
    Internet,
}

pub struct Routes {
    pub mesh: watch::Receiver<Option<Route>>,
    pub exit: watch::Receiver<Option<Route>>,
}

impl Routes {
    pub fn forward(&self, config: Config, packet: &[u8]) {
        let (port, expected) = match config.route(packet) {
            Some(Destination::Mesh(ip)) => (&self.mesh, Some(ip)),
            Some(Destination::Internet) => (&self.exit, None),
            None => return,
        };
        if let Some(route) = &*port.borrow()
            && route.address == expected
        {
            // A saturated exit must not hold up private traffic or replies.
            let _ = route.packets.try_send(packet.to_vec());
        }
    }
}

#[derive(Clone)]
struct Interface {
    config: Config,
    fd: Arc<Async<OwnedFd>>,
}

impl Interface {
    async fn read(&self, routes: &Routes) -> io::Result<()> {
        let mut packet = [0; MTU + 1];
        let mut count = 0u8;
        loop {
            let len = self
                .fd
                .read_with(|fd| rustix::io::read(fd, &mut packet[..]).map_err(Into::into))
                .await?;
            if len == 0 {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            routes.forward(self.config, &packet[..len]);
            count = count.wrapping_add(1);
            if count.is_multiple_of(64) {
                tokio::task::yield_now().await;
            }
        }
    }

    async fn write(&self, replies: &mut mpsc::Receiver<Vec<u8>>) -> io::Result<()> {
        while let Some(packet) = replies.recv().await {
            if !self.config.addressed_to_us(&packet) {
                continue;
            }
            let written = self
                .fd
                .write_with(|fd| rustix::io::write(fd, &packet).map_err(Into::into))
                .await?;
            if written != packet.len() {
                return Err(io::ErrorKind::WriteZero.into());
            }
        }
        Ok(())
    }
}

/// The OS atomically replaces the active interface on establishment. Keep
/// one reader and writer per generation and drop stale replies on handover.
pub struct Pump {
    next: watch::Sender<Option<Interface>>,
    task: JoinHandle<()>,
}

impl Pump {
    pub fn new(routes: Routes, mut replies: mpsc::Receiver<Vec<u8>>) -> Self {
        let (next, mut changes) = watch::channel::<Option<Interface>>(None);
        let active = next.clone();
        let task = tokio::spawn(async move {
            loop {
                let current = changes.borrow_and_update().clone();
                let Some(tun) = current else {
                    if changes.changed().await.is_err() {
                        return;
                    }
                    continue;
                };
                for _ in 0..replies.len() {
                    let _ = replies.try_recv();
                }
                tokio::select! {
                    _ = changes.changed() => continue,
                    _ = tun.read(&routes) => {}
                    _ = tun.write(&mut replies) => {}
                }
                active.send_if_modified(|current| {
                    if current.as_ref().is_some_and(|v| Arc::ptr_eq(&tun.fd, &v.fd)) {
                        *current = None;
                        return true;
                    }
                    false
                });
            }
        });
        Self { next, task }
    }

    pub fn attach(&self, config: Config, fd: OwnedFd) -> io::Result<()> {
        let fd = Arc::new(Async::new_nonblocking(fd)?);
        self.next.send_replace(Some(Interface { config, fd }));
        Ok(())
    }

    pub fn config(&self) -> Option<Config> {
        self.next.borrow().as_ref().map(|tun| tun.config)
    }

    pub fn detach(&self) {
        self.next.send_replace(None);
    }
}

impl Drop for Pump {
    fn drop(&mut self) {
        self.task.abort();
    }
}
