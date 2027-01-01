//! Connections of the agent itself. While an exit is selected they must not
//! enter its tunnel. Linux and macOS know them by the user or the group of the
//! process. Windows only has routes, so there every socket names the network
//! card that it uses. Nothing here changes while no exit is selected.
use std::{
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    num::NonZeroU32,
};
use tokio::net::{TcpStream, UdpSocket};

#[cfg(windows)]
pub use windows::{Card, Uplink, bind, current, set, version};

/// Use this interface alone, whatever the routes say. On Windows this covers
/// what the socket sends. There it also has to belong to an address of the
/// interface before it accepts nothing from another one.
#[cfg(unix)]
pub fn through(socket: &impl std::os::fd::AsFd, index: NonZeroU32, ipv6: bool) -> io::Result<()> {
    let socket = socket2::SockRef::from(socket);
    if ipv6 {
        socket.bind_device_by_index_v6(Some(index))
    } else {
        socket.bind_device_by_index_v4(Some(index))
    }
}

#[cfg(windows)]
pub fn through(socket: &impl std::os::windows::io::AsRawSocket, index: NonZeroU32, ipv6: bool) -> io::Result<()> {
    abyss_win::net::bind_interface(socket, index.get(), ipv6)
}

pub async fn tcp(addr: SocketAddr) -> io::Result<TcpStream> {
    #[cfg(windows)]
    if !addr.ip().to_canonical().is_loopback() {
        let socket = if addr.is_ipv4() {
            tokio::net::TcpSocket::new_v4()?
        } else {
            tokio::net::TcpSocket::new_v6()?
        };
        bind(&socket, addr.is_ipv6())?;
        return socket.connect(addr).await;
    }
    TcpStream::connect(addr).await
}

/// In the order of the list, until one of them answers.
pub async fn first(addresses: &[SocketAddr]) -> io::Result<TcpStream> {
    let mut last = io::ErrorKind::AddrNotAvailable.into();
    for addr in addresses {
        match tcp(*addr).await {
            Ok(stream) => return Ok(stream),
            Err(err) => last = err,
        }
    }
    Err(last)
}

/// A connected socket with a port of its own.
pub async fn udp(to: SocketAddr) -> io::Result<UdpSocket> {
    let any: IpAddr = if to.is_ipv4() {
        Ipv4Addr::UNSPECIFIED.into()
    } else {
        Ipv6Addr::UNSPECIFIED.into()
    };
    let socket = UdpSocket::bind((any, 0)).await?;
    #[cfg(windows)]
    if !to.ip().to_canonical().is_loopback() {
        bind(&socket, to.is_ipv6())?;
    }
    socket.connect(to).await?;
    Ok(socket)
}

#[cfg(windows)]
mod windows {
    use super::*;
    use std::{
        os::windows::io::AsRawSocket,
        sync::{
            RwLock,
            atomic::{AtomicU32, Ordering},
        },
    };

    /// The index of an interface and its own address.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct Card<T> {
        pub index: u32,
        pub address: T,
    }

    /// The cards with the default routes that the exit has taken over.
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    pub struct Uplink {
        pub v4: Option<Card<Ipv4Addr>>,
        pub v6: Option<Card<Ipv6Addr>>,
    }

    static UPLINK: RwLock<Option<Uplink>> = RwLock::new(None);
    static VERSION: AtomicU32 = AtomicU32::new(0);

    /// Present while an exit is selected.
    pub fn current() -> Option<Uplink> {
        *UPLINK.read().unwrap()
    }

    /// A card that goes away takes the binding of a socket with it, even if
    /// the same one comes back. So every look at the network counts as new.
    pub fn set(uplink: Option<Uplink>) {
        *UPLINK.write().unwrap() = uplink;
        VERSION.fetch_add(1, Ordering::Release);
    }

    /// For sockets that stay open: bind them again after it has changed.
    pub fn version() -> u32 {
        VERSION.load(Ordering::Acquire)
    }

    /// Without a card the connection fails. Its packets would otherwise come
    /// back to the agent through the tunnel that they belong to.
    pub fn bind(socket: &impl AsRawSocket, ipv6: bool) -> io::Result<()> {
        let Some(uplink) = current() else { return Ok(()) };
        let index = if ipv6 {
            uplink.v6.map(|card| card.index)
        } else {
            uplink.v4.map(|card| card.index)
        };
        let index = index.ok_or(io::ErrorKind::NetworkUnreachable)?;
        abyss_win::net::bind_interface(socket, index, ipv6)
    }
}
