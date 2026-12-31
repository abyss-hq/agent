//! Public node listeners on a wildcard serve both families. WATCH, Mesh and
//! outbound sockets choose their own address families independently.
use socket2::{Domain, Protocol, Socket, Type};
use std::{
    io,
    net::{Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, UdpSocket},
};

fn bind(addr: SocketAddr, kind: Type, protocol: Protocol) -> io::Result<Socket> {
    let open = |address: SocketAddr| {
        let socket = Socket::new(Domain::for_address(address), kind, Some(protocol))?;
        if address.ip() == Ipv6Addr::UNSPECIFIED {
            socket.set_only_v6(false)?;
        }
        #[cfg(unix)]
        if kind == Type::STREAM {
            socket.set_reuse_address(true)?;
        }
        socket.set_nonblocking(true)?;
        socket.bind(&address.into())?;
        Ok::<_, io::Error>(socket)
    };
    if addr.ip() == Ipv4Addr::UNSPECIFIED {
        match open((Ipv6Addr::UNSPECIFIED, addr.port()).into()) {
            // An occupied IPv6 port must fail the whole wildcard bind.
            Err(error) if error.kind() == io::ErrorKind::AddrInUse => return Err(error),
            Err(_) => {} // Hosts without dual-stack sockets can still serve IPv4.
            Ok(socket) => return Ok(socket),
        }
    }
    open(addr)
}

/// Nonblocking socket for Tokio.
pub fn tcp(addr: SocketAddr) -> io::Result<TcpListener> {
    let socket = bind(addr, Type::STREAM, Protocol::TCP)?;
    socket.listen(1024)?;
    Ok(socket.into())
}

/// Nonblocking socket for Tokio or Quinn.
pub fn udp(addr: SocketAddr) -> io::Result<UdpSocket> {
    Ok(bind(addr, Type::DGRAM, Protocol::UDP)?.into())
}
