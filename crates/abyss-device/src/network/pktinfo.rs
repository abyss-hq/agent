//! A wildcard socket must reply from the address the peer actually probed.
//! Linux supplies both the local address and its interface in the control data.
//! The same data lets equal datagrams of one peer cross the kernel together.
use super::Received;
use nix::{
    libc::{c_int, in_pktinfo, in6_pktinfo},
    sys::socket::{
        ControlMessage, ControlMessageOwned, MsgFlags, SockaddrStorage, cmsg_space, recvmsg, sendmsg, setsockopt,
        sockopt,
    },
};
use std::{
    io::{self, IoSlice, IoSliceMut},
    net::SocketAddr,
    os::fd::AsRawFd,
};
use tokio::{io::Interest, net::UdpSocket};

#[derive(Clone, Copy)]
pub(crate) enum Source {
    V4(in_pktinfo),
    V6(in6_pktinfo),
}

pub(super) fn enable(socket: &UdpSocket, ipv6: bool) -> io::Result<()> {
    if ipv6 {
        setsockopt(socket, sockopt::Ipv6RecvPacketInfo, &true)?;
    } else {
        setsockopt(socket, sockopt::Ipv4PacketInfo, &true)?;
    }
    // An old kernel delivers the datagrams one by one.
    let _ = setsockopt(socket, sockopt::UdpGroSegment, &true);
    Ok(())
}

pub(super) fn recv(socket: &UdpSocket, buf: &mut [u8]) -> io::Result<Received> {
    const SPACE: usize = cmsg_space::<in6_pktinfo>() + cmsg_space::<c_int>();
    #[repr(align(8))]
    struct Control([u8; SPACE]);
    socket.try_io(Interest::READABLE, || {
        let mut control = Control([0; SPACE]);
        let mut data = [IoSliceMut::new(buf)];
        let msg = recvmsg::<SockaddrStorage>(socket.as_raw_fd(), &mut data, Some(&mut control.0), MsgFlags::empty())?;
        let addr = msg
            .address
            .and_then(|sa| {
                sa.as_sockaddr_in()
                    .copied()
                    .map(SocketAddr::from)
                    .or_else(|| sa.as_sockaddr_in6().copied().map(SocketAddr::from))
            })
            .ok_or(io::ErrorKind::InvalidData)?;
        let mut received = Received {
            len: msg.bytes,
            size: msg.bytes,
            addr,
            source: None,
        };
        for item in msg.cmsgs()? {
            match item {
                ControlMessageOwned::Ipv4PacketInfo(info) => received.source = Some(Source::V4(info)),
                ControlMessageOwned::Ipv6PacketInfo(info) => received.source = Some(Source::V6(info)),
                ControlMessageOwned::UdpGroSegments(size) => received.size = usize::try_from(size).unwrap_or(0),
                _ => {}
            }
        }
        Ok(received)
    })
}

/// With `size` the kernel splits the data into datagrams of this size after
/// it has passed the network stack once.
pub(super) async fn send(
    socket: &UdpSocket,
    data: &[IoSlice<'_>],
    addr: SocketAddr,
    source: Option<Source>,
    size: Option<u16>,
) -> io::Result<()> {
    let to = SockaddrStorage::from(addr);
    socket
        .async_io(Interest::WRITABLE, || {
            let info = source.as_ref().map(|source| match source {
                Source::V4(v4) => ControlMessage::Ipv4PacketInfo(v4),
                Source::V6(v6) => ControlMessage::Ipv6PacketInfo(v6),
            });
            let split = size.as_ref().map(ControlMessage::UdpGsoSegments);
            let control: Vec<_> = info.into_iter().chain(split).collect();
            sendmsg(socket.as_raw_fd(), data, &control, MsgFlags::empty(), Some(&to))?;
            Ok(())
        })
        .await
}
