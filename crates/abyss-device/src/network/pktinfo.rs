//! A wildcard socket must reply from the address the peer actually probed.
//! Linux supplies both the local address and its interface in the control data.
use nix::{
    libc::{in_pktinfo, in6_pktinfo},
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
    Ok(())
}

pub(super) fn recv(socket: &UdpSocket, buf: &mut [u8]) -> io::Result<(usize, SocketAddr, Option<Source>)> {
    #[repr(align(8))]
    struct Control([u8; cmsg_space::<in6_pktinfo>()]);
    socket.try_io(Interest::READABLE, || {
        let mut control = Control([0; cmsg_space::<in6_pktinfo>()]);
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
        let source = msg.cmsgs()?.find_map(|c| match c {
            ControlMessageOwned::Ipv4PacketInfo(info) => Some(Source::V4(info)),
            ControlMessageOwned::Ipv6PacketInfo(info) => Some(Source::V6(info)),
            _ => None,
        });
        Ok((msg.bytes, addr, source))
    })
}

pub(super) async fn send(socket: &UdpSocket, buf: &[u8], addr: SocketAddr, source: Source) -> io::Result<usize> {
    let to = SockaddrStorage::from(addr);
    socket
        .async_io(Interest::WRITABLE, || {
            let info = match &source {
                Source::V4(v4) => ControlMessage::Ipv4PacketInfo(v4),
                Source::V6(v6) => ControlMessage::Ipv6PacketInfo(v6),
            };
            Ok(sendmsg(
                socket.as_raw_fd(),
                &[IoSlice::new(buf)],
                &[info],
                MsgFlags::empty(),
                Some(&to),
            )?)
        })
        .await
}
