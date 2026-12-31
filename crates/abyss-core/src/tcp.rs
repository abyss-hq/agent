//! Observe the TCP connection below a Relay's TLS and VLESS layers. Holding
//! a monitor must not keep a socket alive after a map change or shutdown.
use std::collections::BTreeMap;

#[derive(Clone, Default)]
pub struct TcpMonitor {
    #[cfg(target_os = "linux")]
    id: Option<netlink_packet_sock_diag::inet::SocketId>,
}

#[cfg(not(target_os = "linux"))]
impl TcpMonitor {
    pub fn capture<T>(_: &T) -> Self {
        Self::default()
    }

    pub fn underway(&self, _: &mut u64) -> bool {
        false
    }

    pub fn metrics(&self) -> BTreeMap<&'static str, u64> {
        BTreeMap::new()
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use super::{BTreeMap, TcpMonitor};
    use netlink_packet_core::{Emitable, NLM_F_REQUEST, NetlinkHeader, NetlinkMessage, NetlinkPayload};
    use netlink_packet_sock_diag::{
        SockDiagMessage,
        inet::{
            ExtensionFlags, InetDiagAttributeValue, InetRequest, SocketCookie, SocketId, SocketIdV4, SocketIdV6,
            TcpInfo,
        },
    };
    use netlink_sys::{Socket, SocketAddr as Kernel, protocols::NETLINK_SOCK_DIAG};
    use socket2::SockRef;
    use std::{net::SocketAddr, os::fd::AsFd};

    // inet_diag_sockid stores the low word first, each word in native byte order.
    fn identity(socket: SockRef<'_>) -> Option<SocketId> {
        let cookie = socket.cookie().ok()?;
        let mut words = [0; 8];
        words[..4].copy_from_slice(&(cookie as u32).to_ne_bytes());
        words[4..].copy_from_slice(&((cookie >> 32) as u32).to_ne_bytes());
        let cookie = SocketCookie::new(words);
        let src = socket.local_addr().ok()?.as_socket()?;
        let dst = socket.peer_addr().ok()?.as_socket()?;
        match (src, dst) {
            (SocketAddr::V4(a), SocketAddr::V4(b)) => Some(SocketId::v4_exact(SocketIdV4::exact(
                a.port(),
                b.port(),
                *a.ip(),
                *b.ip(),
                0,
                cookie,
            ))),
            (SocketAddr::V6(a), SocketAddr::V6(b)) => Some(SocketId::v6_exact(SocketIdV6::exact(
                a.port(),
                b.port(),
                *a.ip(),
                *b.ip(),
                0,
                cookie,
            ))),
            _ => None,
        }
    }

    impl TcpMonitor {
        pub fn capture(stream: &impl AsFd) -> Self {
            Self {
                id: identity(SockRef::from(stream)),
            }
        }

        // Request only this socket. Its kernel cookie distinguishes a new TCP
        // stream reusing the same ports. The kernel answers an exact lookup
        // synchronously. If unavailable, use the ordinary Relay timers.
        fn sample(&self) -> Option<TcpInfo> {
            let id = self.id.as_ref()?;
            let mut header = NetlinkHeader::default();
            header.flags = NLM_F_REQUEST;
            let request = InetRequest::new(id.clone()).with_extensions(ExtensionFlags::INFO);
            let packet = NetlinkMessage::new(header, SockDiagMessage::InetRequest(request).into());
            let mut bytes = Vec::new();
            packet.emit(&mut bytes).ok()?;
            let socket = Socket::new(NETLINK_SOCK_DIAG).ok()?;
            socket.set_non_blocking(true).ok()?;
            socket.send_to(&bytes, &Kernel::new(0, 0), 0).ok()?;
            let mut reply = [0; 4096];
            let (size, from) = socket.recv_from(&mut reply.as_mut_slice(), 0).ok()?;
            if from.port_number() != 0 {
                return None;
            }
            let result = NetlinkMessage::<SockDiagMessage>::deserialize(reply.get(..size)?).ok()?;
            let NetlinkPayload::InnerMessage(SockDiagMessage::InetResponse(response)) = result.payload else {
                return None;
            };
            if response.header.socket_id != *id {
                return None;
            }
            response.attributes.into_iter().find_map(|attr| match attr.value {
                InetDiagAttributeValue::TcpInfo(info) => Some(info),
                _ => None,
            })
        }

        /// A probe would only wait behind queued data while ACKs advance.
        pub fn underway(&self, acknowledged: &mut u64) -> bool {
            let Some(info) = self.sample() else {
                *acknowledged = 0;
                return false;
            };
            let previous = std::mem::replace(acknowledged, info.bytes_acked);
            info.notsent_bytes > 0 && info.bytes_acked != previous
        }

        pub fn metrics(&self) -> BTreeMap<&'static str, u64> {
            let Some(info) = self.sample() else {
                return BTreeMap::new();
            };
            BTreeMap::from([
                ("tcp_ca_state", info.ca_state.as_u8().into()),
                ("tcp_cwnd", info.snd_cwnd.into()),
                ("tcp_ssthresh", info.snd_ssthresh.into()),
                ("tcp_mss", info.snd_mss.into()),
                ("tcp_reordering", info.reordering.into()),
                ("tcp_rtt_us", info.rtt.into()),
                ("tcp_min_rtt_us", info.min_rtt.into()),
                ("tcp_unacked", info.unacked.into()),
                ("tcp_notsent_bytes", info.notsent_bytes.into()),
                ("tcp_total_retrans", info.total_retrans.into()),
                ("tcp_total_rto", info.total_rto.into()),
                ("tcp_bytes_sent", info.bytes_sent),
                ("tcp_bytes_retrans", info.bytes_retrans),
                ("tcp_reord_seen", info.reord_seen.into()),
                ("tcp_dsack_dups", info.dsack_dups.into()),
                ("tcp_rcv_ooopack", info.rcv_ooopack.into()),
                ("tcp_delivery_rate", info.delivery_rate),
                ("tcp_busy_us", info.busy_time),
                ("tcp_rwnd_limited_us", info.rwnd_limited),
                ("tcp_sndbuf_limited_us", info.sndbuf_limited),
            ])
        }
    }
}
