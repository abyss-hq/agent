//! The Mesh UDP port is shared between both IP families. IPv6 is optional:
//! failure to acquire a second socket must not take down the IPv4 relay path.
use ipnet::IpNet;
use socket2::{Domain, Protocol, Socket, Type};
use std::{
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
};
use tokio::net::UdpSocket;

#[cfg(target_os = "linux")]
use std::io::IoSlice;

#[cfg(target_os = "linux")]
mod pktinfo;
#[cfg(target_os = "linux")]
pub(super) use pktinfo::Source;
#[cfg(not(target_os = "linux"))]
pub(super) type Source = ();

/// One or more datagrams of `size` bytes from the same address. The last
/// one can be shorter.
pub(super) struct Received {
    pub len: usize,
    pub size: usize,
    pub addr: SocketAddr,
    pub source: Option<Source>,
}

/// The kernel accepts this many datagrams at once.
pub(super) const BATCH: usize = 64;

/// How many of these packets, from the first one on, can leave together.
pub(super) fn batch(packets: &[(SocketAddr, Vec<u8>)]) -> usize {
    if cfg!(not(target_os = "linux")) {
        return packets.len().min(1);
    }
    let mut total = 0;
    for (n, (addr, packet)) in packets.iter().enumerate().take(BATCH) {
        let (to, first) = &packets[0];
        total += packet.len();
        if n > 0 && (addr != to || packet.is_empty() || packet.len() > first.len() || total > 65000) {
            return n;
        }
        if packet.len() < first.len() {
            return n + 1;
        }
    }
    packets.len().min(BATCH)
}

pub(super) struct Sockets {
    primary: UdpSocket,
    v6: Option<UdpSocket>,
    bound: SocketAddr,
    /// The caller has bound the socket to the interface of a VPN.
    vpn_only: bool,
    #[cfg(windows)]
    card: card::Card,
}

/// An exit takes over the routes of this computer. The Mesh port, which is
/// open before and after, has to name the network card meanwhile.
#[cfg(windows)]
mod card {
    use super::*;
    use abyss_core::uplink;
    use std::sync::atomic::{AtomicU32, Ordering::Relaxed};

    /// The version of the uplink that the sockets for IPv4 and IPv6 know.
    #[derive(Default)]
    pub struct Card([AtomicU32; 2]);

    impl Card {
        pub fn follow(&self, socket: &UdpSocket, ipv6: bool) {
            let (version, known) = (uplink::version(), &self.0[usize::from(ipv6)]);
            if known.load(Relaxed) == version {
                return;
            }
            // 0 leaves the choice to the routes again.
            let index = uplink::current().map_or(Some(0), |uplink| {
                if ipv6 {
                    uplink.v6.map(|card| card.index)
                } else {
                    uplink.v4.map(|card| card.index)
                }
            });
            // None while offline. Another card will follow.
            if index.is_some_and(|index| abyss_win::net::bind_interface(socket, index, ipv6).is_ok()) {
                known.store(version, Relaxed);
            }
        }

        /// A new socket starts without one.
        pub fn forget(&mut self, ipv6: bool) {
            *self.0[usize::from(ipv6)].get_mut() = 0;
        }
    }
}

/// A burst on a fast network fills the default, 208 KiB on Linux and 64 KiB
/// on Windows. Each loss slows a TCP connection inside of the tunnel down, the
/// more the farther away its other end is.
fn prepare(socket: &UdpSocket) -> io::Result<()> {
    // Android can have separate socket defaults for the Java and native
    // runtimes. Bind both the primary port and the optional v6 socket before
    // either can send a packet to a peer or a discovery server.
    #[cfg(target_os = "android")]
    if let Some(protector) = meow_common::socket_protector() {
        use std::os::fd::AsRawFd;
        protector.protect(socket.as_raw_fd())?;
    }
    const SPACE: usize = 4 << 20;
    // The limit of the system does not apply to the installed service.
    #[cfg(target_os = "linux")]
    let done = nix::sys::socket::setsockopt(socket, nix::sys::socket::sockopt::RcvBufForce, &SPACE).is_ok();
    #[cfg(not(target_os = "linux"))]
    let done = false;
    if !done {
        let _ = socket2::SockRef::from(socket).set_recv_buffer_size(SPACE);
    }
    #[cfg(windows)]
    abyss_win::net::ignore_unreachable(socket)?;
    Ok(())
}

fn ipv6(port: u16) -> io::Result<UdpSocket> {
    let socket = Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP))?;
    socket.set_only_v6(true)?;
    socket.set_nonblocking(true)?;
    socket.bind(&SocketAddr::new(Ipv6Addr::UNSPECIFIED.into(), port).into())?;
    let socket = UdpSocket::from_std(socket.into())?;
    #[cfg(target_os = "linux")]
    pktinfo::enable(&socket, true)?;
    prepare(&socket)?;
    Ok(socket)
}

impl Sockets {
    pub fn new(primary: UdpSocket, vpn_only: bool) -> io::Result<Self> {
        let bound = primary.local_addr()?;
        #[cfg(target_os = "linux")]
        pktinfo::enable(&primary, bound.is_ipv6())?;
        prepare(&primary)?;
        Ok(Self {
            primary,
            v6: None,
            bound,
            vpn_only,
            #[cfg(windows)]
            card: card::Card::default(),
        })
    }
    pub async fn recv(&self, buf: &mut [u8]) -> io::Result<Received> {
        loop {
            let socket = if let Some(v6) = &self.v6 {
                tokio::select! {
                    res = self.primary.readable() => {res?; &self.primary}
                    res = v6.readable() => {res?; v6}
                }
            } else {
                self.primary.readable().await?;
                &self.primary
            };
            #[cfg(target_os = "linux")]
            let result = pktinfo::recv(socket, buf);
            #[cfg(not(target_os = "linux"))]
            let result = socket.try_recv_from(buf).map(|(len, addr)| Received {
                len,
                size: len,
                addr,
                source: None,
            });
            match result {
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => continue,
                // Windows reports a datagram larger than any of ours (WSAEMSGSIZE).
                #[cfg(windows)]
                Err(err) if err.raw_os_error() == Some(10040) => continue,
                result => return result,
            }
        }
    }
    /// Send packets that `batch` has found to fit together. Returns how
    /// many of them were lost.
    pub async fn send(&self, packets: &[(SocketAddr, Vec<u8>)], source: Option<Source>) -> u64 {
        let addr = packets[0].0;
        let socket = if addr.is_ipv6() {
            self.v6.as_ref().unwrap_or(&self.primary)
        } else {
            &self.primary
        };
        #[cfg(windows)]
        if !self.vpn_only && !addr.ip().is_loopback() {
            self.card.follow(socket, addr.is_ipv6());
        }
        #[cfg(target_os = "linux")]
        if let [(_, first), _, ..] = packets
            && let Ok(size) = u16::try_from(first.len())
        {
            let data: Vec<_> = packets.iter().map(|(_, packet)| IoSlice::new(packet)).collect();
            // A route with a smaller MTU and some cards refuse it.
            if pktinfo::send(socket, &data, addr, source, Some(size)).await.is_ok() {
                return 0;
            }
        }
        let mut lost = 0;
        for (_, packet) in packets {
            #[cfg(target_os = "linux")]
            let result = pktinfo::send(socket, &[IoSlice::new(packet)], addr, source, None).await;
            #[cfg(not(target_os = "linux"))]
            let result = socket.send_to(packet, addr).await;
            lost += u64::from(result.is_err());
        }
        #[cfg(not(target_os = "linux"))]
        let _ = source;
        lost
    }
    pub fn local(&mut self, addresses: Option<&[IpNet]>) -> Local {
        if self.vpn_only {
            return Local {
                vpn_only: true,
                port: self.bound.port(),
                ..Default::default()
            };
        }
        if self.v6.is_none() && self.bound.ip() == Ipv4Addr::UNSPECIFIED {
            self.v6 = ipv6(self.bound.port()).ok();
            #[cfg(windows)]
            self.card.forget(true);
        }
        let has_v6 = self.bound.is_ipv6() || self.v6.is_some();
        let mut own = if self.bound.ip().is_unspecified() {
            addresses
                .map(<[_]>::to_vec)
                .unwrap_or_else(interfaces)
                .into_iter()
                .filter(|net| net.prefix_len() > 0 && reachable(SocketAddr::new(net.addr(), 1024)))
                .filter(|n| {
                    if n.addr().is_ipv6() {
                        has_v6
                    } else {
                        self.bound.is_ipv4()
                    }
                })
                .collect()
        } else {
            vec![IpNet::from(self.bound.ip())]
        };
        own.sort_unstable();
        Local {
            vpn_only: false,
            own,
            port: self.bound.port(),
            mapped: None,
        }
    }
}

#[derive(Default)]
pub(super) struct Local {
    pub vpn_only: bool,
    pub own: Vec<IpNet>,
    pub port: u16,
    pub mapped: Option<SocketAddr>,
}

impl Local {
    pub fn allows(&self, ip: IpAddr) -> bool {
        !self.vpn_only || ip.is_ipv4() && abyss_core::egress::destination_allowed(ip, &[], false)
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        self.own.iter().any(|network| network.addr() == ip)
    }
    pub fn has_ipv6(&self) -> bool {
        self.own.iter().any(|network| global_ipv6(network.addr()))
    }
    pub fn neighbor(&self, ip: IpAddr) -> bool {
        self.own.iter().any(|network| {
            let reserved =
                ip.is_ipv4() && network.prefix_len() < 31 && (ip == network.broadcast() || ip == network.network());
            !reserved && network.addr() != ip && network.contains(&ip)
        })
    }
}

// Restrict IPv6 peers to native unicast. In particular, never follow a
// peer's IPv4-embedded 6to4, Teredo or NAT64 address across this boundary.
pub(super) fn global_ipv6(ip: IpAddr) -> bool {
    let IpAddr::V6(addr) = ip else { return false };
    let [first, second, ..] = addr.segments();
    (0x2000..=0x3fff).contains(&first) && first != 0x2002 && (first, second) != (0x2001, 0)
}

pub(super) fn reachable(addr: SocketAddr) -> bool {
    if addr.port() < 1024 {
        return false;
    }
    match addr {
        SocketAddr::V4(a) => {
            let ip = a.ip();
            !ip.is_multicast()
                && !ip.is_loopback()
                && !ip.is_link_local()
                && !ip.is_documentation()
                && !matches!(ip.octets(), [0 | 240..=255, ..] | [100, 64..=127, ..])
        }
        SocketAddr::V6(a) => a.scope_id() == 0 && (global_ipv6(addr.ip()) || a.ip().is_unique_local()),
    }
}

// Advertise only physical cards and uplinks. Container bridges and unrelated
// tunnels are never useful addresses for a remote peer.
#[cfg(target_os = "linux")]
fn cards() -> impl Fn(&str) -> bool {
    let mut uplinks = std::collections::HashSet::new();
    // Table, mask or prefix length column, its value in a default route, interface column.
    for (table, mask, any, card) in [
        ("/proc/net/route", 7, "00000000", 0),
        ("/proc/net/ipv6_route", 1, "00", 9),
    ] {
        for line in std::fs::read_to_string(table).unwrap_or_default().lines() {
            let fields: Vec<_> = line.split_whitespace().collect();
            if fields.get(mask) == Some(&any)
                && let Some(card) = fields.get(card)
            {
                uplinks.insert(card.to_string());
            }
        }
    }
    move |name| {
        let path = std::path::Path::new("/sys/class/net").join(name);
        path.join("device").exists()
            || (uplinks.contains(name) && !path.join("tun_flags").exists() && !name.starts_with("wg"))
    }
}

#[cfg(target_os = "macos")]
fn cards() -> impl Fn(&str) -> bool {
    |name| name.starts_with("en")
}

#[cfg(all(unix, not(any(target_os = "linux", target_os = "macos", target_os = "android"))))]
fn cards() -> impl Fn(&str) -> bool {
    |name| name.starts_with("en") || name.starts_with("pdp_ip")
}

/// Also a virtual switch of Hyper-V that the network card belongs to. VPNs
/// have interfaces of other kinds.
#[cfg(windows)]
fn carries(iface: &netdev::Interface) -> bool {
    abyss_win::net::is_physical(iface.index)
        || (iface.gateway.is_some() && iface.if_type == netdev::prelude::InterfaceType::Ethernet)
}

#[cfg(all(any(unix, windows), not(target_os = "android")))]
fn interfaces() -> Vec<IpNet> {
    #[cfg(unix)]
    let visible = cards();
    let mut networks = Vec::new();
    for iface in netdev::get_interfaces() {
        #[cfg(windows)]
        if !carries(&iface) {
            continue;
        }
        #[cfg(unix)]
        if !visible(&iface.name) {
            continue;
        }
        if !iface.is_up()
            || iface.is_loopback()
            || iface.is_point_to_point()
            || (cfg!(target_os = "macos") && !iface.is_running())
        {
            continue;
        }
        // Filter before choosing the two IPv6 slots in a CALL. A temporary
        // address is useful until it expires, even as older ones linger.
        #[cfg(target_os = "macos")]
        let ipv6 = iface
            .ipv6
            .into_iter()
            .filter(|net| abyss_portmap::usable_ipv6(&iface.name, net.addr()))
            .map(IpNet::V6);
        #[cfg(not(target_os = "macos"))]
        let ipv6 = iface
            .ipv6
            .into_iter()
            .zip(iface.ipv6_addr_flags)
            .filter_map(|(net, flags)| {
                (!flags.deprecated && !flags.tentative && !flags.duplicated).then_some(IpNet::V6(net))
            });
        networks.extend(iface.ipv4.into_iter().map(IpNet::V4).chain(ipv6));
    }
    networks
}

// Android receives LinkProperties for the bound Network from the service.
#[cfg(any(target_os = "android", not(any(unix, windows))))]
fn interfaces() -> Vec<IpNet> {
    Vec::new()
}
