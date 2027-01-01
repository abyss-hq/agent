//! Another VPN that carries the traffic of this computer. Mesh then goes
//! through it as well, and never tells a peer about the network below it.
//! Without the VPN it takes the ordinary network. Whoever wants to prevent
//! that has the kill switch of the VPN, which also stops the agent.
//! Only an interface that routes the internet or a relay counts: a computer
//! may have several idle tunnels.
use abyss_protocol::DeviceMap;
use std::{
    io,
    net::{IpAddr, Ipv4Addr},
    num::NonZeroU32,
};
use tokio::net::UdpSocket;

#[cfg_attr(target_os = "linux", path = "uplink_linux.rs")]
#[cfg_attr(target_os = "macos", path = "uplink_macos.rs")]
#[cfg_attr(windows, path = "uplink_windows.rs")]
#[cfg_attr(
    not(any(target_os = "linux", target_os = "macos", windows)),
    path = "uplink_other.rs"
)]
pub(super) mod system;

#[cfg(target_os = "macos")]
pub(super) use system::detect;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Tunnel {
    pub name: String,
    pub index: NonZeroU32,
    /// Windows delivers what arrives on any card, except to a socket that
    /// belongs to an address.
    #[cfg(windows)]
    pub address: Ipv4Addr,
}

impl Tunnel {
    /// Neither sends nor receives through another interface.
    pub async fn socket(&self, port: u16) -> io::Result<UdpSocket> {
        #[cfg(windows)]
        let address = self.address;
        #[cfg(not(windows))]
        let address = Ipv4Addr::UNSPECIFIED;
        let socket = UdpSocket::bind((address, port)).await?;
        abyss_core::uplink::through(&socket, self.index, false)?;
        Ok(socket)
    }
}

fn relays(map: &DeviceMap) -> impl Iterator<Item = IpAddr> {
    map.relays.iter().flat_map(|relay| {
        let primary = relay.reality.iter().map(|r| r.address.as_str());
        let others = relay.entrances.iter().map(|e| e.address.as_str());
        primary.chain(others).filter_map(|host| host.parse().ok())
    })
}

/// Nobody gets a packet: these stand for the two halves of the internet,
/// which some clients route instead of replacing the default route.
#[cfg(not(target_os = "macos"))]
pub(super) const HALVES: [Ipv4Addr; 2] = [Ipv4Addr::new(32, 0, 0, 1), Ipv4Addr::new(160, 0, 0, 1)];

#[cfg(not(target_os = "macos"))]
pub(super) fn detect(map: &DeviceMap) -> anyhow::Result<Option<Tunnel>> {
    let routes = system::Routes::read().ok();
    select(|ip| routes.as_ref()?.tunnel(ip), relays(map))
}

/// `tunnel` names the VPN that the system would send a packet into.
#[cfg(not(target_os = "macos"))]
pub(super) fn select(
    tunnel: impl Fn(IpAddr) -> Option<Tunnel>,
    relays: impl Iterator<Item = IpAddr>,
) -> anyhow::Result<Option<Tunnel>> {
    // A split VPN can own only the relay prefix. When a VPN is present, all
    // relays are pinned to it, including the answers of DNS.
    let relays = relays.filter(|ip| abyss_core::egress::destination_allowed(*ip, &[], false));
    let mut vpn = None;
    for found in HALVES.map(IpAddr::from).into_iter().chain(relays).filter_map(tunnel) {
        anyhow::ensure!(vpn.as_ref().is_none_or(|vpn| *vpn == found), "ambiguous VPN routes");
        vpn = Some(found);
    }
    Ok(vpn)
}

/// Whether the VPN keeps the programs of this computer out of the Mesh, seen
/// from the address of the Mesh interface. The agent discards the packet.
pub(super) async fn blocked(own: Ipv4Addr) -> bool {
    const NOBODY: (Ipv4Addr, u16) = (Ipv4Addr::new(100, 127, 255, 254), 9);
    // The exceptions there name each peer, so this address tells nothing.
    if cfg!(target_os = "macos") {
        return false;
    }
    // Windows refuses a connection, and says nothing about a datagram.
    #[cfg(windows)]
    let result = {
        let _ = own;
        let wait = std::time::Duration::from_millis(50);
        let connect = tokio::net::TcpStream::connect(NOBODY);
        tokio::time::timeout(wait, connect)
            .await
            .map_or(Ok(()), |done| done.map(drop))
    };
    #[cfg(not(windows))]
    let result = async {
        let socket = UdpSocket::bind((own, 0)).await?;
        socket.send_to(&[], NOBODY).await.map(drop)
    }
    .await;
    result.is_err_and(|err| err.kind() == io::ErrorKind::PermissionDenied)
}
