//! Local network selection is independent of peer input. Only the OS-selected
//! directly connected router can receive a UDP port mapping request.
use netdev::Interface;
use std::{
    net::{IpAddr, Ipv4Addr},
    time::Duration,
};
use tokio::sync::watch;

#[cfg(target_os = "macos")]
mod macos;
#[cfg(target_os = "macos")]
pub use macos::usable_ipv6;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Network {
    pub interface: String,
    pub addresses: Vec<IpAddr>,
    pub gateway: Option<Ipv4Addr>,
    router: Option<Router>,
    #[cfg(target_os = "macos")]
    primary_v6: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Router {
    pub(crate) local: Ipv4Addr,
    pub(crate) ip: Ipv4Addr,
}

impl Network {
    pub fn router(&self) -> Option<Router> {
        self.router
    }

    pub fn current() -> Self {
        #[cfg(target_os = "macos")]
        if let Some(state) = macos::primary() {
            let mut network = netdev::get_interfaces()
                .into_iter()
                .find(|i| i.name == state.interface)
                .map(|iface| Self::from_interface(iface, state.router))
                .unwrap_or_default();
            network.primary_v6 = state.ipv6;
            return network;
        }
        // The default route leads into the tunnel of a selected exit.
        #[cfg(windows)]
        let iface = match abyss_core::uplink::current() {
            Some(uplink) => uplink
                .v4
                .and_then(|card| netdev::get_interfaces().into_iter().find(|i| i.index == card.index))
                .ok_or(()),
            None => netdev::get_default_interface().map_err(drop),
        };
        #[cfg(not(windows))]
        let iface = netdev::get_default_interface();
        let Ok(iface) = iface else {
            return Self::default();
        };
        let router = iface.gateway.as_ref().and_then(|g| g.ipv4.first()).copied();
        Self::from_interface(iface, router)
    }

    fn from_interface(iface: Interface, gateway: Option<Ipv4Addr>) -> Self {
        let mut addresses = iface.ip_addrs();
        #[cfg(target_os = "macos")]
        addresses.retain(|ip| match *ip {
            IpAddr::V4(_) => true,
            IpAddr::V6(v6) => usable_ipv6(&iface.name, v6),
        });
        addresses.sort_unstable();
        let router = gateway.and_then(|ip| {
            if !ip.is_private()
                || !iface.is_up()
                || iface.is_loopback()
                || iface.is_point_to_point()
                || iface.has_global_ipv4()
                || addresses.contains(&IpAddr::V4(ip))
            {
                return None;
            }
            let local = iface
                .ipv4
                .iter()
                .find(|net| {
                    net.addr().is_private()
                        && net.contains(&ip)
                        && (net.prefix_len() >= 31 || (net.broadcast() != ip && net.network() != ip))
                })?
                .addr();
            Some(Router { local, ip })
        });
        Self {
            interface: iface.name,
            addresses,
            gateway,
            router,
            #[cfg(target_os = "macos")]
            primary_v6: None,
        }
    }
}

/// Watch primary network changes for the lifetime of the returned receiver.
/// A periodic refresh covers missed events and systems without notifications.
pub fn observe() -> watch::Receiver<Network> {
    let (tx, rx) = watch::channel(Network::current());
    #[cfg(target_os = "macos")]
    macos::subscribe(tx.clone());
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = tx.closed() => return,
                _ = tokio::time::sleep(Duration::from_secs(20)) => {
                    if let Ok(next) = tokio::task::spawn_blocking(Network::current).await {
                        publish(&tx, next);
                    }
                }
            }
        }
    });
    rx
}

fn publish(tx: &watch::Sender<Network>, next: Network) {
    tx.send_if_modified(move |v| {
        if *v == next {
            return false;
        }
        *v = next;
        true
    });
}
