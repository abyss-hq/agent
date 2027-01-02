//! A host that owns the IP interface can provide packet queues instead of
//! asking the agent to create a TUN. Each new binding has a fresh input
//! queue, so an old flow cannot be replayed into a replacement tunnel.
use std::net::Ipv4Addr;
use tokio::sync::{mpsc, watch};

/// A route to a running device. Only Mesh has an assigned address.
#[derive(Clone)]
pub struct Route {
    pub address: Option<Ipv4Addr>,
    pub packets: mpsc::Sender<Vec<u8>>,
}

#[derive(Clone)]
pub struct Port {
    route: watch::Sender<Option<Route>>,
    pub(crate) replies: mpsc::Sender<Vec<u8>>,
}

impl Port {
    pub fn new(replies: mpsc::Sender<Vec<u8>>) -> (Self, watch::Receiver<Option<Route>>) {
        let (route, active) = watch::channel(None);
        (Self { route, replies }, active)
    }

    pub(crate) fn bind(&self, address: Option<Ipv4Addr>) -> (Binding, mpsc::Receiver<Vec<u8>>) {
        let (packets, input) = mpsc::channel(512);
        self.route.send_replace(Some(Route {
            address,
            packets: packets.clone(),
        }));
        (
            Binding {
                route: self.route.clone(),
                packets,
            },
            input,
        )
    }
}

/// Owned by the device, never by the host or by an individual flow.
pub(crate) struct Binding {
    route: watch::Sender<Option<Route>>,
    packets: mpsc::Sender<Vec<u8>>,
}

impl Binding {
    pub fn set_address(&self, address: Ipv4Addr) {
        self.route.send_if_modified(|current| {
            if let Some(route) = current
                && route.packets.same_channel(&self.packets)
            {
                route.address = Some(address);
                return true;
            }
            false
        });
    }
}

impl Drop for Binding {
    fn drop(&mut self) {
        self.route.send_if_modified(|current| {
            if current
                .as_ref()
                .is_some_and(|route| route.packets.same_channel(&self.packets))
            {
                *current = None;
                return true;
            }
            false
        });
    }
}
