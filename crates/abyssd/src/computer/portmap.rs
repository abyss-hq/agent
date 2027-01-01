//! The router can be slow, absent or incompatible. Keep the UDP socket,
//! the TUN and the relay workers independent of all discovery requests.
use abyss_device::DeviceHandle;
use abyss_portmap::{Lease, observe};
use std::{num::NonZeroU16, time::Duration};
use tokio::{
    sync::oneshot,
    task::JoinHandle,
    time::{Instant, sleep_until, timeout},
};

const SEARCH_REST: Duration = Duration::from_secs(60);
const RETRY: Duration = Duration::from_secs(1200);

pub(super) struct PortMap {
    stop: oneshot::Sender<()>,
    task: JoinHandle<()>,
}

impl PortMap {
    pub(super) fn start(device: DeviceHandle, port: NonZeroU16) -> Self {
        let (stop, rx) = oneshot::channel();
        let task = tokio::spawn(run(device, port, rx));
        Self { stop, task }
    }

    pub(super) async fn stop(mut self) {
        let _ = self.stop.send(());
        if timeout(Duration::from_secs(3), &mut self.task).await.is_err() {
            self.task.abort();
        }
    }
}

async fn run(device: DeviceHandle, port: NonZeroU16, mut stop: oneshot::Receiver<()>) {
    // Do not ask the gateway until a Relay has registered this computer or
    // the panel has answered it.
    tokio::select! {
        _ = &mut stop => return,
        _ = device.ready() => {}
    }
    let mut network = observe();
    let mut lease: Option<Lease> = None;
    let mut search_after = Instant::now();
    let mut next = search_after;
    loop {
        let router = network.borrow().router();
        let update = async {
            // While the router is busy another registration can queue one
            // more check, but cannot interrupt an in-flight renewal.
            tokio::select! {
                _ = device.ready() => {}
                _ = sleep_until(next) => {}
            }
            if let Some(current) = &mut lease {
                if current.renew().await {
                    return (Some(current.endpoint()), Instant::now() + current.renew_after());
                }
                // Withdraw a lost port before searching for a new gateway.
                return (None, Instant::now());
            }
            if let Some(router) = router {
                // Only a new search is throttled. A live mapping is
                // checked on every ready notification, even within a minute.
                if Instant::now() < search_after {
                    return (None, search_after);
                }
                search_after = Instant::now() + SEARCH_REST;
                lease = router.map(port).await;
            }
            let next = Instant::now() + lease.as_ref().map_or(RETRY, Lease::renew_after);
            (lease.as_ref().map(Lease::endpoint), next)
        };
        tokio::select! {
            biased;
            _ = &mut stop => break,
            changed = network.changed() => {
                if changed.is_err() {
                    break;
                }
                // Never delete an old mapping on a different LAN that
                // happens to reuse the same private gateway address.
                lease = None;
                if device.network_changed().await.is_err() {
                    return;
                }
                search_after = Instant::now();
                next = search_after;
            }
            (endpoint, deadline) = update => {
                if device.set_mapped_endpoint(endpoint).await.is_err() {
                    break;
                }
                if endpoint.is_none() && let Some(old) = lease.take() {
                    old.release().await;
                }
                next = deadline;
            }
        }
    }
    if let Some(old) = lease
        && !network.has_changed().unwrap_or(true)
    {
        old.release().await;
    }
}
