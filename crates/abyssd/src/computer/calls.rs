//! Two devices that have no Relay in common find each other through the
//! panel. It takes their sealed CALLs, like a Relay does, and no traffic.
use super::poll::Session;
use abyss_device::{Call, DeviceHandle};
use abyss_panel::Error;
use std::{convert::Infallible, time::Duration};
use tokio::{
    sync::{mpsc, watch},
    task::JoinSet,
    time::sleep,
};

/// A panel that is older than this agent. It may be updated any time.
const UNSUPPORTED: Duration = Duration::from_secs(600);
const MAX_SENDING: usize = 8;

/// The tunnel can be replaced while this runs. None without one.
pub(super) type Devices = watch::Receiver<Option<DeviceHandle>>;

pub(super) async fn run(session: &Session<'_>, outbox: mpsc::Receiver<Call>, devices: Devices) -> Infallible {
    tokio::join!(send(session, outbox, devices.clone()), receive(session, devices)).1
}

async fn send(session: &Session<'_>, mut outbox: mpsc::Receiver<Call>, mut devices: Devices) {
    let mut sending = JoinSet::new();
    let mut active = devices.borrow_and_update().is_some();
    loop {
        let call = tokio::select! {
            biased;
            changed = devices.changed() => {
                if changed.is_err() {
                    return;
                }
                // Never deliver physical candidates queued by the previous
                // device after switching the transport to a VPN.
                if active {
                    sending.abort_all();
                    while outbox.try_recv().is_ok() {}
                }
                active = devices.borrow_and_update().is_some();
                continue;
            }
            call = outbox.recv(), if active => match call {
                Some(call) => call,
                None => return,
            },
        };
        while sending.try_join_next().is_some() {}
        // The map poll reports a changed identity. A device repeats its CALL,
        // so one that is lost here needs nothing else.
        let Ok(bearer) = session.bearer() else { continue };
        if sending.len() < MAX_SENDING {
            let client = session.client.clone();
            sending.spawn(async move { client.device_call(&bearer, &call.peer, &call.sealed).await });
        }
    }
}

async fn receive(session: &Session<'_>, mut devices: Devices) -> Infallible {
    let mut failures = 0;
    loop {
        let device = devices.borrow_and_update().clone();
        let delivery = async {
            if let Some(device) = &device {
                deliver(session, device, &mut failures).await;
            }
            // There is none, or it has stopped and another one will come.
            std::future::pending::<()>().await;
        };
        tokio::select! {
            changed = devices.changed() => if changed.is_err() {
                std::future::pending::<()>().await;
            },
            _ = delivery => {}
        }
    }
}

/// Returns only when the device has stopped.
async fn deliver(session: &Session<'_>, device: &DeviceHandle, failures: &mut u32) {
    // The first answer comes at once. A held request would leave the device
    // without an answer to whether this panel takes CALLs.
    let mut wait = false;
    loop {
        let result = match session.bearer() {
            Ok(bearer) => session.client.device_calls(&bearer, wait).await,
            Err(error) => Err(error),
        };
        match result {
            Ok(calls) => {
                *failures = 0;
                if !wait && device.set_panel(true).await.is_err() {
                    return;
                }
                wait = true;
                for (peer, sealed) in calls {
                    if device.call(Call { peer, sealed }).await.is_err() {
                        return;
                    }
                }
            }
            Err(error) => {
                if device.set_panel(false).await.is_err() {
                    return;
                }
                wait = false;
                *failures = failures.saturating_add(1);
                sleep(pause(&error, *failures)).await;
            }
        }
    }
}

fn pause(error: &Error, failures: u32) -> Duration {
    match error.status() {
        Some(403 | 404) => UNSUPPORTED,
        _ => error.retry_delay(failures),
    }
}
