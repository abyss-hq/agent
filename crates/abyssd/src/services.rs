//! The registration owns both services. Only its primary credential can
//! obtain the other one. Never start a cached service for a new owner.
use crate::{cli::RuntimeStatus, computer, control, functions::Local, manager};
use abyss_core::StateDir;
use abyss_panel::{Client, Credentials, DeviceCredentials, Error};
use anyhow::{Result, ensure};
use std::time::Duration;
use tokio::{sync::watch, time::sleep};
use tokio_util::sync::CancellationToken;

const CHECK: Duration = Duration::from_secs(1);

/// One cancellation signal and two independent shutdown paths. A signed
/// removal or confirmed deletion on the main service shuts down both.
pub async fn together(
    cancel: CancellationToken,
    stop: impl Future<Output = ()>,
    primary: impl Future<Output = Result<()>>,
    secondary: impl Future<Output = Result<()>>,
) -> Result<()> {
    tokio::pin!(primary, secondary);
    tokio::select! {
        result=&mut primary=>{
            cancel.cancel();
            let _=secondary.await;
            result
        }
        result=&mut secondary=>{
            cancel.cancel();
            // The main registration decides whether this process was
            // removed (exit 3). A secondary credential can change first.
            primary.await.and(result)
        }
        _=stop=>{
            cancel.cancel();
            let (main,_)=tokio::join!(primary,secondary);
            main
        }
    }
}

async fn wait_for_change(unchanged: impl Fn() -> bool) {
    while unchanged() {
        sleep(CHECK).await;
    }
}

/// An unchanged, authenticated link can be used offline. Do not retry
/// enrollment on every restart or turn a temporary outage into key rotation.
async fn mesh(
    panel: &Client,
    policy: &Local,
    owner: &Credentials,
    id: &str,
    status: &RuntimeStatus,
    stop: CancellationToken,
) -> Result<()> {
    let state = policy.service()?;
    let mut failures = 0;
    let credentials = loop {
        if let Ok(saved) = DeviceCredentials::load(&state)
            && saved.joined_by(&owner.bearer)
            && saved.url == owner.url
            && saved.device_id == id
        {
            // A signed removal stays in the cache. The Mesh poller will
            // accept only a fresh signed map if Mesh has been enabled again.
            break saved;
        }
        let grant = tokio::select! {
            _=stop.cancelled()=>return Ok(()),
            grant=panel.network_mesh(&state,owner)=>grant,
        };
        let pause = match grant {
            Ok(Some(credentials)) => break credentials,
            Ok(None) => Duration::from_secs(30),
            Err(error) => {
                failures += 1;
                if failures == 1 {
                    eprintln!("Cannot join Mesh: {error}");
                }
                if matches!(error.status(), Some(404 | 409)) {
                    Duration::from_secs(60)
                } else {
                    error.retry_delay(failures)
                }
            }
        };
        tokio::select! {_=stop.cancelled()=>return Ok(()),_=sleep(pause)=>{}}
    };
    ensure!(credentials.device_id == id, "unexpected Mesh registration");
    computer::run(&state, panel.clone(), credentials, status.clone(), stop.cancelled()).await
}

/// A network-owned machine receives its Mesh id in the normal config
/// stream. Empty when disabled, even with Exit node, Relay or Edge assigned.
pub async fn network(
    state: &StateDir,
    owner: &Credentials,
    panel: &Client,
    status: &RuntimeStatus,
    mut device: watch::Receiver<String>,
    stop: CancellationToken,
) -> Result<()> {
    let policy = Local::network(state, owner);
    let unchanged = || Credentials::load(state).is_ok_and(|c| c.bearer == owner.bearer && c.same_identity(owner));
    loop {
        let id = device.borrow_and_update().clone();
        if !id.is_empty() {
            if !unchanged() {
                return Err(Error::Changed.into());
            }
            let done = stop.child_token();
            let run = mesh(panel, &policy, owner, &id, status, done.clone());
            tokio::pin!(run);
            tokio::select! {
                result=&mut run=>{
                    if stop.is_cancelled(){return Ok(());}
                    if let Err(error)=result{eprintln!("Mesh service stopped: {error}");}
                    // Wait for a new assignment after removal. Never create a
                    // fresh key just because an old map says the device left.
                }
                _=device.changed()=>{
                    done.cancel();
                    let _=run.await;
                    continue;
                }
                _=wait_for_change(unchanged)=>{
                    done.cancel();
                    let _=run.await;
                    return Err(Error::Changed.into());
                }
            }
        }
        tokio::select! {
            _=stop.cancelled()=>return Ok(()),
            _=wait_for_change(unchanged)=>return Err(Error::Changed.into()),
            changed=device.changed()=>changed?,
        }
    }
}

/// A personal device never asks for a machine bearer by default. Once
/// linked it still reports an empty allow-list if every function is denied.
pub async fn personal(
    state: &StateDir,
    owner: &DeviceCredentials,
    panel: &Client,
    options: manager::Options,
    stop: CancellationToken,
) -> Result<()> {
    let policy = Local::personal(state, owner);
    let unchanged = || DeviceCredentials::load(state).is_ok_and(|c| c.bearer == owner.bearer && c.same_identity(owner));
    let service = policy.service()?;
    let mut failures = 0;
    let credentials = loop {
        if !unchanged() {
            return Err(Error::Changed.into());
        }
        if owner.removed(state) {
            stop.cancelled().await;
            return Ok(());
        }
        if let Ok(saved) = Credentials::load(&service)
            && saved.url == owner.url
            && saved.joined_by(&owner.bearer)
        {
            break saved;
        }
        if !policy.permissions().any() {
            tokio::select! {_=stop.cancelled()=>return Ok(()),_=sleep(CHECK)=>{}}
            continue;
        }
        let grant = tokio::select! {
            _=stop.cancelled()=>return Ok(()),
            grant=panel.personal_functions(&service,owner)=>grant,
        };
        match grant {
            Ok(credentials) => break credentials,
            Err(error) => {
                failures += 1;
                if failures == 1 {
                    eprintln!("Cannot register server functions: {error}");
                }
                let delay = if error.status() == Some(409) {
                    Duration::from_secs(60)
                } else {
                    error.retry_delay(failures)
                };
                tokio::select! {_=stop.cancelled()=>return Ok(()),_=sleep(delay)=>{}}
            }
        }
    };
    if !unchanged() || owner.removed(state) {
        return Err(Error::Changed.into());
    }
    let mut runtime = manager::Manager::new(service.clone(), options, Some(panel.clone()))?;
    let stop_server = async {
        tokio::select! {_=stop.cancelled()=>{},_=wait_for_change(unchanged)=>{}}
    };
    let result = control::run_with(panel.clone(), &service, credentials, &mut runtime, &policy, stop_server).await;
    runtime.shutdown().await;
    if !unchanged() {
        return Err(Error::Changed.into());
    }
    if let Err(error) = result {
        if error
            .downcast_ref::<Error>()
            .is_some_and(|err| matches!(err, Error::Deleted))
        {
            // Do not resurrect a profile an administrator just removed.
            stop.cancelled().await;
            return Ok(());
        }
        return Err(error);
    }
    Ok(())
}
