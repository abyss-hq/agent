//! All internet traffic of this computer through an Exit node, with a kill
//! switch. Choosing an exit also blocks every other way to the internet.
//! The block stays when the exit fails, the daemon stops or crashes, or the
//! panel removes the computer. Only `exit off` and `exit recover` lift it.
mod dns;
#[cfg_attr(target_os = "linux", path = "exit/guard_linux.rs")]
#[cfg_attr(target_os = "macos", path = "exit/guard_macos.rs")]
#[cfg_attr(windows, path = "exit/guard_windows.rs")]
#[cfg_attr(
    not(any(target_os = "linux", target_os = "macos", windows)),
    path = "exit/guard_other.rs"
)]
mod guard;
pub mod links;
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(crate) mod tool;
mod tunnel;

use crate::{names::Names, packets::Port};
use abyss_core::StateDir;
use abyss_node::edge::{Dial, Stream};
use anyhow::{Context, Result, bail, ensure};
use dns::{Channel, Listener, Resolver};
use futures_util::{StreamExt, stream::FuturesUnordered};
use guard::Guard;
use links::Link;
use serde::{Deserialize, Serialize};
use std::{collections::HashSet, fs::File, future::pending, io, path::Path, sync::Arc, time::Duration};
use tokio::{
    net::lookup_host,
    sync::{mpsc, oneshot, watch},
    task::JoinHandle,
    time::{Instant, MissedTickBehavior, interval, sleep_until, timeout},
};
use tokio_util::{sync::CancellationToken, task::AbortOnDropHandle};
#[cfg(not(windows))]
use tun_rs::AsyncDevice as Device;
use tunnel::{Health, Tunnel};

#[cfg(windows)]
use crate::wintun::Device;

const MTU: u16 = 1500;
/// The choice on disk is the record that this computer is protected, even
/// if its content is damaged.
const CHOICE: &str = "exit.json";
const LINKS: &str = "exits";
const LOCK: &str = "exit.lock";
const DIAL: Duration = Duration::from_secs(15);

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Choice {
    name: String,
    auto: bool,
}

pub use abyss_ipc::{ExitAction as Action, ExitStatus as Status};

enum Request {
    Action(Action, oneshot::Sender<Result<()>>),
    Network(bool, oneshot::Sender<Result<()>>),
    Clear(oneshot::Sender<Result<()>>),
}

struct Shared {
    port: Port,
    online: bool,
}

/// Name and index of the Mesh interface.
pub type Interface = (String, u32);

/// For the control socket and for the Mesh client of the same daemon.
#[derive(Clone)]
pub struct Handle {
    requests: mpsc::Sender<Request>,
    status: watch::Receiver<Status>,
    mesh: watch::Sender<Option<Interface>>,
    names: watch::Sender<HashSet<String>>,
    mesh_names: watch::Sender<Arc<Names>>,
    channel: watch::Receiver<Option<Arc<Channel>>>,
    stop: CancellationToken,
}

impl Handle {
    pub fn status(&self) -> Status {
        self.status.borrow().clone()
    }

    async fn request(&self, build: impl FnOnce(oneshot::Sender<Result<()>>) -> Request) -> Result<()> {
        let (reply, wait) = oneshot::channel();
        self.requests
            .send(build(reply))
            .await
            .ok()
            .context("The agent is stopping")?;
        wait.await.context("The agent is stopping")?
    }

    pub async fn act(&self, action: Action) -> Result<()> {
        self.request(|reply| Request::Action(action, reply)).await
    }

    /// Only for an embedded host. A new physical network invalidates
    /// existing connections even if it has the same addresses as the last.
    pub async fn network_changed(&self, online: bool) -> Result<()> {
        self.request(|reply| Request::Network(online, reply)).await
    }

    /// Remove the saved subscriptions of a disconnected embedded host.
    pub async fn clear_exits(&self) -> Result<()> {
        self.request(Request::Clear).await
    }

    pub fn set_mesh(&self, interface: Option<Interface>) {
        self.mesh.send_replace(interface);
    }

    /// The devices of the Mesh, which an exit knows nothing about.
    pub fn set_mesh_names(&self, names: Arc<Names>) {
        self.mesh_names.send_replace(names);
    }

    /// For connections of the agent to strangers, which are no part of this
    /// network. The kill switch lets the agent itself pass, so it has to take
    /// the way of the applications on its own.
    pub fn dialer(&self) -> Dial {
        let handle = self.clone();
        Arc::new(move |host, port| {
            let handle = handle.clone();
            Box::pin(async move { handle.dial(host, port).await })
        })
    }

    async fn dial(&self, host: String, port: u16) -> io::Result<Box<dyn Stream>> {
        let connect = async {
            let channel = self.channel.borrow().clone();
            match channel {
                Some(channel) => channel.connect(host, port).await.map_err(io::Error::other),
                None if self.status.borrow().selected.is_some() => Err(io::ErrorKind::NetworkUnreachable.into()),
                None => {
                    let addresses: Vec<_> = lookup_host((host, port)).await?.collect();
                    Ok(Box::new(abyss_core::egress::connect(&addresses).await?) as Box<dyn Stream>)
                }
            }
        };
        timeout(DIAL, connect).await.map_err(io::Error::from)?
    }

    /// What `Exit::stop` does, for the Mesh client. It returns once the
    /// kill switch has closed.
    pub async fn stop(&self) {
        self.stop.cancel();
        self.requests.closed().await;
    }

    /// Servers that the agent must find even when no exit works.
    pub fn add_names<'a>(&self, hosts: impl IntoIterator<Item = &'a str>) {
        add_names(&self.names, hosts);
    }
}

fn add_names<'a>(names: &watch::Sender<HashSet<String>>, hosts: impl IntoIterator<Item = &'a str>) {
    names.send_modify(|names| {
        let hosts = hosts.into_iter();
        names.extend(hosts.map(|host| host.trim_end_matches('.').to_ascii_lowercase()));
    });
}

pub struct Exit {
    pub handle: Handle,
    task: JoinHandle<()>,
}

impl Exit {
    /// Restores the protection before the daemon makes any connection.
    pub async fn start(state: &StateDir) -> Self {
        Self::create(state, None).await
    }

    /// The host owns routing and protection. Import and selection work
    /// offline. Do not dial until the host has established its VPN.
    pub async fn embedded(state: &StateDir, port: Port) -> Self {
        Self::create(state, Some(Shared { port, online: false })).await
    }

    async fn create(state: &StateDir, shared: Option<Shared>) -> Self {
        #[cfg(target_os = "macos")]
        guard::identify();
        let (requests, input) = mpsc::channel(8);
        let (publish, status) = watch::channel(Status::default());
        let (mesh, interface) = watch::channel(None);
        let names = watch::Sender::new(HashSet::new());
        let mesh_names = watch::Sender::default();
        let channel = watch::Sender::new(None);
        let mut control = Control {
            shared,
            state: state.clone(),
            links: vec![],
            choice: None,
            lock: None,
            guard: None,
            tunnel: None,
            search: None,
            problem: None,
            retry: None,
            status: publish,
            mesh: interface,
            names: names.clone(),
            mesh_names: mesh_names.clone(),
            channel: channel.clone(),
        };
        control.restore().await;
        control.publish();
        let stop = CancellationToken::new();
        let task = tokio::spawn(control.run(input, stop.clone()));
        Self {
            handle: Handle {
                requests,
                status,
                mesh,
                names,
                mesh_names,
                channel: channel.subscribe(),
                stop,
            },
            task,
        }
    }

    /// Ends the tunnel. A selected exit leaves the block in place.
    pub async fn stop(self) {
        self.handle.stop().await;
        let _ = self.task.await;
    }
}

struct Control {
    shared: Option<Shared>,
    state: StateDir,
    links: Vec<Link>,
    choice: Option<Choice>,
    lock: Option<File>,
    guard: Option<(Guard, Listener)>,
    tunnel: Option<Tunnel>,
    search: Option<AbortOnDropHandle<Option<String>>>,
    problem: Option<String>,
    /// When to install the guard again, or to start the tunnel again.
    retry: Option<Instant>,
    status: watch::Sender<Status>,
    mesh: watch::Receiver<Option<Interface>>,
    /// Hosts of the panel, the entrances to relays and the exits.
    names: watch::Sender<HashSet<String>>,
    mesh_names: watch::Sender<Arc<Names>>,
    channel: watch::Sender<Option<Arc<Channel>>>,
}

#[cfg(unix)]
fn user() -> u32 {
    rustix::process::geteuid().as_raw()
}
#[cfg(not(unix))]
fn user() -> u32 {
    0
}

async fn health(tunnel: &mut Option<Tunnel>) -> Option<Health> {
    match tunnel {
        Some(tunnel) => tunnel.health.changed().await.ok().map(|()| *tunnel.health.borrow()),
        None => pending().await,
    }
}

async fn found(search: &mut Option<AbortOnDropHandle<Option<String>>>) -> Option<String> {
    match search {
        Some(task) => {
            let found = task.await.ok().flatten();
            *search = None;
            found
        }
        None => pending().await,
    }
}

async fn changed(guard: &Option<(Guard, Listener)>) {
    match guard {
        Some((guard, _)) => guard.changed().await,
        None => pending().await,
    }
}

async fn due(at: Option<Instant>) {
    match at {
        Some(at) => sleep_until(at).await,
        None => pending().await,
    }
}

impl Control {
    async fn run(mut self, mut requests: mpsc::Receiver<Request>, stop: CancellationToken) {
        let mut check = interval(Duration::from_secs(10));
        check.set_missed_tick_behavior(MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                () = stop.cancelled() => break,
                Some(request) = requests.recv() => {
                    let (reply, result) = match request {
                        Request::Action(action, reply) => (reply, self.act(action).await),
                        Request::Network(online, reply) => (reply, self.network_changed(online).await),
                        Request::Clear(reply) => (reply, self.clear_exits().await),
                    };
                    self.publish();
                    let _ = reply.send(result);
                }
                Ok(()) = self.mesh.changed() => self.set_mesh().await,
                state = health(&mut self.tunnel) => self.report(state).await,
                name = found(&mut self.search) => self.switch(name).await,
                () = changed(&self.guard) => self.verify().await,
                _ = check.tick() => self.verify().await,
                () = due(self.retry) => {
                    self.retry = None;
                    if let Err(err) = self.protect(true).await {
                        self.suspend(&err).await;
                    } else {
                        self.connect().await;
                    }
                }
            }
            self.publish();
        }
        self.disconnect().await;
        if let Some((guard, _dns)) = self.guard.take() {
            match guard.leave().await {
                Ok(()) => eprintln!(
                    "The kill switch stays on without the agent. To connect directly, run abyssd exit recover"
                ),
                Err(err) => eprintln!("Kill switch: {err:#}"),
            }
        }
    }

    async fn clear_exits(&mut self) -> Result<()> {
        ensure!(
            self.shared.as_ref().is_some_and(|s| !s.online),
            "Disconnect before removing exits"
        );
        self.off().await?;
        self.state.remove(LINKS)?;
        self.links.clear();
        self.problem = None;
        Ok(())
    }

    async fn network_changed(&mut self, online: bool) -> Result<()> {
        let shared = self.shared.as_mut().context("The system owns the network")?;
        shared.online = online;
        self.connect().await;
        Ok(())
    }

    fn publish(&self) {
        let running = self.tunnel.as_ref().is_some_and(|t| *t.health.borrow() == Health::Up);
        let next = Status {
            selected: self.choice.as_ref().map(|c| c.name.clone()),
            automatic: self.choice.as_ref().is_some_and(|c| c.auto),
            kill_switch: self.guard.is_some(),
            running,
            error: self.problem.clone(),
            exits: self.links.iter().map(|link| link.name.clone()).collect(),
        };
        self.status.send_if_modified(|status| {
            let changed = *status != next;
            if changed {
                *status = next;
            }
            changed
        });
    }

    async fn restore(&mut self) {
        match self.state.read(LINKS) {
            Ok(Some(data)) => match links::read(&String::from_utf8_lossy(&data)) {
                Ok((links, _)) => self.set_links(links),
                Err(err) => self.problem = Some(err.to_string()),
            },
            Ok(None) => {}
            Err(_) => self.problem = Some("Cannot read the list of exits".into()),
        }
        self.choice = match self.state.read(CHOICE) {
            Ok(None) => return,
            // Never take a damaged file for permission to connect directly.
            Ok(Some(data)) => serde_json::from_slice(&data).ok(),
            Err(_) => None,
        }
        .or(Some(Choice {
            name: String::new(),
            auto: false,
        }));
        self.retry = Some(Instant::now());
        if let Err(err) = self.protect(true).await {
            self.suspend(&err).await;
        } else {
            self.retry = None;
            self.connect().await;
        }
    }

    fn set_links(&mut self, links: Vec<Link>) {
        add_names(&self.names, links.iter().map(|link| &*link.client.server));
        self.links = links;
    }

    async fn act(&mut self, action: Action) -> Result<()> {
        match action {
            Action::Use(wanted) => {
                let link = self.links.iter().find(|link| link.name == wanted);
                let by_number = || self.links.get(wanted.parse::<usize>().ok()?.checked_sub(1)?);
                let link = link.or_else(by_number).context("No such exit. See abyssd exit list")?;
                let name = link.name.clone();
                self.select(Choice { name, auto: false }).await
            }
            Action::Auto => {
                let current = self.choice.as_ref().map(|choice| &choice.name);
                let link = self
                    .links
                    .iter()
                    .find(|link| Some(&link.name) == current)
                    .or(self.links.first())
                    .context("Add exits first with abyssd exit import")?;
                let name = link.name.clone();
                self.select(Choice { name, auto: true }).await
            }
            Action::Off => self.off().await,
            Action::Import(text) => self.import(&text).await,
        }
    }

    async fn select(&mut self, choice: Choice) -> Result<()> {
        let first = self.choice.is_none();
        self.claim()?;
        // Record the intent before the first rule. A crash in between then
        // leaves a block that the next start and `recover` know about.
        self.state.write(CHOICE, &serde_json::to_vec(&choice)?)?;
        if let Err(err) = self.protect(!first).await {
            if first {
                self.state.remove(CHOICE)?;
                self.lock = None;
            }
            return Err(err);
        }
        let old = self.choice.replace(choice);
        if self.tunnel.is_none() || old.map(|old| old.name) != self.choice.as_ref().map(|new| new.name.clone()) {
            self.connect().await;
        }
        Ok(())
    }

    /// Held while the choice exists. It keeps `recover` away from the rules
    /// of a running client.
    fn claim(&mut self) -> Result<()> {
        if self.lock.is_none() {
            let lock = self
                .state
                .claim(LOCK, true)?
                .context("Another agent controls the exit")?;
            self.lock = Some(lock);
        }
        Ok(())
    }

    fn resolver(&self) -> Resolver {
        Resolver {
            exit: self.channel.subscribe(),
            names: self.names.subscribe(),
            mesh: self.mesh_names.subscribe(),
        }
    }

    async fn protect(&mut self, keep: bool) -> Result<()> {
        if self.guard.is_some() {
            return Ok(());
        }
        self.claim()?;
        if self.shared.is_some() {
            return Ok(());
        }
        let dns = Listener::bind(self.resolver()).await?;
        let mut guard = Guard::open(&self.state, user(), dns.port, keep).await?;
        let mesh = self.mesh.borrow_and_update().clone();
        if let Err(err) = guard.set_mesh(mesh).await {
            if !keep {
                guard.close().await?;
            }
            return Err(err);
        }
        self.guard = Some((guard, dns));
        Ok(())
    }

    /// The guard is in place. Start the tunnel to the selected exit.
    async fn connect(&mut self) {
        self.disconnect().await;
        let Some(choice) = &self.choice else { return };
        let Some(link) = self.links.iter().find(|link| link.name == choice.name) else {
            self.problem = Some("The selected exit is not in the list. Choose another one".into());
            return;
        };
        let client = link.client.clone();
        let opened = if let Some(shared) = &self.shared {
            if !shared.online || self.lock.is_none() {
                return;
            }
            // The VPN service resolves its own endpoints on the underlying
            // network. Every application DNS packet goes through the exit.
            let resolver = Resolver {
                exit: self.channel.subscribe(),
                names: watch::channel(HashSet::new()).1,
                mesh: self.mesh_names.subscribe(),
            };
            Tunnel::shared(&shared.port, client, resolver)
        } else {
            let Some((guard, _)) = &self.guard else { return };
            Tunnel::start(guard.tun(), client, self.resolver())
        };
        match opened {
            Ok(tunnel) => {
                self.problem = None;
                self.channel.send_replace(Some(tunnel.channel.clone()));
                self.tunnel = Some(tunnel);
            }
            Err(err) => self.again(&err),
        }
    }

    async fn disconnect(&mut self) {
        self.search = None;
        self.retry = None;
        self.channel.send_replace(None);
        if let Some(tunnel) = self.tunnel.take() {
            tunnel.stop().await;
        }
    }

    fn again(&mut self, err: &anyhow::Error) {
        let text = format!("{err:#}");
        if self.problem.as_ref() != Some(&text) {
            eprintln!("Internet exit: {text}");
        }
        self.problem = Some(text);
        self.retry = Some(Instant::now() + Duration::from_secs(5));
    }

    /// The rules cannot be trusted. Traffic waits until they can.
    async fn suspend(&mut self, err: &anyhow::Error) {
        self.disconnect().await;
        self.again(err);
    }

    async fn report(&mut self, state: Option<Health>) {
        match state {
            Some(Health::Up) => {
                self.problem = None;
                self.search = None;
            }
            Some(Health::Starting) => {}
            Some(Health::Down) => {
                self.problem = Some("The exit does not answer. Traffic is suspended".into());
                if self.search.is_none()
                    && let Some(choice) = self.choice.as_ref().filter(|choice| choice.auto)
                {
                    let others = self.links.iter().filter(|link| link.name != choice.name);
                    self.search = Some(AbortOnDropHandle::new(tokio::spawn(fastest(others.cloned().collect()))));
                }
            }
            // A part of the tunnel ended, such as its interface.
            None => {
                self.disconnect().await;
                self.guard = None;
                self.again(&anyhow::anyhow!("The tunnel to the exit has stopped"));
            }
        }
    }

    /// Automatic mode stays with an exit that works, even when one that
    /// failed earlier is back.
    async fn switch(&mut self, name: Option<String>) {
        let Some(name) = name else { return };
        if let Err(err) = self.select(Choice { name, auto: true }).await {
            self.again(&err);
        }
    }

    async fn set_mesh(&mut self) {
        let mesh = self.mesh.borrow_and_update().clone();
        if let Some((guard, _)) = &mut self.guard
            && let Err(err) = guard.set_mesh(mesh).await
        {
            self.again(&err);
        }
    }

    async fn verify(&mut self) {
        let Some((guard, _)) = &mut self.guard else { return };
        if let Err(err) = guard.verify().await {
            self.guard = None;
            self.suspend(&err).await;
        }
    }

    async fn off(&mut self) -> Result<()> {
        if self.choice.is_none() {
            return Ok(());
        }
        self.disconnect().await;
        let released = match &mut self.guard {
            Some((guard, _)) => guard.close().await,
            None if self.shared.is_some() => Ok(()),
            None => guard::recover(&self.state, user()).await,
        };
        if let Err(err) = released {
            self.again(&err);
            return Err(err);
        }
        self.guard = None;
        self.state.remove(CHOICE)?;
        self.choice = None;
        self.problem = None;
        self.lock = None;
        Ok(())
    }

    async fn import(&mut self, text: &str) -> Result<()> {
        let (links, _) = links::read(text)?;
        let used = self.choice.as_ref().map(|choice| choice.name.clone());
        let find = |links: &[Link]| links.iter().find(|link| Some(&link.name) == used.as_ref()).cloned();
        let (old, new) = (find(&self.links), find(&links));
        ensure!(
            old.is_none() || new.is_some(),
            "The selected exit is not in the new list. Choose another one or switch the exit off first"
        );
        self.state.write(LINKS, text.as_bytes())?;
        self.set_links(links);
        if used.is_some() && old != new {
            self.connect().await;
        }
        Ok(())
    }
}

/// The first other exit that answers.
async fn fastest(links: Vec<Link>) -> Option<String> {
    let mut checks: FuturesUnordered<_> = links
        .into_iter()
        .map(|link| async move { tunnel::works(link.client).await.then_some(link.name) })
        .collect();
    while let Some(result) = checks.next().await {
        if result.is_some() {
            return result;
        }
    }
    None
}

/// The user of the installed service owns its state directory.
#[cfg(unix)]
fn owner(state: &Path) -> Result<u32> {
    use std::os::unix::fs::MetadataExt;
    Ok(state.metadata()?.uid())
}
#[cfg(not(unix))]
fn owner(_: &Path) -> Result<u32> {
    Ok(user())
}

/// Runs `apply` if an exit is selected and no daemon controls it.
async fn offline(path: &Path, recover: bool) -> Result<bool> {
    if path
        .join(CHOICE)
        .symlink_metadata()
        .is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound)
    {
        return Ok(false);
    }
    let state = StateDir::open(path).context("Cannot open private state_dir")?;
    let _lock = match state.claim(LOCK, false) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => None,
        Err(err) => return Err(err.into()),
        Ok(Some(lock)) => Some(lock),
        Ok(None) => bail!("The agent is running. Use abyssd exit off"),
    };
    let uid = owner(path)?;
    if recover {
        guard::recover(&state, uid).await?;
        state.remove(CHOICE)?;
    } else {
        guard::protect(&state, uid).await?;
    }
    Ok(true)
}

/// Before the network starts: block everything until the daemon is ready.
pub async fn protect(state: &Path) -> Result<bool> {
    offline(state, false).await
}

/// The way out when the daemon cannot start or was removed.
pub async fn recover(state: &Path) -> Result<bool> {
    offline(state, true).await
}
