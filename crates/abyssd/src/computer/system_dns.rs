//! Tells the system to ask the agent for the names of the Mesh, and for no
//! other name. A failure leaves the DNS of the computer as it was: the Mesh
//! works without names, and the status says what is missing.
#[cfg_attr(target_os = "linux", path = "system_dns/linux.rs")]
#[cfg_attr(target_os = "macos", path = "system_dns/macos.rs")]
#[cfg_attr(windows, path = "system_dns/windows.rs")]
#[cfg_attr(
    not(any(target_os = "linux", target_os = "macos", windows)),
    path = "system_dns/other.rs"
)]
mod platform;

use std::{net::Ipv4Addr, time::Duration};
use tokio::{
    sync::watch,
    time::{sleep, timeout},
};
use tokio_util::task::AbortOnDropHandle;

/// Another program can change the settings at any time.
const CHECK: Duration = Duration::from_secs(30);
/// No resolver of a system needs as long, unless it hangs.
const PATIENCE: Duration = Duration::from_secs(10);

/// The Mesh interface and the names behind it.
#[derive(Clone, PartialEq)]
pub(super) struct Link {
    pub index: u32,
    pub address: Ipv4Addr,
    pub suffix: String,
}

/// Works next to the Mesh, which never waits for a resolver.
pub(super) struct SystemDns {
    link: watch::Sender<Option<Link>>,
    problem: watch::Receiver<Option<String>>,
    _task: AbortOnDropHandle<()>,
}

impl SystemDns {
    pub fn start() -> Self {
        let (link, wanted) = watch::channel(None);
        let (report, problem) = watch::channel(None);
        Self {
            link,
            problem,
            _task: AbortOnDropHandle::new(tokio::spawn(keep(wanted, report))),
        }
    }

    /// Another list of names alone changes nothing for the system.
    pub fn set(&self, link: Option<Link>) {
        self.link.send_if_modified(|current| {
            let changed = *current != link;
            *current = link;
            changed
        });
    }

    /// Why the names do not work in other programs.
    pub fn problem(&self) -> Option<String> {
        self.problem.borrow().clone()
    }

    /// Takes the settings back before the interface goes.
    pub async fn stop(self) {
        drop(self);
        let _ = timeout(PATIENCE, platform::remove()).await;
    }
}

async fn keep(mut wanted: watch::Receiver<Option<Link>>, report: watch::Sender<Option<String>>) {
    // What an agent that crashed has left behind.
    let _ = timeout(PATIENCE, platform::remove()).await;
    let mut applied = false;
    loop {
        let link = wanted.borrow_and_update().clone();
        let result = match &link {
            Some(link) => timeout(PATIENCE, platform::apply(link)).await,
            None if applied => timeout(PATIENCE, platform::remove()).await,
            None => Ok(Ok(())),
        };
        applied = link.is_some();
        let problem = match result {
            Ok(Ok(())) => None,
            Ok(Err(err)) => Some(format!("{err:#}")),
            Err(_) => Some("The resolver of this system does not answer".into()),
        };
        report.send_if_modified(|last| {
            if *last == problem {
                return false;
            }
            if let Some(problem) = &problem {
                eprintln!("Names of the Mesh: {problem}");
            }
            *last = problem;
            true
        });
        tokio::select! {
            changed = wanted.changed() => if changed.is_err() {
                return;
            },
            () = sleep(CHECK), if link.is_some() => {}
        }
    }
}
