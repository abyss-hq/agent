//! The certificate for `https`. It is ordered when the first such port is
//! exposed, and renewed for as long as there is one.
use super::{Config, ExposeKind, Exposed};
use crate::names::Names;
use abyss_core::StateDir;
use abyss_node::edge::{Certificate, Dial};
use abyss_panel::{Client, DeviceCredentials};
use std::sync::Arc;
use tokio::sync::watch;
use tokio_rustls::rustls::ServerConfig;

/// What it takes to prove the name of this device to a CA.
#[derive(Clone)]
pub struct Issuer {
    pub state: StateDir,
    pub panel: Client,
    pub credentials: DeviceCredentials,
    /// To the CA, which is a stranger: through the exit once there is one.
    pub dial: Dial,
}

#[derive(Clone, Default)]
pub(super) struct State {
    pub tls: Option<Arc<ServerConfig>>,
    pub until: Option<u64>,
    pub problem: Option<&'static str>,
}

impl State {
    fn of(certificate: &Certificate) -> Self {
        Self {
            tls: certificate.tls(),
            until: certificate.until(),
            problem: certificate.problem(),
        }
    }
}

fn wanted(config: &Config, names: &Names) -> Option<String> {
    let needed = config.services.iter().any(|one| one.kind == ExposeKind::Https);
    names.certified().filter(|_| needed).map(str::to_owned)
}

/// Runs next to the services. Ends with the agent or with its Mesh.
pub(super) async fn keep(exposed: Exposed, mut names: watch::Receiver<Arc<Names>>) {
    let mut config = exposed.config.subscribe();
    let mut issuer = exposed.issuer.subscribe();
    let mut current: Option<Certificate> = None;
    loop {
        let name = wanted(&config.borrow_and_update(), &names.borrow_and_update());
        let by = issuer.borrow_and_update().clone();
        if current.as_ref().map(Certificate::name) != name.as_deref() {
            // The former one stops before the next begins, as they share files.
            drop(current.take());
            let started = name.zip(by).map(|(name, by)| {
                let bearer = &by.credentials.bearer;
                Certificate::start(&name, by.state, &exposed.directory, by.panel, bearer, by.dial)
            });
            let problem = started
                .as_ref()
                .and_then(|result| result.as_ref().err())
                .map(|_| "state");
            current = started.and_then(Result::ok);
            exposed.certificate.send_replace(State {
                problem,
                ..current.as_ref().map(State::of).unwrap_or_default()
            });
        }
        let changed = async {
            match &current {
                Some(certificate) => {
                    let mut changes = certificate.changes();
                    changes.mark_changed();
                    let _ = changes.changed().await;
                    exposed.certificate.send_replace(State::of(certificate));
                    changes.changed().await
                }
                None => std::future::pending().await,
            }
        };
        tokio::select! {
            changed = config.changed() => if changed.is_err() { return },
            changed = names.changed() => if changed.is_err() { return },
            changed = issuer.changed() => if changed.is_err() { return },
            _ = changed => {}
        }
    }
}
