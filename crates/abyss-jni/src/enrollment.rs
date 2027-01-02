//! The public approval code can leave the service. The grant, installation
//! identity, signer, key pair and signed maps never do.
use crate::origin::Origin;
use abyss_core::StateDir;
use abyss_panel::{Client, DeviceCredentials, Error, HttpPolicy, JoinState};
use abyssd::VERSION;
use serde::{Deserialize, Serialize};
use std::time::Duration;
use tokio::{
    sync::{oneshot, watch},
    task::JoinHandle,
};

#[derive(Default, Serialize, Deserialize)]
pub struct Profile {
    pub name: String,
    pub network: String,
}

impl Profile {
    pub fn read(state: &StateDir) -> Self {
        state
            .read("display.json")
            .ok()
            .flatten()
            .and_then(|body| serde_json::from_slice(&body).ok())
            .unwrap_or_default()
    }
}

#[derive(Serialize)]
pub struct Approval {
    pub url: String,
    pub code: String,
    pub expires: u64,
}

pub struct Enrollment {
    pub approval: watch::Receiver<Option<Approval>>,
    cancel: oneshot::Sender<()>,
    task: JoinHandle<Result<Profile, Error>>,
}

pub fn panel(url: &str, active: bool) -> Result<(Client, Option<Origin>), Error> {
    // A literal loopback address is useful for an isolated test panel,
    // in particular one forwarded by adb. Never send HTTP to the LAN.
    let policy = HttpPolicy::Loopback;
    if !active {
        return Client::configured(url, None, policy).map(|client| (client, None));
    }
    let url = policy.normalize(url)?;
    let endpoint = reqwest::Url::parse(&url).map_err(|_| Error::Address)?;
    let origin = Origin::new(&endpoint).map_err(|_| Error::Transport)?;
    let client = Client::via_socket(&url, None, policy, &origin.socket)?;
    Ok((client, Some(origin)))
}

impl Enrollment {
    pub fn start(state: StateDir, url: &str, name: String, active: bool) -> Result<Self, Error> {
        let (client, origin) = panel(url.trim(), active)?;
        let name = name.trim();
        if name.is_empty() || name.chars().any(char::is_control) || name.len() > 253 {
            return Err(Error::Enrollment);
        }
        let name = name.to_owned();
        let (show, approval) = watch::channel(None);
        let (cancel, cancelled) = oneshot::channel();
        // The OAuth device-code future borrows its request adapter and is
        // not Send. Poll it on a single worker for the duration of approval.
        let task = tokio::task::spawn_blocking(move || {
            let _origin = origin;
            tokio::runtime::Handle::current().block_on(async move {
                tokio::select! {
                    biased;
                    _ = cancelled => Err(Error::Denied),
                    result = join(state, client, name, show) => result,
                }
            })
        });
        Ok(Self { approval, task, cancel })
    }

    pub fn finished(&self) -> bool {
        self.task.is_finished()
    }

    pub async fn finish(self, cancel: bool) -> Result<Profile, &'static str> {
        if cancel {
            let _ = self.cancel.send(());
        }
        match self.task.await {
            Ok(Ok(profile)) => Ok(profile),
            Ok(Err(Error::Expired)) => Err("expired"),
            Ok(Err(Error::Denied)) => Err("denied"),
            Ok(Err(Error::NoMesh)) => Err("no_mesh"),
            Ok(Err(Error::State(_))) => Err("storage"),
            Ok(Err(Error::Credentials | Error::Changed)) => Err("identity"),
            _ => Err("join"),
        }
    }
}

async fn join(
    state: StateDir,
    client: Client,
    name: String,
    show: watch::Sender<Option<Approval>>,
) -> Result<Profile, Error> {
    if let Ok(previous) = DeviceCredentials::load(&state)
        && previous.url == client.url()
    {
        client.learn_removal(&state, &previous, VERSION).await;
    }
    let (_, info) = client
        .try_join_device(JoinState::explicit(&state), &name, VERSION, |prompt| {
            // v1 deliberately keeps the code out of both the browser
            // URL and the QR code.
            let url = HttpPolicy::Loopback
                .normalize(&prompt.verification_uri)
                .map_err(|_| Error::Prompt)?;
            show.send_replace(Some(Approval {
                url,
                code: prompt.user_code.clone(),
                expires: abyss_core::now().saturating_add(prompt.expires_in),
            }));
            Ok(())
        })
        .await?;
    let profile = Profile {
        name: info.name,
        network: info.network,
    };
    if let Ok(body) = serde_json::to_vec(&profile) {
        let _ = state.write("display.json", &body);
    }
    Ok(profile)
}

/// Fetch only on an explicit import. Never pass a subscription URL to
/// Android's browser, redirect handler or diagnostics.
pub async fn subscription(text: String, active: bool) -> Result<String, &'static str> {
    let raw = text.trim();
    if !raw.starts_with("https://") || raw.lines().count() != 1 {
        return Ok(text);
    }
    let url = reqwest::Url::parse(raw).map_err(|_| "subscription")?;
    if !url.username().is_empty() || url.password().is_some() || url.host().is_none() {
        return Err("subscription");
    }
    let origin = active
        .then(|| Origin::new(&url))
        .transpose()
        .map_err(|_| "subscription")?;
    let mut builder = reqwest::Client::builder()
        .https_only(true)
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(20));
    if let Some(origin) = &origin {
        builder = builder.unix_socket(origin.socket.as_path());
    }
    let mut response = builder
        .build()
        .map_err(|_| "subscription")?
        .get(url)
        .send()
        .await
        .map_err(|_| "subscription")?;
    if !response.status().is_success() {
        return Err("subscription");
    }
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|_| "subscription")? {
        if body.len() + chunk.len() > abyss_ipc::MAX_REQUEST {
            return Err("too_large");
        }
        body.extend_from_slice(&chunk);
    }
    String::from_utf8(body).map_err(|_| "subscription")
}
