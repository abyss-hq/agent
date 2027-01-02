//! Polling, cache recovery and retry timing for one registered computer.
use super::{
    Call, Client, DeviceCredentials, DeviceMapAnswer, REFRESH_AFTER, Runtime, StateDir, VERSION, VerifiedMap,
    Wireguard, calls, now, report::Report, usage::Usage,
};
use abyss_panel::Error as PanelError;
use abyss_protocol::{Error as MapError, MapIdentity};
use anyhow::Result;
use std::{future::Future, time::Duration};
use tokio::{
    sync::mpsc,
    time::{Instant, MissedTickBehavior, sleep_until},
};

const GAP: Duration = Duration::from_secs(1);
const REFUSED: Duration = Duration::from_secs(10);

#[derive(Default)]
struct Maps {
    report: Report,
    floor: u64,
    revision: Option<String>,
    taken_at: u64,
    removed: bool,
    // A laptop may boot with an incorrect system clock. Retry only
    // authenticated maps whose dates could become valid after a correction.
    pending: Option<DeviceMapAnswer>,
}

impl Maps {
    async fn load(&mut self, state: &StateDir, identity: &MapIdentity, runtime: &mut Runtime, key: &Wireguard) {
        let data = match state.read("map.json") {
            Ok(None) => return,
            Ok(Some(data)) => data,
            Err(_) => {
                self.report.cache_error = Some("Cannot read the stored Mesh map");
                return;
            }
        };
        let verified = DeviceMapAnswer::decode(&data).and_then(|a| Ok((a.stored_issued_at(identity)?, a)));
        let Ok((issued, answer)) = verified else {
            self.report.cache_error = Some("Invalid stored Mesh map");
            return;
        };
        self.floor = issued;
        self.pending = Some(answer);
        self.try_stored(identity, runtime, key).await;
    }

    async fn try_stored(&mut self, identity: &MapIdentity, runtime: &mut Runtime, key: &Wireguard) {
        let Some(answer) = self.pending.take() else { return };
        let current = now();
        match answer.verify_with_omissions(identity, current, self.floor) {
            Ok((VerifiedMap::Active(map), omitted)) => {
                self.report.accepted("disk", &map, omitted);
                self.taken_at = map.issued_at;
                self.revision = Some(answer.revision);
                runtime.apply(key, map).await;
            }
            Ok((VerifiedMap::Gone(_), _)) => self.removed = true,
            Err(error @ (MapError::Ahead | MapError::Expired)) => {
                if matches!(
                    answer.verify(identity, self.floor, self.floor),
                    Ok(VerifiedMap::Gone(_))
                ) {
                    self.removed = true;
                    return;
                }
                self.report.cache_error = Some(match error {
                    MapError::Ahead => "The stored Mesh map is ahead of this clock",
                    _ => "The stored Mesh map has expired",
                });
                self.pending = Some(answer);
            }
            Err(_) => self.report.cache_error = Some("Invalid stored Mesh map"),
        }
    }

    fn cursor(&self) -> Option<(String, u64)> {
        let until = self
            .report
            .expires?
            .min(self.taken_at.saturating_add(REFRESH_AFTER.as_secs()));
        Some((self.revision.clone()?, until))
    }

    fn refuse(&mut self, reason: String) {
        if self.report.refused.as_ref() != Some(&reason) {
            eprintln!("Mesh map refused: {reason}");
        }
        self.report.refused = Some(reason);
    }
}

pub(super) struct Session<'a> {
    state: &'a StateDir,
    pub client: Client,
    credentials: DeviceCredentials,
    identity: MapIdentity,
    key: Wireguard,
}

impl Session<'_> {
    pub fn bearer(&self) -> Result<String, PanelError> {
        let current = DeviceCredentials::load(self.state)?;
        if !current.same_identity(&self.credentials)
            || Wireguard::load(self.state)?.public_key() != self.identity.public_key
        {
            return Err(PanelError::Changed);
        }
        Ok(current.bearer)
    }

    async fn ready(&self, at: Instant, rejected: Option<&str>) -> Result<String, PanelError> {
        // During a 401 backoff, check the local file every second. A join
        // with the same identity can supply a fresh bearer immediately.
        if let Some(old) = rejected {
            while Instant::now() < at {
                let bearer = self.bearer()?;
                if old != bearer {
                    return Ok(bearer);
                }
                sleep_until(at.min(Instant::now() + GAP)).await;
            }
        } else {
            sleep_until(at).await;
        }
        self.bearer()
    }
}

pub(super) async fn run(
    runtime: &mut Runtime,
    state: &StateDir,
    client: Client,
    credentials: DeviceCredentials,
    outbox: mpsc::Receiver<Call>,
    usage: &mut Usage,
    stop: impl Future<Output = ()>,
) -> Result<()> {
    let key = Wireguard::load(state)?;
    let identity = credentials.identity(&key)?;
    let session = Session {
        state,
        client,
        credentials,
        identity,
        key,
    };
    let devices = runtime.handle.subscribe();
    tokio::select! {
        result = maps(runtime, &session, stop) => result,
        never = calls::run(&session, outbox, devices.clone()) => match never {},
        never = usage.run(&session, devices) => match never {},
    }
}

async fn maps(runtime: &mut Runtime, session: &Session<'_>, stop: impl Future<Output = ()>) -> Result<()> {
    let state = session.state;
    let mut requests = runtime.status.mesh_requests();
    let mut maps = Maps::default();
    maps.load(state, &session.identity, runtime, &session.key).await;

    let mut retry = Instant::now();
    let mut rejected: Option<String> = None;
    let mut failures = 0_u32;
    let mut tick = tokio::time::interval(GAP);
    tick.set_missed_tick_behavior(MissedTickBehavior::Skip);
    let mut next_check = Instant::now() + Duration::from_secs(5);
    tokio::pin!(stop);
    loop {
        // A slow request or a backoff must not hold up tunnel recovery or
        // reporting. Start the request only after selecting the latest cursor.
        let previous = rejected.take();
        let at = retry;
        let cursor = maps.cursor();
        let request = async {
            let bearer = session.ready(at, previous.as_deref()).await?;
            let start = Instant::now();
            let after = cursor
                .as_ref()
                .filter(|(_, until)| now() < *until)
                .map(|(rev, _)| rev.as_str());
            let result = session.client.device_map(&bearer, after, VERSION).await;
            Ok::<_, PanelError>((start, bearer, result))
        };
        tokio::pin!(request);
        let (start, bearer, result) = loop {
            tokio::select! {
                _ = &mut stop => return Ok(()),
                _ = tick.tick() => {
                    if Instant::now() >= next_check {
                        maps.try_stored(&session.identity, runtime, &session.key).await;
                        next_check = Instant::now() + Duration::from_secs(5);
                    }
                    runtime.tend(&session.key).await;
                }
                _ = requests.changed() => {
                    maps.report.publish(runtime, &session.client).await;
                }
                ended = runtime.io.join_next(), if !runtime.io.is_empty() => {
                    if let Some(Ok(Err(cause))) = ended {
                        eprintln!("Mesh: {cause:#}");
                    }
                    runtime.stop().await;
                    runtime.failed("Mesh packet processing stopped");
                }
                response = &mut request => break response?,
            }
        };
        retry = start + GAP;
        // A previous signed removal permits just one request at startup.
        if maps.removed && !matches!(&result, Ok(Some(_))) {
            return Err(PanelError::DeviceRemoved.into());
        }
        let answer = match result {
            Ok(answer) => {
                failures = 0;
                maps.report.last_ok = Some(now());
                maps.report.error = None;
                maps.report.unknown = false;
                let Some(answer) = answer else {
                    maps.report.refused = None;
                    continue;
                };
                answer
            }
            Err(PanelError::Protocol(error)) => {
                maps.refuse(error.to_string());
                retry = Instant::now() + REFUSED;
                continue;
            }
            Err(error) => {
                maps.report.unknown = error.status() == Some(401);
                if maps.report.unknown {
                    rejected = Some(bearer);
                }
                let text = error.to_string();
                if maps.report.error.as_ref() != Some(&text) {
                    eprintln!("Cannot obtain a Mesh map: {text}");
                }
                maps.report.error = Some(text);
                failures = failures.saturating_add(1);
                retry = Instant::now() + error.retry_delay(failures);
                continue;
            }
        };
        let (verified, omitted) = match answer.verify_with_omissions(&session.identity, now(), maps.floor) {
            Ok(verified) => verified,
            Err(_) if maps.removed => return Err(PanelError::DeviceRemoved.into()),
            Err(error) => {
                maps.refuse(error.to_string());
                retry = Instant::now() + REFUSED;
                continue;
            }
        };
        // Re-check identity and disk freshness under the same lock used by
        // join. Storage failures must not prevent a live revocation.
        let save_error = match session.credentials.save_map(state, &answer) {
            Ok(()) => None,
            Err(PanelError::State(_)) => {
                session.bearer()?;
                Some("Cannot save the new Mesh map")
            }
            Err(PanelError::Protocol(error)) => {
                maps.refuse(error.to_string());
                retry = Instant::now() + REFUSED;
                continue;
            }
            Err(error) => return Err(error.into()),
        };
        maps.floor = verified.issued_at();
        maps.pending = None;
        match verified {
            VerifiedMap::Gone(_) => return Err(PanelError::DeviceRemoved.into()),
            VerifiedMap::Active(map) => {
                maps.report.accepted("panel", &map, omitted);
                maps.report.cache_error = save_error;
                maps.removed = false;
                maps.taken_at = now();
                maps.revision = Some(answer.revision);
                runtime.apply(&session.key, map).await;
            }
        }
    }
}
