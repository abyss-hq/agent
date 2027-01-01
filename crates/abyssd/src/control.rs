//! Control loop for a machine. The runtime owns sockets and counters. This
//! layer owns identity, validated snapshots, sequencing and HTTP retries.
mod events;
mod host;
use events::Events;
use serde_json::json;

use std::{
    collections::VecDeque,
    future::{Future, pending},
    sync::{Arc, OnceLock},
    time::Duration,
};

use crate::{
    VERSION,
    functions::{Local, Permissions},
};
use abyss_core::{StateDir, now};
use abyss_panel::{Client, Credentials, Error};
use abyss_protocol::{Report, ReportHost, ReportMonitor, Snapshot, Traffic};
use tokio::time::{Instant, sleep, sleep_until, timeout, timeout_at};
use uuid::Uuid;

const SNAPSHOT: &str = "snapshot.json";
const MAX_USERS: usize = 20_000;
const DEFAULT_INTERVAL: Duration = Duration::from_secs(60);
const INITIAL_WAIT: Duration = Duration::from_secs(5);
const DEPARTURE_BUDGET: Duration = Duration::from_secs(5);
const SHUTDOWN_BUDGET: Duration = Duration::from_secs(2);

#[allow(async_fn_in_trait)]
pub trait Runtime {
    /// Replace the current assignment. Stop serving stale access on error.
    async fn apply(&mut self, snapshot: &Snapshot) -> anyhow::Result<()>;

    fn status(&self) -> Option<crate::cli::RuntimeStatus> {
        None
    }

    /// Sample live counters for the local socket without freezing a report.
    fn refresh_status(&mut self) {}

    /// True when ACLs and identity are active even if some ports failed to bind.
    fn reportable(&self) -> bool {
        false
    }

    /// Advertise newly issued certificates, readiness and changed lists
    /// before the next periodic traffic report.
    fn health_changed(&self) -> bool {
        false
    }

    /// Renew certificates and other leased resources. A transient failure
    /// must not take a working listener out of service.
    async fn maintain(&mut self) -> anyhow::Result<()> {
        Ok(())
    }

    /// Stop accepting and forwarding while keeping the last counters available.
    /// This must also work after a partially failed apply.
    async fn quiesce(&mut self) {}

    /// How busy the machine is since the last answer, if that is to be said.
    fn monitor(&mut self) -> Option<ReportMonitor> {
        None
    }

    /// Return current health and drain traffic deltas once. Retries never call
    /// this method to rebuild a previously transmitted report.
    fn collect(&mut self) -> Report;
}

fn node_id(snapshot: Option<&Snapshot>) -> Option<&str> {
    snapshot?.node.as_ref().map(|node| node.id.as_str())
}

struct Session<'a> {
    client: Client,
    state: &'a StateDir,
    initial: Credentials,
    events: Events,
}

impl Session<'_> {
    // A join may rotate the bearer while the daemon runs. Traffic reports and
    // cached config must never cross into a different machine or panel.
    fn auth(&self) -> Result<Credentials, Error> {
        let current = Credentials::load(self.state)?;
        if !current.same_identity(&self.initial) || self.client.url() != current.url {
            return Err(Error::Changed);
        }
        Ok(current)
    }

    fn cached(&self) -> Result<Option<Snapshot>, Error> {
        let _guard = self.state.lock()?;
        self.auth()?;
        let bytes = match self.state.read(SNAPSHOT) {
            Ok(Some(bytes)) => bytes,
            Ok(None) => return Ok(None),
            Err(_) => {
                self.events.log("warn", "cached snapshot unreadable");
                return Ok(None);
            }
        };
        match Snapshot::from_panel(&bytes) {
            Ok(snapshot) => Ok(Some(snapshot)),
            Err(_) => {
                self.events.log("warn", "cached snapshot rejected");
                Ok(None)
            }
        }
    }

    fn persist(&self, snapshot: &Snapshot) -> Result<(), Error> {
        let bytes = snapshot.encode()?;
        let _guard = self.state.lock()?;
        self.auth()?;
        if self.state.write(SNAPSHOT, &bytes).is_err() {
            // A failed cache write must not delay a revocation from the panel.
            // Discard the previous snapshot so a restart cannot undo the change.
            let message = if self.state.remove(SNAPSHOT).is_err() {
                "snapshot not cached and the previous cache could not be removed"
            } else {
                "snapshot not cached"
            };
            self.events.log("error", message);
        }
        Ok(())
    }

    fn check_deletion(&self, auth: &Credentials, error: &Error) -> Result<(), Error> {
        if matches!(error, Error::Deleted) {
            auth.forget(self.state)?;
            return Err(Error::Deleted);
        }
        Ok(())
    }

    async fn retry(&self, auth: &Credentials, error: &Error, attempts: u32) -> Result<(), Error> {
        let until = Instant::now() + error.retry_delay(attempts);
        if error.status() == Some(401) {
            // A new join can fix an invalid bearer during the five-minute
            // backoff. Never reuse a report with another panel or machine.
            while Instant::now() < until && self.auth()?.bearer == auth.bearer {
                sleep_until(until.min(Instant::now() + Duration::from_secs(1))).await;
            }
        } else {
            sleep_until(until).await;
        }
        Ok(())
    }

    async fn poll(&self, after: Option<String>) -> Result<Snapshot, Error> {
        let mut attempts = 0u32;
        loop {
            let auth = self.auth()?;
            let start = Instant::now();
            match self.client.config(&auth.bearer, after.as_deref()).await {
                Ok(Some(snap)) if Some(snap.revision.as_str()) != after.as_deref() => {
                    self.events.config_ok();
                    return Ok(snap);
                }
                Ok(_) => {
                    self.events.config_ok();
                    attempts = 0;
                    if start.elapsed() < INITIAL_WAIT {
                        sleep(Duration::from_secs(1)).await;
                    }
                }
                Err(err) => {
                    attempts = attempts.saturating_add(1);
                    self.check_deletion(&auth, &err)?;
                    self.events.config_failed(err.status());
                    self.retry(&auth, &err, attempts).await?;
                }
            }
        }
    }

    async fn deliver(&self, next: Option<Arc<Flight>>, departed: bool) -> Result<bool, Error> {
        let Some(flight) = next else {
            return pending().await;
        };
        let mut attempts = 0u32;
        let deadline = departed.then(|| Instant::now() + DEPARTURE_BUDGET);
        loop {
            let auth = self.auth()?;
            let report = flight.stripped.get().unwrap_or(&flight.body);
            let delivery = self.client.report(&auth.bearer, report);
            let result = if let Some(until) = deadline {
                match timeout_at(until, delivery).await {
                    Ok(result) => result,
                    Err(_) => Err(Error::Transport),
                }
            } else {
                delivery.await
            };
            let Err(err) = result else {
                self.events
                    .settle(true, flight.stripped.get().is_some(), flight.written);
                self.events.report_accepted(report.seq);
                return Ok(attempts > u32::from(flight.stripped.get().is_some()));
            };
            attempts = attempts.saturating_add(1);
            self.check_deletion(&auth, &err)?;
            if departed && attempts == 1 && err.status() == Some(401) && self.auth()?.bearer != auth.bearer {
                // A final report has no backoff, but can still use the new bearer.
                continue;
            }
            if matches!(err, Error::Protocol(_)) {
                return Err(err);
            }
            let refused = matches!(err.status(), Some(400 | 413 | 422));
            if refused && !report.logs.is_empty() {
                flight.stripped.get_or_init(|| {
                    let mut without = report.clone();
                    without.logs.clear();
                    without
                });
                self.events.log("warn", "report refused, retrying without logs");
                continue;
            }
            if departed || refused {
                self.events
                    .settle(false, flight.stripped.get().is_some(), flight.written);
                self.events.report_dropped(report.seq, err.status());
                return Ok(false);
            }
            self.events.failed(err.status());
            self.retry(&auth, &err, attempts).await?;
        }
    }
}

/// What a report is made for. A move settles only what the old node still
/// owes. The end of the process is said even when there is nothing to count.
#[derive(Clone, Copy, PartialEq)]
enum Occasion {
    Interval,
    Move,
    Stop,
}

// A move or shutdown may cancel a retry. Keep the accepted representation
// with the sequence number so cancellation cannot bring stripped logs back.
struct Flight {
    body: Report,
    stripped: OnceLock<Report>,
    written: usize,
}

struct Outbox {
    allowed: Permissions,
    boot_id: String,
    host: Option<ReportHost>,
    seq: u64,
    // All earlier reports have one final attempt even if the machine
    // returns to the same node while the queue is being drained.
    departed_before: u64,
    from: u64,
    queue: VecDeque<Arc<Flight>>,
}

impl Outbox {
    fn new(allowed: Permissions) -> Self {
        Self {
            allowed,
            boot_id: Uuid::new_v4().to_string(),
            host: host::read(),
            seq: 1,
            departed_before: 1,
            from: now(),
            queue: VecDeque::new(),
        }
    }

    /// Mark every frozen report as departed. Only a newly marked head
    /// needs its normal retry loop replaced by one bounded attempt.
    fn leave(&mut self) -> bool {
        let fresh = self.queue.front().is_some_and(|r| r.body.seq >= self.departed_before);
        self.departed_before = self.seq;
        fresh
    }

    fn collect(
        &mut self,
        runtime: &mut impl Runtime,
        snapshot: Option<&Snapshot>,
        occasion: Occasion,
        events: &Events,
    ) {
        let mut report = runtime.collect();
        report.node_id = node_id(snapshot).map(str::to_owned);
        report.generation = snapshot.map_or(0, |s| s.generation);
        if report.node_id.is_none() {
            // An unassigned installation still advertises capabilities.
            report = Report::default();
        }
        if occasion == Occasion::Move && report.users.is_empty() && report.traffic == Traffic::default() {
            return;
        }
        report.v = 1;
        report.host.clone_from(&self.host);
        report.version = VERSION.into();
        report.boot_id = self.boot_id.clone();
        report.roles = Some(self.allowed.roles());
        report.local_controls = true;
        report.by_role.get_or_insert_default();
        report.inbounds.get_or_insert_default();
        report.from = self.from;
        report.to = now().max(self.from);
        self.from = report.to;
        let mut written = 0;
        if occasion != Occasion::Move {
            (report.logs, written) = events.take();
            report.monitor = runtime.monitor();
        }
        let mut parts = batches(report);
        if let Some(last) = parts.last_mut() {
            last.stopping = occasion == Occasion::Stop;
        }
        for mut part in parts {
            part.seq = self.seq;
            self.seq += 1;
            self.queue.push_back(Arc::new(Flight {
                body: part,
                stripped: OnceLock::new(),
                written,
            }));
            written = 0;
        }
    }
}

// An exit's traffic is the sum of its user deltas. Other roles' bytes must
// appear only in the first part. Keep the same accounting interval throughout.
fn batches(mut report: Report) -> Vec<Report> {
    if report.users.len() <= MAX_USERS {
        return vec![report];
    }
    let mut users = std::mem::take(&mut report.users).into_iter();
    let mut parts = Vec::new();
    while users.len() > 0 {
        let mut part = report.clone();
        part.users = users.by_ref().take(MAX_USERS).collect();
        let roles = part.by_role.get_or_insert_default();
        let exit = roles.exit_node.get_or_insert_default();
        exit.traffic = Traffic::default();
        for user in &part.users {
            exit.traffic.up += user.up;
            exit.traffic.down += user.down;
        }
        part.traffic = exit.traffic;
        for role in [&mut roles.forwarder, &mut roles.relay].into_iter().flatten() {
            if !parts.is_empty() {
                role.traffic = Traffic::default();
            }
            part.traffic += role.traffic;
        }
        report.logs.clear();
        report.monitor = None;
        parts.push(part);
    }
    parts
}

async fn apply(
    runtime: &mut impl Runtime,
    snapshot: &Snapshot,
    failures: &mut u32,
    events: &Events,
    source: &str,
) -> Option<Instant> {
    if runtime.apply(snapshot).await.is_ok() {
        events.applied(source);
        *failures = 0;
        return None;
    }
    if runtime.reportable() {
        events.applied(source);
    }
    events.log("error", "cannot start all configured listeners");
    *failures = failures.saturating_add(1);
    Some(Instant::now() + Duration::from_secs((1u64 << (*failures - 1).min(6)).min(60)))
}

/// The first network poll always requests a fresh snapshot. Polls, report
/// retries and shutdown are independent. Dropping this future cancels all I/O.
pub async fn run(
    panel: Client,
    state: &StateDir,
    credentials: Credentials,
    runtime: &mut impl Runtime,
    stop: impl Future<Output = ()>,
) -> anyhow::Result<()> {
    let local = Local::network(state, &credentials);
    run_with(panel, state, credentials, runtime, &local, stop).await
}

pub(crate) async fn run_with(
    panel: Client,
    state: &StateDir,
    credentials: Credentials,
    runtime: &mut impl Runtime,
    local: &Local,
    stop: impl Future<Output = ()>,
) -> anyhow::Result<()> {
    let session = Session {
        client: panel,
        state,
        initial: credentials,
        events: Events::new(runtime.status().unwrap_or_default()),
    };
    let mut out = Outbox::new(local.permissions());
    let events = &session.events;
    let mut requests = events.status.node_requests();
    const NEVER: &str = "0001-01-01T00:00:00Z";
    events.status.set_info(json!({
        "boot_id":out.boot_id,"machine_id":session.initial.machine_id,
        "report_seq":1,"report_in_flight":false,"reports_accepted":0,"reports_dropped":0,
        "last_config_ok":NEVER,"last_report_ok":NEVER,"applied_at":NEVER,
        "idle":false,"generation":0,"listening":false,"pending_users":0,
        "users":0,"online":0,"connections":0,"up":0,"down":0,
    }));
    events.started(&session.initial);
    let mut current = session.cached()?;
    if let Some(cached) = &mut current {
        out.allowed.restrict(cached);
        events.status.set_network_device(&cached.mesh_device);
        session.persist(cached)?;
    }
    let mut changes = tokio::time::interval(Duration::from_secs(1));
    changes.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut source = "cache";
    let mut attempts = 0;
    let mut retry = match &current {
        Some(snap) => apply(runtime, snap, &mut attempts, events, source).await,
        None => None,
    };
    let mut poll = Box::pin(session.poll(None));
    let mut send = Box::pin(session.deliver(None, false));
    let mut busy = false;
    let mut collect_due = false;
    let mut due = Instant::now() + INITIAL_WAIT;
    let mut maintain = Instant::now() + Duration::from_secs(2);
    tokio::pin!(stop);
    loop {
        if !busy && collect_due && out.queue.is_empty() && (retry.is_none() || runtime.reportable()) {
            out.collect(runtime, current.as_ref(), Occasion::Interval, events);
            collect_due = false;
        }
        if !busy && let Some(first) = out.queue.front() {
            let left = first.body.seq < out.departed_before;
            send.set(session.deliver(Some(first.clone()), left));
            events
                .status
                .set_info(json!({"report_seq":first.body.seq,"report_in_flight":true}));
            busy = true;
        }
        tokio::select! {
            _ = &mut stop => break,
            _ = requests.serve(|| runtime.refresh_status()) => {}
            result = &mut send, if busy => {
                let retried=result?;
                out.queue.pop_front();
                events.status.set_info(json!({"report_seq":out.seq,"report_in_flight":false}));
                busy=false;
                if retried { collect_due=true; }
            }
            _ = changes.tick() => {
                let allowed=local.permissions();
                if allowed!=out.allowed {
                    out.allowed=allowed;
                    // Drop revoked functions without waiting for the panel.
                    // A newly allowed function needs a fresh assignment.
                    let roles = allowed.roles();
                    if let Some(previous) = &mut current
                        && previous.node.as_ref().is_some_and(|node| node.roles().iter().any(|role| !roles.contains(role)))
                    {
                        runtime.quiesce().await;
                        out.collect(runtime, Some(previous), Occasion::Move, events);
                        if out.leave() && busy {
                            send.set(session.deliver(None, false));
                            busy = false;
                        }
                        allowed.restrict(previous);
                        session.persist(previous)?;
                        attempts = 0;
                        retry = apply(runtime, previous, &mut attempts, events, source).await;
                    }
                    collect_due=true;
                    poll.set(session.poll(None));
                }
            }
            result = &mut poll => {
                let mut next=result?;
                // Read once more at the trust boundary, even if a poll
                // finishes just before the local change notification.
                local.permissions().restrict(&mut next);
                events.status.set_network_device(&next.mesh_device);
                let moved=node_id(current.as_ref())!=node_id(Some(&next));
                let changed=current.as_ref()!=Some(&next);
                if moved {
                    if node_id(current.as_ref()).is_some() {
                        runtime.quiesce().await;
                        out.collect(runtime,current.as_ref(),Occasion::Move,events);
                    }
                    if out.leave() && busy {
                        send.set(session.deliver(None,false));
                        busy=false;
                    }
                }
                poll.set(session.poll(Some(next.revision.clone())));
                source="controller";
                if changed || retry.is_some() {
                    session.persist(&next)?;
                    attempts=0;
                    retry=apply(runtime,&next,&mut attempts,events,source).await;
                    current=Some(next);
                } else {
                    events.status.set_info(json!({"source":source}));
                }
                due=Instant::now();
            }
            _ = sleep_until(retry.unwrap_or(due)), if retry.is_some() => {
                if let Some(snap)=&current {
                    retry=apply(runtime,snap,&mut attempts,events,source).await;
                    due=Instant::now();
                }
            }
            _ = sleep_until(maintain) => {
                if current.is_some() && (retry.is_none() || runtime.reportable())
                    && runtime.maintain().await.is_err() && retry.is_none() {
                    events.log("warn","listener maintenance failed");
                    if runtime.reportable() {
                        retry=Some(Instant::now());
                    }
                }
                if runtime.reportable() && runtime.health_changed() {
                    collect_due=true;
                }
                maintain=Instant::now()+Duration::from_secs(2);
            }
            _ = sleep_until(due), if retry.is_none() || runtime.reportable() => {
                if current.is_some() && runtime.maintain().await.is_err() {
                    events.log("warn","periodic maintenance failed");
                }
                collect_due=true;
                due = Instant::now()
                    + current.as_ref().map_or(DEFAULT_INTERVAL, |s| Duration::from_secs(s.report_interval_sec));
            }
        }
    }
    drop(poll);
    events.log("info", "shutting down");
    // A departure gets exactly one last attempt, including when shutdown
    // races that attempt. An ordinary delivery can still be in backoff.
    let finishing = busy && out.queue.front().is_some_and(|r| r.body.seq < out.departed_before);
    if !finishing {
        send.set(session.deliver(None, false));
    }
    runtime.quiesce().await;
    out.collect(runtime, current.as_ref(), Occasion::Stop, events);
    let flush = async {
        if finishing {
            send.await?;
            out.queue.pop_front();
        }
        while let Some(report) = out.queue.pop_front() {
            session.deliver(Some(report), true).await?;
        }
        Ok::<_, Error>(())
    };
    match timeout(SHUTDOWN_BUDGET, flush).await {
        Ok(result) => result?,
        Err(_) => events.log("error", "final usage report timed out"),
    }
    Ok(())
}
