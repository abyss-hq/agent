//! What a device tells the panel of itself: what it is, and how many bytes it
//! exchanged with each of the others. Never what they were or where they went
//! from there.
use super::{calls::Devices, hardware, now, poll::Session};
use abyss_device::PeerInfo;
use abyss_panel::{Client, Error};
use abyss_protocol::{DeviceReport, DeviceReportHost, DeviceReportPeer};
use std::{
    collections::{BTreeMap, HashMap},
    convert::Infallible,
    mem,
    time::Duration,
};
use tokio::time::{Instant, MissedTickBehavior, interval, timeout};

/// A tunnel that is replaced takes its counters along, so look at them more
/// often than the panel hears of them.
const SAMPLE: Duration = Duration::from_secs(10);
/// A minute of them. The sixth look comes a moment before a whole one is over.
const REPORT: Duration = Duration::from_secs(55);
/// A panel that is older than this agent. It may be updated any time.
const UNSUPPORTED: Duration = Duration::from_secs(600);
/// The agent is about to end, and the panel may be gone.
const LAST: Duration = Duration::from_secs(2);
// Limits of DeviceReport in protocol/v1/device.schema.json.
const MAX_BYTES: u64 = (1 << 53) - 1;
const MAX_PEERS: usize = 999;

pub struct Usage {
    boot_id: String,
    seq: u64,
    from: u64,
    /// None until it was read, which can take a moment.
    host: Option<DeviceReportHost>,
    /// The counters of the running tunnel as they were last seen.
    seen: HashMap<String, (u64, u64)>,
    waiting: BTreeMap<String, DeviceReportPeer>,
    /// A report goes out again as it was until the panel has answered it.
    sent: Option<DeviceReport>,
    /// The panel knows what this device is.
    told: bool,
    /// The panel does not know these reports.
    unsupported: bool,
    /// The owner keeps the traffic to themselves.
    discreet: bool,
}

impl Usage {
    pub fn new(discreet: bool) -> Self {
        Self {
            boot_id: uuid::Uuid::new_v4().to_string(),
            seq: 0,
            from: now(),
            host: None,
            seen: HashMap::new(),
            waiting: BTreeMap::new(),
            sent: None,
            told: false,
            unsupported: false,
            discreet,
        }
    }

    /// Another tunnel counts from zero.
    pub fn restart(&mut self) {
        self.seen.clear();
    }

    pub fn sample(&mut self, peers: &[PeerInfo]) {
        if self.discreet {
            return;
        }
        for peer in peers {
            let now = (peer.traffic.sent as u64, peer.traffic.received as u64);
            let before = self.seen.insert(peer.id.clone(), now).unwrap_or_default();
            // New settings of the mesh replace a peer, and its counters with it.
            let since = |now: u64, before: u64| now.checked_sub(before).unwrap_or(now);
            let (sent, received) = (since(now.0, before.0), since(now.1, before.1));
            if sent == 0 && received == 0 {
                continue;
            }
            let item = self.waiting.entry(peer.id.clone()).or_default();
            item.sent = item.sent.saturating_add(sent).min(MAX_BYTES);
            item.received = item.received.saturating_add(received).min(MAX_BYTES);
            if peer.path == "relay" {
                item.relayed = item.relayed.saturating_add(sent + received).min(MAX_BYTES);
            }
        }
    }

    /// The report that is due. None while there is nothing to say.
    pub fn report(&mut self, host: impl FnOnce() -> DeviceReportHost) -> Option<&DeviceReport> {
        if self.sent.is_none() && (!self.told || !self.waiting.is_empty()) {
            let mut waiting = mem::take(&mut self.waiting);
            if let Some(next) = waiting.keys().nth(MAX_PEERS).cloned() {
                self.waiting = waiting.split_off(&next);
            }
            let to = now().max(self.from);
            self.seq += 1;
            self.sent = Some(DeviceReport {
                v: 1,
                boot_id: self.boot_id.clone(),
                seq: self.seq,
                from: mem::replace(&mut self.from, to),
                to,
                host: self.host.get_or_insert_with(host).clone(),
                peers: waiting
                    .into_iter()
                    .map(|(id, peer)| DeviceReportPeer { id, ..peer })
                    .collect(),
            });
        }
        self.sent.as_ref()
    }

    /// The panel has answered: it took the report, or never will.
    pub fn done(&mut self) {
        self.sent = None;
        self.told = true;
    }

    async fn send(&mut self, client: &Client, bearer: &str) -> Result<(), Error> {
        // macOS starts a program for it. Nothing else may wait for that.
        if self.host.is_none() {
            self.host = tokio::task::spawn_blocking(hardware::read).await.ok();
        }
        let Some(report) = self.report(hardware::read) else {
            return Ok(());
        };
        let result = client.device_report(bearer, report).await;
        self.unsupported = matches!(&result, Err(error) if error.status() == Some(404));
        if result.is_ok() || matches!(&result, Err(error) if error.status() == Some(400)) {
            self.done();
        }
        result
    }

    fn unheard(&self) -> bool {
        !self.waiting.is_empty() || self.sent.as_ref().is_some_and(|report| !report.peers.is_empty())
    }

    /// What was exchanged since the last report, when the agent ends. A device
    /// that exchanged nothing has nothing to add.
    pub async fn last(&mut self, client: &Client, bearer: &str) {
        if self.unsupported {
            return;
        }
        // One that is without its answer goes first, and then the rest.
        let _ = timeout(LAST, async {
            while self.unheard() && self.send(client, bearer).await.is_ok() {}
        })
        .await;
    }

    pub(super) async fn run(&mut self, session: &Session<'_>, mut devices: Devices) -> Infallible {
        let mut failures = 0_u32;
        let mut due = Instant::now();
        let mut tick = interval(SAMPLE);
        tick.set_missed_tick_behavior(MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                changed = devices.changed() => {
                    if changed.is_err() {
                        std::future::pending::<()>().await;
                    }
                    self.restart();
                    continue;
                }
                _ = tick.tick() => {}
            }
            let device = devices.borrow().clone();
            if let Some(device) = device
                && let Ok(details) = device.details().await
            {
                self.sample(&details.peers);
            }
            if Instant::now() < due {
                continue;
            }
            let Ok(bearer) = session.bearer() else { continue };
            due = Instant::now()
                + match self.send(&session.client, &bearer).await {
                    Ok(()) => {
                        failures = 0;
                        REPORT
                    }
                    Err(_) if self.unsupported => UNSUPPORTED,
                    Err(error) => {
                        failures = failures.saturating_add(1);
                        error.retry_delay(failures)
                    }
                };
        }
    }
}
