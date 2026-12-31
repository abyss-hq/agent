//! One download at a time limits peak memory. A change to device access
//! replaces the active table without waiting for a download or losing a
//! source's retry deadline. Only validated copies replace a good list.
mod fetch;

use abyss_core::{StateDir, now};
use abyss_panel::Credentials;
use abyss_protocol::{ReportBlockList, SiteRule};
use abyss_proxy::{Access, Accounts, DomainList, Site};
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    net::IpAddr,
    sync::{Arc, Mutex},
    time::{Duration, UNIX_EPOCH},
};
use tokio::{
    task::JoinSet,
    time::{sleep, timeout},
};

const MAX: usize = DomainList::MAX_BYTES;
const BACKOFF: [u64; 5] = [60, 300, 1800, 7200, 21600];

#[derive(Default, Clone, Serialize, Deserialize)]
#[serde(default)]
struct Version {
    #[serde(skip_serializing_if = "String::is_empty")]
    etag: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    last_modified: String,
}

struct Storage {
    root: StateDir,
    dir: StateDir,
    identity: Option<Credentials>,
}

impl Storage {
    fn guard(&self) -> Result<std::fs::File> {
        let guard = self.root.lock()?;
        match &self.identity {
            Some(c) => ensure!(
                Credentials::load(&self.root)?.same_identity(c),
                "machine identity changed"
            ),
            None => ensure!(self.root.read("credentials.json")?.is_none(), "registered directory"),
        }
        Ok(guard)
    }

    fn sweep(&self, lists: &BTreeMap<String, Loaded>) -> Result<()> {
        for name in self.dir.files()? {
            if name
                .strip_suffix(".txt")
                .is_some_and(|s| s.len() == 32 && s.bytes().all(|b| b.is_ascii_hexdigit()))
                && !lists.values().any(|l| l.file == name)
            {
                self.dir.remove(&name)?;
            }
        }
        Ok(())
    }
}

#[derive(Clone)]
struct Loaded {
    file: String,
    version: Version,
    report: ReportBlockList,
    content: Option<Arc<DomainList>>,
    next: u64,
    failures: usize,
}

impl Loaded {
    fn load(cache: &Storage, url: &str) -> Self {
        let digest = format!("{:x}", Sha256::digest(url));
        let mut item = Self {
            file: format!("{}.txt", &digest[..32]),
            version: Default::default(),
            report: ReportBlockList {
                url: url.into(),
                ..Default::default()
            },
            content: None,
            next: 0,
            failures: 0,
        };
        if let Ok(Some(raw)) = cache.dir.read(&item.file)
            && let Some(split) = raw.iter().position(|b| *b == b'\n')
            && let Ok(version) = serde_json::from_slice(&raw[..split])
            && let Ok(list) = DomainList::parse_update(&raw[split + 1..], 0)
            && let Ok(time) = cache.dir.modified(&item.file)
        {
            item.version = version;
            item.put(
                time.duration_since(UNIX_EPOCH).unwrap_or_default().as_secs().min(now()),
                list,
            );
        }
        item
    }

    fn put(&mut self, stamp: u64, list: DomainList) {
        self.report.names = list.len() as u64;
        self.report.loaded = stamp;
        self.report.problem.clear();
        self.content = Some(Arc::new(list));
        self.failures = 0;
        self.next = stamp + 86400;
    }

    async fn refresh(&mut self, cache: &Storage, own: &[IpAddr]) -> Result<(), &'static str> {
        let response = timeout(
            Duration::from_secs(120),
            fetch::download(&self.report.url, own, &self.version),
        )
        .await
        .map_err(|_| "unreachable")??;
        let (version, raw) = match response {
            Some(data) => data,
            None => {
                // A 304 only renews an existing, validated copy. If it vanished
                // during the request, force an unconditional fetch next time.
                let Some(raw) = cache.dir.read(&self.file).ok().flatten() else {
                    self.version = Version::default();
                    return Err("unreachable");
                };
                let split = raw.iter().position(|b| *b == b'\n').ok_or("refused")?;
                (self.version.clone(), raw[split + 1..].to_vec())
            }
        };
        let list = DomainList::parse_update(&raw, self.report.names)?;
        let mut data = serde_json::to_vec(&version).map_err(|_| "refused")?;
        data.push(b'\n');
        data.extend_from_slice(&raw);
        let _lock = cache.guard().map_err(|_| "unreachable")?;
        cache.dir.write(&self.file, &data).map_err(|_| "unreachable")?;
        self.version = version;
        self.put(now(), list);
        Ok(())
    }
}

#[derive(Default)]
struct Policy {
    access: Access,
    rules: Vec<SiteRule>,
    lists: BTreeMap<String, Loaded>,
}

impl Policy {
    fn apply(&self, accounts: &Accounts) -> Result<()> {
        let mut access = self.access.clone();
        access.egress.sites = self
            .rules
            .iter()
            .map(|rule| Site {
                names: rule.names.iter().map(|s| s.to_ascii_lowercase()).collect(),
                exact: rule.exact.iter().map(|s| s.to_ascii_lowercase()).collect(),
                refuse: rule.to == "refuse",
                devices: rule.devices.as_ref().map(|ids| ids.iter().cloned().collect()),
                lists: rule
                    .lists
                    .iter()
                    .filter_map(|url| self.lists[url].content.clone())
                    .collect(),
            })
            .collect();
        accounts.replace(access)
    }
}

#[derive(Default)]
pub struct Lists {
    active: Arc<Mutex<Policy>>,
    worker: JoinSet<()>,
}

impl Lists {
    pub fn report(&self) -> Vec<ReportBlockList> {
        self.active
            .lock()
            .unwrap()
            .lists
            .values()
            .map(|l| l.report.clone())
            .collect()
    }

    pub async fn stop(&mut self) {
        self.worker.shutdown().await;
        *self.active.lock().unwrap() = Policy::default();
    }

    pub async fn install(
        &mut self,
        state: StateDir,
        identity: Option<Credentials>,
        accounts: Accounts,
        access: Access,
        rules: Vec<SiteRule>,
    ) -> Result<()> {
        let wanted: BTreeSet<_> = rules.iter().flat_map(|r| r.lists.iter().cloned()).collect();
        {
            let mut policy = self.active.lock().unwrap();
            if !self.worker.is_empty()
                && wanted.iter().eq(policy.lists.keys())
                && policy.access.egress.own == access.egress.own
            {
                policy.access = access;
                policy.rules = rules;
                return policy.apply(&accounts);
            }
        }
        self.worker.shutdown().await;
        let cache = Storage {
            dir: state.subdir("lists")?,
            root: state,
            identity,
        };
        {
            let _guard = cache.guard()?;
            let mut policy = self.active.lock().unwrap();
            policy.lists.retain(|url, _| wanted.contains(url));
            for url in wanted {
                policy
                    .lists
                    .entry(url)
                    .or_insert_with_key(|url| Loaded::load(&cache, url));
            }
            policy.rules = rules;
            policy.access = access;
            policy.apply(&accounts)?;
            cache.sweep(&policy.lists)?;
            if policy.lists.is_empty() {
                return Ok(());
            }
        }
        let active = self.active.clone();
        self.worker.spawn(async move {
            loop {
                let (mut item, own) = {
                    let policy = active.lock().unwrap();
                    let Some(next) = policy.lists.values().min_by_key(|l| l.next) else {
                        return;
                    };
                    (next.clone(), policy.access.egress.own.clone())
                };
                sleep(Duration::from_secs(item.next.saturating_sub(now()))).await;
                if let Err(problem) = item.refresh(&cache, &own).await {
                    item.next = now() + BACKOFF[item.failures.min(BACKOFF.len() - 1)];
                    item.failures += 1;
                    item.report.problem = problem.into();
                }
                let mut policy = active.lock().unwrap();
                policy.lists.insert(item.report.url.clone(), item);
                if policy.apply(&accounts).is_err() {
                    return;
                }
            }
        });
        Ok(())
    }
}
