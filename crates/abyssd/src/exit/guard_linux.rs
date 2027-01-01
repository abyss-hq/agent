//! The kill switch on Linux. Policy routes steer the traffic of this
//! computer into a TUN. An independent output filter also covers sockets
//! bound to a network card, routes added later and connections opened
//! before the switch. Neither has an exception for the local network.
//!
//! Everything installed here outlives the daemon, except for the TUN. The
//! rules without it block the internet until `close` or `recover`.
use super::{Interface, tool::run};
use abyss_core::StateDir;
use anyhow::{Context, Result, bail, ensure};
use crabtables::{
    AsyncMonitor, AsyncSocket, Chain, Family as Net, Rule,
    lang::{compile::compile, parse::parse},
    monitor::Event,
    udata,
};
use serde_json::{Value, json};
use std::{fs, sync::Arc, time::Duration};
use tokio::{sync::Notify, time::sleep};
use tokio_util::task::AbortOnDropHandle;
use tun_rs::{AsyncDevice, DeviceBuilder};

const TUN: &str = "abyss-exit";
const NFT: &str = "abyss_exit";
const TABLE: &str = "51788";
/// Marks our own policy rules and routes, so that others are left alone.
const PROTOCOL: &str = "171";
/// Every version removes its own rules up to the last one, which therefore
/// stays the same.
const FIRST: u64 = 88;
const LAST: u64 = 94;

pub struct Guard {
    uid: u32,
    dns: u16,
    tun: Arc<AsyncDevice>,
    index: u32,
    mesh: Option<Interface>,
    installed: Installed,
    changed: Arc<Notify>,
    monitor: Option<AbortOnDropHandle<()>>,
}

/// What the kernel holds. A difference from the state right after the
/// installation means that someone changed it.
#[derive(Default, PartialEq)]
struct Installed {
    filter: Option<(Vec<Chain>, Vec<Rule>)>,
    families: Vec<Family>,
}

impl Installed {
    /// Somebody can also interfere before the first look at a new
    /// installation, which must not become the state to keep.
    fn whole(&self, mesh: Option<&Interface>) -> bool {
        let route = |to: &str, dev: &str| self.families[0].routes.contains(&json!([to, dev]));
        self.filter.is_some()
            && self
                .families
                .iter()
                .all(|family| family.rules.len() as u64 == LAST - FIRST + 1)
            && route("default", TUN)
            && mesh.is_none_or(|(name, _)| route("100.64.0.0/10", name))
    }
}

#[derive(Clone, PartialEq)]
struct Family {
    flag: &'static str,
    rules: Vec<Value>,
    routes: Vec<Value>,
}

/// A kernel without IPv6 has no rules to add. The filter covers both.
fn families() -> impl Iterator<Item = &'static str> {
    let v6 = fs::exists("/proc/net/if_inet6").unwrap_or(true);
    ["-4", "-6"].into_iter().take(if v6 { 2 } else { 1 })
}

fn marker(uid: u32) -> String {
    format!("abyssd exit uid {uid}")
}

/// The interfaces of a running client and the port of its DNS listener.
struct Open {
    tun: u32,
    mesh: Option<u32>,
    dns: u16,
}

/// One transaction replaces the table, with no moment between the old
/// rules and the new ones.
fn ruleset(uid: u32, open: Option<Open>) -> String {
    let mut accept = vec![r#"oifname "lo""#.to_owned()];
    let mut redirect = Vec::new();
    if let Some(Open { tun, mesh, dns }) = open {
        accept.push(format!("oif {tun}"));
        accept.extend(mesh.map(|mesh| format!("oif {mesh}")));
        // Only the agent itself can reach the panel, Mesh peers and exits.
        accept.push(format!("meta skuid {uid}"));
        // A resolver may bind its socket to a card and would bypass the
        // TUN. Hand every query to our listener. Mesh keeps its own.
        let mesh = mesh.map(|mesh| format!("oif != {mesh} ")).unwrap_or_default();
        redirect.extend(
            ["udp", "tcp"].map(|proto| {
                format!(r#"oifname != "lo" {mesh}meta skuid != {uid} {proto} dport 53 redirect to :{dns}"#)
            }),
        );
    }
    // The network card needs an address before anything else can work.
    accept.extend(
        [
            "meta nfproto ipv4 udp sport 68 udp dport 67",
            "meta nfproto ipv6 udp sport 546 udp dport 547",
            "icmpv6 type { nd-router-solicit, nd-neighbor-solicit, nd-neighbor-advert }",
        ]
        .map(String::from),
    );
    let comment = format!("comment \"{}\"", marker(uid));
    let mut out = format!(
        "table inet {NFT}\ndelete table inet {NFT}\ntable inet {NFT} {{\n\
         chain output {{\ntype filter hook output priority 0; policy drop;\n"
    );
    for rule in accept {
        out += &format!("{rule} accept {comment}\n");
    }
    out += "}\n";
    if !redirect.is_empty() {
        out += "chain dns {\ntype nat hook output priority -100; policy accept;\n";
        for rule in redirect {
            out += &format!("{rule} {comment}\n");
        }
        out += "}\n";
    }
    out + "}\n"
}

/// Everything in the text takes effect at once, or nothing does.
async fn apply(rules: &str) -> Result<()> {
    let (batch, _) = compile(&parse(rules)?)?;
    AsyncSocket::new()?.commit(&batch).await?;
    Ok(())
}

/// Sharing a name with another program is no permission to flush its rules.
async fn filter(uid: u32) -> Result<Option<(Vec<Chain>, Vec<Rule>)>> {
    let mut nft = AsyncSocket::new()?;
    let (chains, rules) = loop {
        let before = nft.get_gen().await?;
        match nft.get_table(Net::Inet, NFT).await {
            Err(err) if err.is_not_found() => return Ok(None),
            found => found?,
        };
        let mut chains = nft.list_chains(Net::Inet, Some(NFT)).await?;
        chains.retain(|chain| chain.table == NFT);
        let rules = nft.list_rules(Net::Inet, Some(NFT), None).await?;
        // Another program can change the table between these questions.
        if nft.get_gen().await? == before {
            break (chains, rules);
        }
    };
    let marker = marker(uid);
    let comment = |rule: &Rule| udata::get_str(rule.userdata.as_ref()?, udata::UDATA_COMMENT).map(str::to_owned);
    ensure!(
        !rules.is_empty()
            && chains.iter().all(|chain| ["output", "dns"].contains(&&*chain.name))
            && rules.iter().all(|rule| comment(rule).as_ref() == Some(&marker)),
        "The nftables table inet {NFT} belongs to another program"
    );
    Ok(Some((chains, rules)))
}

fn list(text: &str) -> Result<Vec<Value>> {
    if text.trim().is_empty() {
        return Ok(vec![]);
    }
    Ok(serde_json::from_str(text)?)
}

fn ours(entry: &Value) -> bool {
    entry["protocol"] == *PROTOCOL || entry["protocol"] == 171
}

async fn family(flag: &'static str) -> Result<Family> {
    let mut rules = list(&run("ip", &["-j", flag, "rule", "show"], "").await?)?;
    rules.retain(|rule| {
        let priority = rule["priority"].as_u64().unwrap_or(0);
        priority <= LAST && !(priority == 0 && rule["table"] == "local")
    });
    ensure!(
        rules.iter().all(ours),
        "Another program uses policy routing priorities up to {LAST}"
    );
    // An unused table does not exist for some kernels, which is an error.
    let routes = run("ip", &["-j", flag, "route", "show", "table", TABLE], "").await;
    let routes = list(&routes.unwrap_or_default())?;
    ensure!(routes.iter().all(ours), "Another program uses routing table {TABLE}");
    let routes = routes.iter().map(|route| json!([route["dst"], route["dev"]])).collect();
    Ok(Family { flag, rules, routes })
}

async fn current(uid: u32) -> Result<Installed> {
    let mut found = Vec::new();
    for flag in families() {
        found.push(family(flag).await?);
    }
    Ok(Installed {
        filter: filter(uid).await.context("Cannot read the firewall")?,
        families: found,
    })
}

fn unrule(family: &Family) -> String {
    family
        .rules
        .iter()
        .map(|rule| format!("rule del pref {} protocol {PROTOCOL}\n", rule["priority"]))
        .collect()
}

/// Remove the policy first. The filter still blocks what it lets through.
async fn uninstall(uid: u32) -> Result<()> {
    let found = current(uid).await?;
    for family in &found.families {
        run("ip", &[family.flag, "-batch", "-"], &unrule(family)).await?;
        if !family.routes.is_empty() {
            run("ip", &[family.flag, "route", "flush", "table", TABLE], "").await?;
        }
    }
    if found.filter.is_some() {
        apply(&format!("delete table inet {NFT}")).await?;
    }
    Ok(())
}

/// Replies to the agent arrive on a card, while the route back to their
/// source leads into the TUN. The strict check drops such packets.
async fn loose_reverse_path() -> Result<()> {
    let mode = |name: &str| {
        fs::read_to_string(format!("/proc/sys/net/ipv4/conf/{name}/rp_filter"))
            .ok()
            .and_then(|text| text.trim().parse::<u8>().ok())
            .unwrap_or(0)
    };
    let routes = run("ip", &["-j", "-4", "route", "show", "default"], "").await?;
    for route in list(&routes)? {
        if let Some(card) = route["dev"].as_str() {
            ensure!(
                mode(card).max(mode("all")) != 1,
                "Strict reverse path filtering on {card} would drop replies to the agent. \
                 Set net.ipv4.conf.{card}.rp_filter to 2"
            );
        }
    }
    Ok(())
}

/// `systemctl restart nftables` flushes everybody's rules. Learn about it
/// at once. The regular checks cover what this socket misses.
async fn monitor(changed: Arc<Notify>) {
    loop {
        if let Ok(mut kernel) = AsyncMonitor::new() {
            while let Ok(events) = kernel.recv().await {
                if events.iter().any(|e| matches!(e, Event::Del(_) | Event::Overrun)) {
                    changed.notify_one();
                }
            }
        }
        sleep(Duration::from_secs(5)).await;
    }
}

impl Guard {
    /// `keep` says that this computer was already protected. A failure then
    /// leaves the existing block in place.
    pub async fn open(_: &StateDir, uid: u32, dns: u16, keep: bool) -> Result<Self> {
        ensure!(
            uid != 0,
            "Run the agent as its own user with CAP_NET_ADMIN (abyssd unit --device)"
        );
        loose_reverse_path().await?;
        current(uid).await?;
        let tun = DeviceBuilder::new()
            .name(TUN)
            .mtu(super::MTU)
            .ipv4("192.0.2.1", 32, None)
            .enable(true)
            .build_async()
            .context("Cannot create the network interface abyss-exit")?;
        let mut guard = Self {
            uid,
            dns,
            index: tun.if_index()?,
            tun: Arc::new(tun),
            mesh: None,
            installed: Installed::default(),
            monitor: None,
            changed: Arc::default(),
        };
        if let Err(err) = guard.install().await {
            if !keep {
                let _ = uninstall(uid).await;
            }
            return Err(err);
        }
        let watch = monitor(guard.changed.clone());
        guard.monitor = Some(AbortOnDropHandle::new(tokio::spawn(watch)));
        Ok(guard)
    }

    pub fn tun(&self) -> Arc<AsyncDevice> {
        self.tun.clone()
    }

    async fn install(&mut self) -> Result<()> {
        let uid = self.uid;
        for flag in families() {
            let mut script = unrule(&family(flag).await?);
            script += &format!("route replace default dev {TUN} table {TABLE} proto {PROTOCOL}\n");
            if flag == "-6" {
                // The system can disable IPv6 on new interfaces. The rules
                // below then make its traffic unreachable.
                let address = ["-6", "addr", "replace", "fd00:ac::1/128", "dev", TUN];
                if run("ip", &address, "").await.is_err() {
                    script = unrule(&family(flag).await?);
                }
            } else if let Some((name, _)) = &self.mesh {
                script += &format!("route replace 100.64.0.0/10 dev {name} table {TABLE} proto {PROTOCOL}\n");
            }
            let local = format!("protocol {PROTOCOL} iif lo");
            // Without a network the agent itself has no route in the main
            // table. Its connections to the exit must not enter the TUN, from
            // where they would come back to it again and again.
            //
            // A socket bound to a card finds no route in our table. Let its
            // DNS queries reach the filter, which redirects them. In the same
            // way the kernel looks for a router before it accepts a route
            // through it, as when the network comes back. The last rule stays
            // when the TUN disappears, so that no packet falls back to the
            // default route.
            for (at, rule) in [
                format!("{local} uidrange {uid}-{uid} lookup main"),
                format!("{local} uidrange {uid}-{uid} unreachable"),
                format!("{local} lookup {TABLE}"),
                format!("{local} ipproto udp dport 53 lookup main"),
                format!("{local} ipproto tcp dport 53 lookup main"),
                format!("{local} lookup main suppress_prefixlength 0"),
                format!("{local} unreachable"),
            ]
            .iter()
            .enumerate()
            {
                script += &format!("rule add pref {} {rule}\n", FIRST + at as u64);
            }
            run("ip", &[flag, "-batch", "-"], &script)
                .await
                .context("Cannot install the policy routes")?;
        }
        let open = Open {
            tun: self.index,
            mesh: self.mesh.as_ref().map(|mesh| mesh.1),
            dns: self.dns,
        };
        apply(&ruleset(uid, Some(open)))
            .await
            .context("Cannot install the firewall")?;
        self.installed = current(uid).await?;
        Ok(())
    }

    /// The Mesh interface comes and goes with the signed map.
    pub async fn set_mesh(&mut self, mesh: Option<Interface>) -> Result<()> {
        if self.mesh == mesh {
            // The kernel drops our route when the Mesh address changes.
            return self.verify().await;
        }
        self.mesh = mesh;
        self.install().await
    }

    /// Resolves after another program has removed firewall rules.
    pub async fn changed(&self) {
        self.changed.notified().await;
    }

    /// Restore what another program has replaced.
    pub async fn verify(&mut self) -> Result<()> {
        let now = current(self.uid).await?;
        if now == self.installed && now.whole(self.mesh.as_ref()) {
            return Ok(());
        }
        self.install().await
    }

    /// Stop serving, but keep blocking. The kernel removes the TUN.
    pub async fn leave(self) -> Result<()> {
        block(self.uid).await
    }

    pub async fn close(&mut self) -> Result<()> {
        uninstall(self.uid).await
    }
}

async fn block(uid: u32) -> Result<()> {
    filter(uid).await?;
    apply(&ruleset(uid, None)).await
}

/// Block everything before the network starts.
pub async fn protect(_: &StateDir, uid: u32) -> Result<()> {
    ensure!(uid != 0, "The state directory must belong to the agent's own user");
    block(uid).await
}

/// Release a block left by a client that cannot start any more.
pub async fn recover(_: &StateDir, uid: u32) -> Result<()> {
    if fs::exists(format!("/sys/class/net/{TUN}")).unwrap_or(false) {
        bail!("The network interface {TUN} is in use");
    }
    uninstall(uid).await
}
