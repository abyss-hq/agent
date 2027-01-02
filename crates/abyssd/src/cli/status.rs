use super::{
    Registration, Status, User,
    view::{DIM, Mark, Page, clean},
};
use crate::settings::Settings;
use abyss_core::StateDir;
use abyss_panel::DeviceCredentials;
use anyhow::{Context, Result, bail};
use serde_json::Value;
use std::{
    io::{self, Write as _},
    path::Path,
};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};

pub(crate) fn check_removal(settings: &Settings) -> Result<()> {
    if settings.state_dir.is_dir()
        && let Ok(state) = StateDir::open(&settings.state_dir)
    {
        check_device(&state)?;
    }
    Ok(())
}

fn check_device(state: &StateDir) -> Result<()> {
    if DeviceCredentials::load(state).is_ok_and(|c| c.removed(state)) {
        bail!("this computer was removed from the network");
    }
    Ok(())
}

// A newer daemon may include fields that this CLI does not understand.
// Filter the top-level document before printing it, even for --json.
fn status_document(mut doc: Value) -> Result<Value> {
    let fields = doc.as_object_mut().context("Invalid status response")?;
    let device = fields.get("kind").is_some_and(|v| v == "device");
    let mut valid = true;
    fields.retain(|key, value| {
        let name = key.as_str();
        if value.is_null() {
            return matches!(name, "mesh" | "runtime");
        }
        valid &= match name {
            "kind" | "version" | "started_at" => value.is_string(),
            "runtime" => value.is_object(),
            "device_id" | "network_id" | "name" | "address" if device => value.is_string(),
            "notes" | "peers" | "relays" if device => value.is_array(),
            "panel" | "mesh" | "map" | "internet" if device => value.is_object(),
            "server_functions" if device => value.as_array().is_some_and(|roles| {
                roles
                    .iter()
                    .all(|role| matches!(role.as_str(), Some("exit_node" | "relay" | "forwarder" | "edge")))
            }),
            "names" => value.is_object(),
            "exposed" => value.is_array(),
            _ if device => return false,
            "mesh_address" | "mesh_name" => value.is_string(),
            "mesh_peers" | "mesh_relays" => value.is_u64(),
            "boot_id" | "machine_id" | "node_id" | "role" | "status" | "source" | "applied_at" | "listen"
            | "upstream" | "public_key" | "start_error" | "last_config_ok" | "last_config_error" | "last_report_ok"
            | "last_report_error" => value.is_string(),
            "roles" | "edge" => value.is_array(),
            "idle" | "listening" | "report_in_flight" => value.is_boolean(),
            "generation" | "users" | "online" | "connections" | "up" | "down" | "report_seq" | "pending_users"
            | "reports_accepted" | "reports_dropped" => value.is_u64(),
            _ => return false,
        };
        !matches!(name, "public_key" | "upstream" | "role" | "start_error") || value != ""
    });
    anyhow::ensure!(valid, "Invalid status response");
    Ok(doc)
}

pub async fn show(settings: Option<&Settings>, socket: Option<&Path>, users: bool, json: bool) -> Result<()> {
    let response = match socket {
        Some(path) => {
            let client = super::connect(path).await?;
            if users {
                client.users().await
            } else {
                client.status_document().await
            }
            .map_err(Into::into)
        }
        None => Err(anyhow::anyhow!("The status socket is disabled")),
    };
    let data = match response {
        Ok(doc) if users => doc,
        Ok(doc) => status_document(doc)?,
        Err(err) => {
            let Some(settings) = settings else { return Err(err) };
            if !settings.state_dir.exists() && settings.installed {
                return Err(err);
            }
            let Ok(state) = StateDir::open(&settings.state_dir) else {
                return Err(err);
            };
            check_device(&state)?;
            if users || settings.installed {
                return Err(err);
            }
            let offline = Status {
                registration: Registration::read(&state)?,
                runtime: None,
            };
            if !json {
                return offline.page().print();
            }
            serde_json::to_value(&offline)?
        }
    };
    let now = OffsetDateTime::now_utc().unix_timestamp();
    let page = if users {
        let list: Vec<User> = serde_json::from_value(data).context("Invalid list of served devices")?;
        if json {
            writeln!(io::stdout().lock(), "{}", serde_json::to_string_pretty(&list)?)?;
            return Ok(());
        }
        render_users(list, now)
    } else if json {
        writeln!(io::stdout().lock(), "{}", serde_json::to_string_pretty(&data)?)?;
        return Ok(());
    } else if data["kind"] == "device" {
        render_device(&data, now)
    } else if !data["machine_id"].is_null() && data["generation"].is_number() {
        render_node(&data, now)
    } else if let Some(settings) = settings
        && !settings.installed
    {
        let state = StateDir::open(&settings.state_dir)?;
        let registration = Registration::read(&state)?;
        let runtime = serde_json::from_value(data["runtime"].clone()).ok();
        Status { registration, runtime }.page()
    } else {
        render_node(&data, now)
    };
    page.print()
}

/// The text of a field, unless it is missing or empty.
fn given(value: &Value) -> Option<String> {
    value.as_str().filter(|s| !s.is_empty()).map(clean)
}

fn field(value: &Value) -> String {
    given(value).unwrap_or_else(|| "-".into())
}

fn list(value: &Value) -> &[Value] {
    value.as_array().map(Vec::as_slice).unwrap_or_default()
}

fn number(v: &Value) -> u64 {
    v.as_u64().unwrap_or_default()
}

pub(crate) fn span(secs: i64) -> String {
    match secs.max(0) {
        s @ 0..60 => format!("{s} s"),
        s @ 60..3600 => format!("{} min", s / 60),
        s @ 3600..172800 => format!("{} h", s / 3600),
        s => format!("{} days", s / 86400),
    }
}

fn lasted(v: &Value, now: i64) -> Option<String> {
    let start = OffsetDateTime::parse(v.as_str()?, &Rfc3339).ok()?.unix_timestamp();
    (start > 0).then(|| span(now - start))
}

fn age(v: &Value, now: i64) -> String {
    lasted(v, now).map_or_else(|| "never".into(), |time| format!("{time} ago"))
}

fn bytes(n: u64) -> String {
    let mut v = n as f64;
    if n < 1024 {
        return format!("{n} B");
    }
    for unit in ["KiB", "MiB", "GiB", "TiB", "PiB", "EiB"] {
        v /= 1024.;
        if v < 1024. {
            return format!("{v:.1} {unit}");
        }
    }
    format!("{n} B")
}

fn count(n: u64, one: &str) -> String {
    format!("{n} {one}{}", if n == 1 { "" } else { "s" })
}

fn traffic(doc: &Value) -> String {
    format!("↑ {}  ↓ {}", bytes(number(&doc["up"])), bytes(number(&doc["down"])))
}

fn service(name: &str) -> String {
    match name {
        "exit_node" => "Exit node".into(),
        "relay" => "Lighthouse".into(),
        "forwarder" => "Transit node".into(),
        "edge" => "Domains".into(),
        other => clean(other),
    }
}

pub(super) fn functions<'a>(roles: impl Iterator<Item = &'a str>) -> String {
    roles.map(service).collect::<Vec<_>>().join("  ·  ")
}

fn render_users(users: Vec<User>, now: i64) -> Page {
    let online = users.iter().filter(|u| u.connections > 0).count();
    let mut page = Page::new(
        if online > 0 { Mark::Good } else { Mark::Off },
        format_args!("{}, {online} connected", count(users.len() as u64, "device")),
    );
    if users.is_empty() {
        return page;
    }
    page.gap();
    page.line(format_args!(
        "{DIM}  {:<36}  {:>5}  {:>10}  {:>10}  EXPIRES{DIM:#}",
        "ID", "CONNS", "UP", "DOWN"
    ));
    for user in users {
        let expires = match i64::try_from(user.expires_at) {
            Ok(0) | Err(_) => "never".into(),
            Ok(end) if end <= now => format!("passed {} ago", span(now - end)),
            Ok(end) => format!("in {}", span(end - now)),
        };
        page.item(
            if user.connections > 0 { Mark::Good } else { Mark::Off },
            format_args!(
                "{:<36}  {:>5}  {:>10}  {:>10}  {expires}",
                clean(&user.id),
                user.connections,
                bytes(user.up),
                bytes(user.down),
            ),
        );
    }
    page
}

fn render_node(doc: &Value, now: i64) -> Page {
    let mut page = if doc["idle"] == true {
        let mut page = Page::new(Mark::Off, "Joined, no functions yet");
        page.line("An admin switches them on in the panel.");
        page.gap();
        page
    } else if given(&doc["node_id"]).is_none() {
        let mut page = Page::new(Mark::Warn, "Joined, no answer from the controller yet");
        page.line("Nobody is served before the first answer.");
        page.gap();
        page
    } else {
        render_roles(doc)
    };
    if let Some(address) = given(&doc["mesh_address"]) {
        page.row(
            "Mesh",
            format_args!(
                "{address}, {} peers, {} lighthouses",
                number(&doc["mesh_peers"]),
                number(&doc["mesh_relays"])
            ),
        );
    }
    let applied = match (doc["idle"] == true, doc["generation"].as_u64()) {
        (false, Some(n)) if given(&doc["node_id"]).is_some() => format!(", generation {n}"),
        _ => String::new(),
    };
    page.row(
        "Config",
        format_args!("last ok {}{applied}", age(&doc["last_config_ok"], now)),
    );
    if let Some(source) = given(&doc["source"]) {
        page.note(format_args!(
            "applied {}, source {source}",
            age(&doc["applied_at"], now)
        ));
    }
    if let Some(error) = given(&doc["last_config_error"]) {
        page.problem(format_args!("last error: {error}"));
    }
    let mut report = format!("last ok {}", age(&doc["last_report_ok"], now));
    if doc["report_in_flight"] == true {
        report += ", one is on its way";
    }
    page.row("Report", report);
    page.note(format_args!(
        "number {}, {} accepted, {} dropped, {} waiting",
        number(&doc["report_seq"]),
        number(&doc["reports_accepted"]),
        number(&doc["reports_dropped"]),
        count(number(&doc["pending_users"]), "user"),
    ));
    if let Some(error) = given(&doc["last_report_error"]) {
        page.problem(format_args!("last error: {error}"));
    }
    page.row(
        "Agent",
        format_args!("{}, started {}", field(&doc["version"]), age(&doc["started_at"], now)),
    );
    for (label, key) in [("Machine", "machine_id"), ("Node", "node_id"), ("Boot", "boot_id")] {
        if let Some(id) = given(&doc[key]) {
            page.row(label, id);
        }
    }
    page
}

fn render_roles(doc: &Value) -> Page {
    let roles = list(&doc["roles"]);
    let configured = roles.iter().filter_map(|r| r["role"].as_str()).collect::<Vec<_>>();
    let single = doc["role"].as_str().filter(|s| !s.is_empty());
    let title = if configured.is_empty() {
        functions(single.into_iter())
    } else {
        functions(configured.iter().copied())
    };
    let (active, listening) = (doc["status"] == "active", doc["listening"] == true);
    let mut page = Page::new(
        Mark::good(active && listening && given(&doc["start_error"]).is_none()),
        if title.is_empty() { "No functions" } else { &title },
    );
    if !active {
        page.row("Status", field(&doc["status"]));
    }
    page.row(
        "Inbound",
        format_args!(
            "{} {}",
            if listening { "listening on" } else { "not listening on" },
            field(&doc["listen"])
        ),
    );
    if let Some(error) = given(&doc["start_error"]) {
        page.problem(format_args!("start error: {error}"));
    }
    page.row(
        "Users",
        format_args!(
            "{}, {} online, {}",
            number(&doc["users"]),
            number(&doc["online"]),
            count(number(&doc["connections"]), "connection")
        ),
    );
    page.row("Traffic", traffic(doc));
    for (key, label) in [("upstream", "Upstream"), ("public_key", "REALITY key")] {
        if let Some(value) = given(&doc[key]) {
            page.row(label, value);
        }
    }
    for host in list(&doc["edge"]) {
        let until = host["until"]
            .as_i64()
            .filter(|n| *n > 0)
            .and_then(|n| OffsetDateTime::from_unix_timestamp(n).ok())
            .map(|d| format!("certificate until {}", d.date()))
            .unwrap_or_else(|| "no certificate".into());
        page.row("Domain", format_args!("{}, {until}", field(&host["host"])));
        if let Some(problem) = given(&host["problem"]) {
            page.problem(format_args!("last request: {problem}"));
        }
    }
    if roles.len() > 1 {
        page.section("Services");
        for r in roles {
            page.item(
                Mark::Good,
                format_args!(
                    "{:<9}  {}  {}, {} online, {}  {}",
                    service(&field(&r["role"])),
                    field(&r["listen"]),
                    count(number(&r["users"]), "user"),
                    number(&r["online"]),
                    count(number(&r["connections"]), "connection"),
                    traffic(r)
                ),
            );
        }
    }
    page.gap();
    page
}

fn delay(v: &Value) -> String {
    match v.as_f64().unwrap_or_default() {
        ms if ms <= 0. => "-".into(),
        ms if ms < 1. => "<1 ms".into(),
        ms => format!("{} ms", ms.round()),
    }
}

fn render_device(doc: &Value, now: i64) -> Page {
    let name = given(&doc["name"]);
    let ended = doc["map"]["ended"] == true;
    let notes = list(&doc["notes"]);
    let mut page = match &name {
        Some(name) => Page::new(
            Mark::good(!ended && notes.is_empty()),
            format_args!("{name}  {DIM}{}{DIM:#}", field(&doc["address"])),
        ),
        None => Page::new(Mark::Warn, "Joined, no map of the network yet"),
    };
    let services = functions(list(&doc["server_functions"]).iter().filter_map(Value::as_str));
    if !services.is_empty() {
        page.row("Functions", services);
    }
    for note in notes {
        page.item(Mark::Warn, field(note));
    }
    if let Ok(exit) = serde_json::from_value::<crate::exit::Status>(doc["internet"].clone())
        && (exit.selected.is_some() || !exit.exits.is_empty())
    {
        page.row("Internet", super::exit::summary(&exit));
        if let Some(error) = &exit.error {
            page.problem(clean(error));
        }
    }
    if name.is_none() || ended {
        return page;
    }
    let names = &doc["names"];
    if let Some(suffix) = given(&names["suffix"]) {
        page.row("Names", format_args!("*.{suffix}"));
        if let Some(error) = given(&names["error"]) {
            page.problem(error);
        }
    }
    let ports: Vec<_> = list(&doc["exposed"])
        .iter()
        .filter_map(|one| one["port"].as_u64())
        .map(|port| port.to_string())
        .collect();
    if !ports.is_empty() {
        page.row(
            "Exposed",
            format_args!("port {}, see abyss expose list", ports.join(", ")),
        );
    }
    let router = &doc["mesh"]["router"];
    match router["udp"].as_str() {
        Some("open") => page.row(
            "UDP",
            match router["kind"].as_str() {
                _ if router["mapped"] == true => "open, the router opened a port",
                Some("public") => "open, no router in front",
                Some("easy") => "open, the router keeps its port",
                Some("step") => "open, the router counts its ports up",
                Some("random") => "open, the router takes any port",
                _ => "open",
            },
        ),
        Some("closed") => page.row("UDP", "closed here"),
        _ => {}
    }
    page.section("Lighthouses");
    let relays = list(&doc["relays"]);
    let width = relays.iter().map(|r| field(&r["name"]).chars().count()).max();
    for relay in relays {
        let connected = relay["connected"] == true;
        let mut text = if connected { "connected" } else { "not connected" }.to_owned();
        match relay["entrance_index"].as_u64() {
            Some(0) if connected => text += " directly",
            Some(n) if connected => text += &format!(" via entrance #{n}"),
            _ => {}
        }
        if let Some(error) = given(&relay["last_error"]).filter(|_| !connected) {
            text += &format!(": {error}");
        }
        if connected && relay["delay_ms"].as_f64().is_some_and(|m| m > 0.) {
            text += &format!("  {}", delay(&relay["delay_ms"]));
        }
        page.item(
            Mark::good(connected),
            format_args!("{:<1$}  {text}", field(&relay["name"]), width.unwrap_or_default()),
        );
    }
    if relays.is_empty() {
        page.item(Mark::Off, "no Lighthouse in this network yet");
    }
    page.section("Computers");
    let peers = list(&doc["peers"]);
    if peers.is_empty() {
        page.item(Mark::Off, "no other computer that this one reaches");
    }
    let rows: Vec<_> = peers
        .iter()
        .map(|p| {
            let path = match (given(&p["path"]), given(&p["relay"])) {
                (Some(path), Some(relay)) if path == "relay" => format!("Lighthouse {relay}"),
                (Some(path), Some(relay)) => format!("{path} {relay}"),
                (Some(path), None) => path,
                (None, _) => "not reached".into(),
            };
            [field(&p["name"]), field(&p["address"]), path, delay(&p["delay_ms"])]
        })
        .collect();
    let width = |at: usize| rows.iter().map(|r| r[at].chars().count()).max().unwrap_or_default();
    let widths: [usize; 4] = std::array::from_fn(width);
    for (p, [name, address, path, delay]) in peers.iter().zip(&rows) {
        let degraded = p["degraded"] == true;
        let mark = match given(&p["path"]) {
            None => Mark::Off,
            Some(_) => Mark::good(!degraded),
        };
        let since = given(&p["path"])
            .and_then(|_| lasted(&p["since"], now))
            .map_or_else(String::new, |time| format!("for {time}"));
        let text = format!(
            "{name:<0$}  {DIM}{address:<1$}{DIM:#}  {path:<2$}  {delay:>3$}  {DIM}{since}{DIM:#}",
            widths[0], widths[1], widths[2], widths[3]
        );
        page.item(mark, text);
        if !degraded {
            if let Some(reason) = given(&p["reason"]) {
                page.about(reason);
            }
            continue;
        }
        page.about(format_args!("degraded, {}", field(&p["reason"])));
        if let Some(reason) = given(&p["block_reason"]) {
            let until = p["blocked_until"]
                .as_str()
                .and_then(|s| OffsetDateTime::parse(s, &Rfc3339).ok())
                .map_or(0, |d| d.unix_timestamp() - now);
            page.about(format_args!(
                "{} blocked for {} more ({reason})",
                field(&p["blocked_path"]),
                span(until),
            ));
        }
        for (key, label) in [
            ("wg_rx_age_ms", "WG RX increased"),
            ("peer_reported_rx_age_ms", "peer reports receiving"),
        ] {
            if let Some(ms) = p[key].as_i64() {
                let elapsed = if ms < 1000 { format!("{ms} ms") } else { span(ms / 1000) };
                page.about(format_args!("{label} {elapsed} ago"));
            }
        }
    }
    page
}
