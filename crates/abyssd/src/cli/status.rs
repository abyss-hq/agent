use super::{Registration, Status, User, notice};
use crate::settings::Settings;
use abyss_core::StateDir;
use abyss_panel::DeviceCredentials;
use anyhow::{Context, Result, bail};
use clap::builder::styling::AnsiColor;
use serde_json::Value;
use std::{
    fmt::Write as _,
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
            _ if device => return false,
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
    #[cfg(unix)]
    let response = match socket {
        Some(path) => super::endpoint::read(path, users).await,
        None => Err(anyhow::anyhow!("The status socket is disabled")),
    };
    #[cfg(not(unix))]
    let response: Result<Value> = Err(anyhow::anyhow!("The status socket requires Unix"));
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
                return notice("Abyss  /  Status", AnsiColor::Cyan, &offline.lines(), false);
            }
            serde_json::to_value(&offline)?
        }
    };
    let now = OffsetDateTime::now_utc().unix_timestamp();
    let text = if users {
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
        Status { registration, runtime }.lines()
    } else {
        render_node(&data, now)
    };
    notice("Abyss  /  Status", AnsiColor::Green, text.trim_end(), false)
}

fn field(value: &Value) -> String {
    value
        .as_str()
        .filter(|s| !s.is_empty())
        .map(|s| {
            s.chars()
                .filter(|c| !c.is_control() && !matches!(*c, '\u{202a}'..='\u{202e}'|'\u{2066}'..='\u{2069}'))
                .collect()
        })
        .unwrap_or_else(|| "-".into())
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

fn age(v: &Value, now: i64) -> String {
    match v.as_str().and_then(|s| OffsetDateTime::parse(s, &Rfc3339).ok()) {
        Some(t) if t.unix_timestamp() > 0 => format!("{} ago", span(now - t.unix_timestamp())),
        _ => "never".into(),
    }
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

fn yes(v: &Value) -> &'static str {
    if v == true { "yes" } else { "no" }
}

fn render_users(users: Vec<User>, now: i64) -> String {
    let mut s = String::from("ID                                    CONNS         UP        DOWN  EXPIRES\n");
    for user in users {
        let expires = match i64::try_from(user.expires_at) {
            Ok(0) | Err(_) => "never".into(),
            Ok(end) if end <= now => format!("passed {} ago", span(now - end)),
            Ok(end) => format!("in {}", span(end - now)),
        };
        let _ = writeln!(
            s,
            "{:<36}  {:>5}  {:>9}  {:>10}  {}",
            field(&Value::String(user.id)),
            user.connections,
            bytes(user.up),
            bytes(user.down),
            expires
        );
    }
    s
}

fn render_node(doc: &Value, now: i64) -> String {
    let mut s = format!(
        "{}  started {}  boot {}\nmachine {}\n",
        field(&doc["version"]),
        age(&doc["started_at"], now),
        field(&doc["boot_id"]),
        field(&doc["machine_id"])
    );
    if doc["idle"] == true {
        let _ = writeln!(
            s,
            "joined, waiting for a network: add this machine to one in the panel  source {}  applied {}",
            field(&doc["source"]),
            age(&doc["applied_at"], now)
        );
    } else if field(&doc["node_id"]) == "-" {
        s.push_str("joined, no answer from the controller yet: nobody is served\n");
    } else {
        let roles = doc["roles"].as_array().map(Vec::as_slice).unwrap_or_default();
        let role = if field(&doc["role"]) != "-" {
            field(&doc["role"])
        } else {
            roles.iter().map(|r| field(&r["role"])).collect::<Vec<_>>().join(", ")
        };
        let _ = writeln!(
            s,
            "node {}  role {role}  status {}  generation {}  source {}  applied {}",
            field(&doc["node_id"]),
            field(&doc["status"]),
            number(&doc["generation"]),
            field(&doc["source"]),
            age(&doc["applied_at"], now)
        );
        for (key, label) in [("public_key", "reality public key"), ("upstream", "upstream")] {
            if field(&doc[key]) != "-" {
                let _ = writeln!(s, "{label} {}", field(&doc[key]));
            }
        }
        let _ = writeln!(
            s,
            "inbound listening {}  {}  users {}  online {}  connections {}",
            yes(&doc["listening"]),
            field(&doc["listen"]),
            number(&doc["users"]),
            number(&doc["online"]),
            number(&doc["connections"])
        );
        if roles.len() > 1 {
            for r in roles {
                let _ = writeln!(
                    s,
                    "  {}  {}  users {}  online {}  connections {}  up {}  down {}",
                    field(&r["role"]),
                    field(&r["listen"]),
                    number(&r["users"]),
                    number(&r["online"]),
                    number(&r["connections"]),
                    bytes(number(&r["up"])),
                    bytes(number(&r["down"]))
                );
            }
        }
        let _ = writeln!(
            s,
            "traffic up {}  down {}",
            bytes(number(&doc["up"])),
            bytes(number(&doc["down"]))
        );
        if let Some(hosts) = doc["edge"].as_array() {
            for h in hosts {
                let until = h["until"]
                    .as_i64()
                    .filter(|n| *n > 0)
                    .and_then(|n| OffsetDateTime::from_unix_timestamp(n).ok())
                    .map(|d| format!("certificate until {}", d.date()))
                    .unwrap_or_else(|| "no certificate".into());
                let _ = write!(s, "edge at {}  {until}", field(&h["host"]));
                if field(&h["problem"]) != "-" {
                    let _ = write!(s, "  last request: {}", field(&h["problem"]));
                }
                s.push('\n');
            }
        }
        if field(&doc["start_error"]) != "-" {
            let _ = writeln!(s, "  start error: {}", field(&doc["start_error"]));
        }
    }
    let _ = writeln!(s, "config last ok {}", age(&doc["last_config_ok"], now));
    if field(&doc["last_config_error"]) != "-" {
        let _ = writeln!(s, "  last error: {}", field(&doc["last_config_error"]));
    }
    let _ = writeln!(
        s,
        "report last ok {}  seq {}  in_flight {}  pending_users {}  accepted {}  dropped {}",
        age(&doc["last_report_ok"], now),
        number(&doc["report_seq"]),
        yes(&doc["report_in_flight"]),
        number(&doc["pending_users"]),
        number(&doc["reports_accepted"]),
        number(&doc["reports_dropped"])
    );
    if field(&doc["last_report_error"]) != "-" {
        let _ = writeln!(s, "  last error: {}", field(&doc["last_report_error"]));
    }
    s
}

fn delay(v: &Value) -> String {
    match v.as_f64().unwrap_or_default() {
        ms if ms <= 0. => "-".into(),
        ms if ms < 1. => "<1 ms".into(),
        ms => format!("{} ms", ms.round()),
    }
}

fn render_device(doc: &Value, now: i64) -> String {
    let waiting = field(&doc["name"]) == "-";
    let mut s = if waiting {
        "joined, no map of the network yet\n".to_owned()
    } else {
        format!("{}  {}\n", field(&doc["name"]), field(&doc["address"]))
    };
    if let Ok(exit) = serde_json::from_value::<crate::exit::Status>(doc["internet"].clone())
        && (exit.selected.is_some() || !exit.exits.is_empty())
    {
        let _ = writeln!(s, "internet {}", super::exit::summary(&exit));
        if let Some(error) = &exit.error {
            let _ = writeln!(s, "  {error}");
        }
    }
    for note in doc["notes"].as_array().into_iter().flatten() {
        let _ = writeln!(s, "{}", field(note));
    }
    if waiting || doc["map"]["ended"] == true {
        return s;
    }
    let relays = doc["relays"].as_array().map(Vec::as_slice).unwrap_or_default();
    for relay in relays {
        let _ = write!(s, "relay {}  ", field(&relay["name"]));
        if relay["connected"] == true {
            s.push_str("connected");
            match relay["entrance_index"].as_u64() {
                Some(0) => s.push_str(" directly"),
                Some(n) => {
                    let _ = write!(s, " via Forwarder #{n}");
                }
                None => {}
            }
            if relay["delay_ms"].as_f64().is_some_and(|m| m > 0.) {
                let _ = write!(s, "  {}", delay(&relay["delay_ms"]));
            }
        } else {
            s.push_str("not connected");
            if field(&relay["last_error"]) != "-" {
                let _ = write!(s, ": {}", field(&relay["last_error"]));
            }
        }
        s.push('\n');
    }
    if relays.is_empty() {
        s.push_str("no relay in this network yet\n");
    }
    let router = &doc["mesh"]["router"];
    if router["udp"] == "closed" {
        s.push_str("UDP is closed here\n");
    }
    if router["udp"] == "open" {
        let suffix = if router["mapped"] == true {
            ", router opened a port"
        } else {
            match router["kind"].as_str() {
                Some("public") => ", no router in front",
                Some("easy") => ", router keeps its port",
                Some("step") => ", router counts its ports up",
                Some("random") => ", router takes any port",
                _ => "",
            }
        };
        let _ = writeln!(s, "UDP open{suffix}");
    }
    let peers = doc["peers"].as_array().map(Vec::as_slice).unwrap_or_default();
    if peers.is_empty() {
        s.push_str("no other computer that this one reaches\n");
        return s;
    }
    s.push_str("DEVICE              ADDRESS           PATH          DELAY     SINCE\n");
    for p in peers {
        let mut path = field(&p["path"]);
        if field(&p["relay"]) != "-" {
            let _ = write!(path, " {}", field(&p["relay"]));
        }
        let _ = writeln!(
            s,
            "{:<18}  {:<16}  {path:<12}  {:<8}  {}",
            field(&p["name"]),
            field(&p["address"]),
            delay(&p["delay_ms"]),
            age(&p["since"], now)
        );
        if p["degraded"] == true {
            let _ = writeln!(s, "  degraded, {}", field(&p["reason"]));
            if field(&p["block_reason"]) != "-" {
                let until = p["blocked_until"]
                    .as_str()
                    .and_then(|s| OffsetDateTime::parse(s, &Rfc3339).ok())
                    .map_or(0, |d| d.unix_timestamp() - now);
                let _ = writeln!(
                    s,
                    "  {} blocked for {} more ({})",
                    field(&p["blocked_path"]),
                    span(until),
                    field(&p["block_reason"])
                );
            }
            for (key, label) in [
                ("wg_rx_age_ms", "WG RX increased"),
                ("peer_reported_rx_age_ms", "peer reports receiving"),
            ] {
                if let Some(ms) = p[key].as_i64() {
                    let elapsed = if ms < 1000 { format!("{ms} ms") } else { span(ms / 1000) };
                    let _ = writeln!(s, "  {label} {elapsed} ago");
                }
            }
        } else if field(&p["reason"]) != "-" {
            let _ = writeln!(s, "  {}", field(&p["reason"]));
        }
    }
    s
}
