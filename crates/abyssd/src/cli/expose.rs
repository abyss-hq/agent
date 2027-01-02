//! Commands for the programs that this computer exposes. The running agent
//! owns the list, so they only talk to its socket.
use super::{
    Command, ExposeAction, Options,
    view::{Mark, Page, clean},
};
use crate::{expose::Service, settings::Settings};
use abyss_ipc::{ExposeChange, ExposeKind};
use anyhow::{Context, Result, bail, ensure};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    io::{self, Write},
    time::Duration,
};
use tokio::time::sleep;

const HTTP: u16 = 80;

/// What people write for a program on this computer: `3000`, `localhost:3000`
/// or its address in a browser. A program elsewhere is none of ours.
fn local_port(text: &str) -> Result<u16> {
    let rest = text.strip_prefix("http://").unwrap_or(text);
    let rest = rest.strip_suffix('/').unwrap_or(rest);
    let port = ["localhost:", "127.0.0.1:", "[::1]:"]
        .iter()
        .find_map(|host| rest.strip_prefix(host))
        .unwrap_or(rest);
    match port.parse::<u16>() {
        Ok(port) if port != 0 && port.to_string() == rest.rsplit(':').next().unwrap_or_default() => Ok(port),
        _ => bail!("Expected a port of this computer, such as 3000 or http://localhost:3000"),
    }
}

#[derive(Deserialize)]
struct Exposed {
    #[serde(flatten)]
    service: Service,
    #[serde(default)]
    devices: Vec<String>,
}

pub async fn expose(options: &Options) -> Result<()> {
    let Some(Command::Expose {
        action,
        target,
        http,
        tcp,
        socket,
    }) = &options.command
    else {
        return Ok(());
    };
    let target = target.as_deref().map(local_port).transpose()?;
    let socket = match socket {
        Some(path) => path.clone(),
        None => Settings::load(options)?
            .status_socket
            .context("The status socket is disabled")?,
    };
    let client = super::connect(&socket).await?;
    let change = match (action, target) {
        (Some(ExposeAction::Off { port }), _) => Some(ExposeChange::Close(*port)),
        (None, Some(target)) => Some(ExposeChange::Open(Service {
            port: match (http, tcp) {
                (Some(port), _) => *port,
                (None, Some(0)) => target,
                (None, Some(port)) => *port,
                (None, None) => HTTP,
            },
            kind: if tcp.is_some() {
                ExposeKind::Tcp
            } else {
                ExposeKind::Http
            },
            target,
        })),
        _ => None,
    };
    if let Some(change) = &change {
        if let ExposeChange::Close(Some(port)) = change {
            let exposed = read(&client.status_document().await?)?;
            ensure!(
                exposed.iter().any(|one| one.service.port == *port),
                "Port {port} is not exposed"
            );
        }
        client.expose(change).await?;
    }
    // The Mesh client of the agent takes it up right after the answer.
    let mut doc = client.status_document().await?;
    if let Some(ExposeChange::Open(wanted)) = &change {
        for _ in 0..20 {
            if read(&doc)?.iter().any(|one| one.service == *wanted) {
                break;
            }
            sleep(Duration::from_millis(100)).await;
            doc = client.status_document().await?;
        }
    }
    if let Some(ExposeAction::List { json: true }) = action {
        let list = if doc["exposed"].is_array() {
            doc["exposed"].clone()
        } else {
            json!([])
        };
        writeln!(io::stdout().lock(), "{}", serde_json::to_string_pretty(&list)?)?;
        return Ok(());
    }
    render(&doc)?.print()
}

fn read(doc: &Value) -> Result<Vec<Exposed>> {
    if doc["exposed"].is_null() {
        return Ok(Vec::new());
    }
    Exposed::deserialize_list(&doc["exposed"])
}

impl Exposed {
    fn deserialize_list(list: &Value) -> Result<Vec<Self>> {
        Vec::<Self>::deserialize(list).context("The agent answers in another way. Update the command and the agent")
    }

    /// As another device writes it.
    fn address(&self, host: &str) -> String {
        match (self.service.kind, self.service.port) {
            (ExposeKind::Http, HTTP) => format!("http://{host}"),
            (ExposeKind::Http, port) => format!("http://{host}:{port}"),
            (ExposeKind::Tcp, port) => format!("{host}:{port}"),
        }
    }
}

/// This device as others call it, or its address if they have no names.
fn host(doc: &Value) -> Option<String> {
    let text = |key: &str| doc[key].as_str().filter(|text| !text.is_empty());
    let name = text("mesh_name").or_else(|| text("name"));
    match (name, doc["names"]["suffix"].as_str()) {
        (Some(name), Some(suffix)) => Some(format!("{}.{}", clean(name), clean(suffix))),
        _ => text("mesh_address").or_else(|| text("address")).map(clean),
    }
}

fn render(doc: &Value) -> Result<Page> {
    let exposed = read(doc)?;
    let Some(host) = host(doc) else {
        return Ok(Page::new(
            Mark::Warn,
            if exposed.is_empty() {
                "Nothing is exposed, and this computer is not in a Mesh yet"
            } else {
                "This computer is not in a Mesh yet"
            },
        ));
    };
    if exposed.is_empty() {
        let mut page = Page::new(Mark::Off, "Nothing is exposed");
        page.line("Expose a program with its port: abyss expose 3000");
        return Ok(page);
    }
    let mut page = Page::new(Mark::Good, "Exposed in the Mesh");
    page.gap();
    for one in &exposed {
        let open = !one.devices.is_empty();
        page.item(
            Mark::good(open),
            format_args!("{}  to port {} here", one.address(&host), one.service.target),
        );
        if open {
            page.about(format_args!("for {}", clean(&one.devices.join(", "))));
        } else {
            page.about(format_args!(
                "no device may open port {} yet: allow it in the access rules of the panel",
                one.service.port
            ));
        }
    }
    Ok(page)
}
