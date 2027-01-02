//! systemd-resolved keeps the settings of each interface apart, and drops
//! them with the interface, also after a crash of the agent. Without it a
//! system has one list of servers for all names, which the agent leaves alone.
use super::Link;
use crate::names::SERVER;
use anyhow::{Context, Result, bail, ensure};
use zbus::{Connection, DBusError, OwnedObjectPath, zvariant::DynamicType};

const RESOLVED: &str = "org.freedesktop.resolve1";
const MANAGER: &str = "/org/freedesktop/resolve1";
const IPV4: i32 = 2;

/// A domain, and whether it only says where to ask. Otherwise it also
/// completes names of one label.
type Domain = (String, bool);

fn domains(suffix: &str) -> Vec<Domain> {
    let mut domains = vec![(suffix.to_owned(), false)];
    // 100.64.0.0/10 does not end at a dot.
    domains.extend((64..128).map(|b| (format!("{b}.100.in-addr.arpa"), true)));
    domains
}

async fn call(bus: &Connection, method: &str, body: &(impl serde::Serialize + DynamicType)) -> Result<zbus::Message> {
    let interface = "org.freedesktop.resolve1.Manager";
    let answer = bus.call_method(Some(RESOLVED), MANAGER, Some(interface), method, body);
    let error = match answer.await {
        Ok(answer) => return Ok(answer),
        Err(zbus::Error::MethodError(name, ..)) => name.to_string(),
        Err(zbus::Error::FDO(error)) => error.name().to_string(),
        Err(_) => bail!("Cannot reach systemd-resolved"),
    };
    match error.rsplit('.').next().unwrap_or_default() {
        "AccessDenied" | "AuthFailed" | "InteractiveAuthorizationRequired" => {
            bail!("The agent may not set them in systemd-resolved. Run the installer again, with polkit installed")
        }
        // The last one is what the bus makes of a masked unit.
        "ServiceUnknown" | "NameHasNoOwner" | "NoSuchUnit" | "UnitMasked" | "FileExists" => {
            bail!("They need systemd-resolved, which this system does not run")
        }
        other => bail!("systemd-resolved: {method} failed ({other})"),
    }
}

/// The library of the system has to ask systemd-resolved, over the address in
/// resolv.conf or with a module of its own.
fn in_use() -> bool {
    let read = |path| std::fs::read_to_string(path).unwrap_or_default();
    let stub = read("/etc/resolv.conf")
        .lines()
        .filter_map(|line| line.trim().strip_prefix("nameserver"))
        .any(|server| ["127.0.0.53", "127.0.0.54"].contains(&server.trim()));
    stub || read("/etc/nsswitch.conf")
        .lines()
        .filter_map(|line| line.trim().strip_prefix("hosts:"))
        .any(|modules| modules.split_whitespace().any(|module| module == "resolve"))
}

/// A container or a test can have a network of its own and the bus of the
/// host, where another interface has the same index.
async fn same_network(bus: &Connection, link: &Link) -> Result<bool> {
    let dbus = zbus::fdo::DBusProxy::new(bus).await?;
    let pid = dbus.get_connection_unix_process_id(RESOLVED.try_into()?).await?;
    // Everybody may read this file, unless the host hides the processes of
    // others. Then there is nothing to compare.
    let Ok(routes) = std::fs::read_to_string(format!("/proc/{pid}/net/fib_trie")) else {
        return Ok(true);
    };
    let own = format!("|-- {}", link.address);
    Ok(routes.lines().any(|line| line.trim() == own))
}

pub(super) async fn apply(link: &Link) -> Result<()> {
    let index = i32::try_from(link.index)?;
    let wanted = domains(&link.suffix);
    let bus = Connection::system()
        .await
        .ok()
        .context("They need systemd-resolved, which this system does not run")?;
    let found = call(&bus, "GetLink", &(index,)).await?;
    let path: OwnedObjectPath = found.body().deserialize()?;
    ensure!(
        same_network(&bus, link).await.unwrap_or(false),
        "systemd-resolved does not see the Mesh interface"
    );
    let properties = zbus::Proxy::new(&bus, RESOLVED, path, "org.freedesktop.resolve1.Link").await?;
    let servers: Vec<(i32, Vec<u8>)> = properties.get_property("DNS").await?;
    let current: Vec<Domain> = properties.get_property("Domains").await?;
    if current != wanted || servers != [(IPV4, SERVER.octets().to_vec())] {
        // Each of them belongs to this interface alone. It answers from this
        // computer, so there is nothing to sign or to encrypt.
        call(&bus, "SetLinkDefaultRoute", &(index, false)).await?;
        call(&bus, "SetLinkDNSSEC", &(index, "no")).await?;
        call(&bus, "SetLinkDNSOverTLS", &(index, "no")).await?;
        call(&bus, "SetLinkLLMNR", &(index, "no")).await?;
        call(&bus, "SetLinkMulticastDNS", &(index, "no")).await?;
        call(&bus, "SetLinkDomains", &(index, &wanted)).await?;
        call(
            &bus,
            "SetLinkDNS",
            &(index, [(IPV4, SERVER.octets().to_vec())].as_slice()),
        )
        .await?;
    }
    ensure!(
        in_use(),
        "Programs on this system do not ask systemd-resolved: /etc/resolv.conf names other servers"
    );
    Ok(())
}

/// The settings go with the interface.
pub(super) async fn remove() -> Result<()> {
    Ok(())
}
