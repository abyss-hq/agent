//! The Name Resolution Policy Table says which server knows a domain. A rule
//! in it outlives the agent and the computer's restart, so it is taken back
//! at every start as well.
use super::Link;
use crate::names::SERVER;
use anyhow::{Context, Result, ensure};
use std::{io, io::ErrorKind, process::Stdio};
use tokio::process::Command;
use winreg::{
    HKLM, RegKey,
    enums::{KEY_READ, KEY_SET_VALUE},
};

const RULES: &str = r"SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig";
/// Any rule here makes Windows forget those above.
const GROUP_POLICY: &str = r"SOFTWARE\Policies\Microsoft\Windows NT\DNSClient\DnsPolicyConfig";
const RULE: &str = "{7c1de9a4-02f5-4d1c-8a52-6b0f2f3e9d53}";
/// The identifier that the Mesh interface always has.
const CARD: &str =
    r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\{2f1f4d5a-6a3e-4c0b-9f35-0ab755e51789}";
const SEARCH: &str = "SearchList";
/// The rule names servers, and says nothing of DNSSEC or DirectAccess.
const ONLY_SERVERS: u32 = 8;

fn absent<T>(result: io::Result<T>) -> io::Result<Option<T>> {
    match result {
        Ok(value) => Ok(Some(value)),
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(None),
        Err(err) => Err(err),
    }
}

/// Windows remembers that there was no such name.
async fn forget() {
    let Some(root) = std::env::var_os("SystemRoot") else {
        return;
    };
    let program = std::path::Path::new(&root).join(r"System32\ipconfig.exe");
    let _ = Command::new(program)
        .arg("/flushdns")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .status()
        .await;
}

fn write(suffix: &str) -> io::Result<bool> {
    let (domains, server) = (vec![format!(".{suffix}")], SERVER.to_string());
    let mut changed = false;
    let (rule, _) = HKLM.create_subkey(format!(r"{RULES}\{RULE}"))?;
    if absent(rule.get_value::<Vec<String>, _>("Name"))?.as_ref() != Some(&domains)
        || absent(rule.get_value::<String, _>("GenericDNSServers"))?.as_ref() != Some(&server)
    {
        rule.set_value("Version", &1_u32)?;
        rule.set_value("Name", &domains)?;
        rule.set_value("GenericDNSServers", &server)?;
        rule.set_value("ConfigOptions", &ONLY_SERVERS)?;
        changed = true;
    }
    // Completes names of one label.
    let card = HKLM.open_subkey_with_flags(CARD, KEY_READ | KEY_SET_VALUE)?;
    if absent(card.get_value::<String, _>(SEARCH))?.as_deref() != Some(suffix) {
        card.set_value(SEARCH, &suffix)?;
        changed = true;
    }
    Ok(changed)
}

fn governed() -> io::Result<bool> {
    let Some(key) = absent(HKLM.open_subkey(GROUP_POLICY))? else {
        return Ok(false);
    };
    Ok(key.enum_keys().next().is_some())
}

pub(super) async fn apply(link: &Link) -> Result<()> {
    if write(&link.suffix).context("Cannot set the servers for names in Windows")? {
        forget().await;
    }
    ensure!(
        !governed().unwrap_or(false),
        "A group policy of this computer decides which servers Windows asks for names"
    );
    Ok(())
}

pub(super) async fn remove() -> Result<()> {
    let rules: Option<RegKey> = absent(HKLM.open_subkey(RULES))?;
    let removed = match rules {
        Some(rules) => absent(rules.delete_subkey_all(RULE))?.is_some(),
        None => false,
    };
    if let Some(card) = absent(HKLM.open_subkey_with_flags(CARD, KEY_SET_VALUE))? {
        absent(card.delete_value(SEARCH))?;
    }
    if removed {
        forget().await;
    }
    Ok(())
}
