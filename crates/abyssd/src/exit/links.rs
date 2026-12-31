//! Exit nodes known to this computer, one share link per line.
use abyss_proxy::{Carrier, Client, decode_key};
use anyhow::{Context, Result, bail, ensure};
use base64::{Engine, engine::general_purpose::STANDARD_NO_PAD};
use percent_encoding::percent_decode_str;
use reqwest::Url;
use uuid::Uuid;

#[derive(Clone, PartialEq, Eq)]
pub struct Link {
    pub name: String,
    pub client: Client,
}

/// Only what the native client speaks: VLESS over TCP with REALITY and
/// Vision, or in a WebSocket with TLS. The errors never quote a link, which
/// contains a credential.
fn parse(line: &str) -> Result<Link> {
    let url = Url::parse(line).ok().context("not a link")?;
    let get = |key: &str| {
        url.query_pairs()
            .find(|(k, _)| k == key)
            .map(|(_, value)| value.into_owned())
            .unwrap_or_default()
    };
    ensure!(url.scheme() == "vless", "not a vless:// link");
    let host = url.host_str().context("no server address")?;
    let server = host.trim_matches(['[', ']']).to_owned();
    let sni = Some(get("sni")).filter(|sni| !sni.is_empty());
    let plain = matches!(&*get("encryption"), "" | "none");
    let kind = (get("type"), get("security"), get("flow"));
    let (name, carrier) = match (&*kind.0, &*kind.1, &*kind.2) {
        ("" | "tcp" | "raw", "reality", "xtls-rprx-vision") if plain && matches!(&*get("headerType"), "" | "none") => {
            let short_id = get("sid");
            ensure!(
                short_id.len() <= 16 && short_id.len() % 2 == 0 && short_id.bytes().all(|b| b.is_ascii_hexdigit()),
                "invalid short id"
            );
            let public_key = decode_key(&get("pbk"))?;
            (
                sni.context("no server name")?,
                Carrier::Reality { public_key, short_id },
            )
        }
        ("ws", "tls", "") if plain => {
            let name = sni.unwrap_or_else(|| server.clone());
            ensure!(
                matches!(get("host"), host if host.is_empty() || host == name),
                "a WebSocket under another name does not work here"
            );
            let path = Some(get("path")).filter(|path| !path.is_empty());
            let path = path.unwrap_or_else(|| "/".into());
            ensure!(path.starts_with('/'), "invalid path");
            (name, Carrier::WebSocket { path, roots: vec![] })
        }
        _ => bail!("only VLESS over TCP with REALITY and Vision or over WebSocket with TLS works here"),
    };
    let fragment = percent_decode_str(url.fragment().unwrap_or_default()).decode_utf8_lossy();
    let title: String = fragment.chars().filter(|c| !c.is_control()).take(64).collect();
    let title = title.trim();
    Ok(Link {
        name: if title.is_empty() { &server } else { title }.to_owned(),
        client: Client {
            port: url.port().unwrap_or(443),
            name,
            uuid: Uuid::parse_str(url.username()).ok().context("invalid device id")?,
            carrier,
            server,
        },
    })
}

/// Accepts plain links or a base64 subscription. Returns the usable links
/// and the number of others, which is an error only if nothing is left.
pub fn read(text: &str) -> Result<(Vec<Link>, usize)> {
    let packed: String = text.split_ascii_whitespace().collect();
    let unpacked = STANDARD_NO_PAD
        .decode(packed.trim_end_matches('='))
        .ok()
        .and_then(|data| String::from_utf8(data).ok());
    let text = unpacked.as_deref().filter(|text| text.contains("://")).unwrap_or(text);
    let mut links: Vec<Link> = Vec::new();
    let mut skipped = 0;
    let mut reason = None;
    for line in text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
    {
        match parse(line) {
            Ok(mut link) => {
                let base = link.name.clone();
                let mut n = 1;
                while links.iter().any(|known| known.name == link.name) {
                    n += 1;
                    link.name = format!("{base} {n}");
                }
                links.push(link);
            }
            Err(err) => {
                skipped += 1;
                reason.get_or_insert(err);
            }
        }
    }
    if links.is_empty() {
        match reason {
            Some(err) => bail!("No usable exit in the list: {err}"),
            None => bail!("The list of exits is empty"),
        }
    }
    ensure!(links.len() <= 256, "too many exits");
    Ok((links, skipped))
}
