//! Cloudflare Workers implementation of the Edge role.
#![forbid(unsafe_code)]

use std::net::IpAddr;

use abyss_protocol::{LinkAnswer, LinkRequest, Report, ReportEdge, Snapshot, links, valid_dns_name};
use http::{HeaderMap, HeaderValue, Response, StatusCode, Uri, header};
use uuid::Uuid;

#[cfg(target_arch = "wasm32")]
mod runtime;

pub const MAX_DOCUMENT: usize = 17 << 20;

/// Only a configured HTTPS origin can receive the machine credential.
pub fn panel_base(origin: &str) -> Option<String> {
    let host = origin.strip_prefix("https://")?;
    let host = host.strip_suffix('/').unwrap_or(host);
    valid_dns_name(host).then(|| format!("https://{host}/api/node/v1"))
}

/// The path is secret. Keep it in the body and out of Debug, errors and subrequest URLs.
pub struct Subscription {
    pub host: String,
    pub head: bool,
    pub body: Vec<u8>,
}

pub fn subscription(method: &str, uri: &Uri, headers: &HeaderMap) -> Result<Subscription, StatusCode> {
    if !matches!(method, "GET" | "HEAD") {
        return Err(StatusCode::METHOD_NOT_ALLOWED);
    }
    let host = uri.host().ok_or(StatusCode::NOT_FOUND)?.to_ascii_lowercase();
    let matches = |s: &str| s.strip_suffix(":443").unwrap_or(s).eq_ignore_ascii_case(&host);
    if uri.scheme_str() != Some("https")
        || !uri.authority().is_some_and(|a| matches(a.as_str()))
        || headers.get_all(header::HOST).iter().count() > 1
        || headers
            .get(header::HOST)
            .is_some_and(|value| !value.to_str().is_ok_and(matches))
    {
        return Err(StatusCode::NOT_FOUND);
    }

    // Only the address set by Cloudflare is authoritative. Never forward
    // platform metadata, Access credentials or client-supplied proxy chains.
    let client = headers
        .get("cf-connecting-ip")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse::<IpAddr>().ok())
        .ok_or(StatusCode::BAD_REQUEST)?;
    let mut headers = links::request_headers(headers);
    headers.retain(|h| {
        !h.name.starts_with("cf-")
            && !h.name.starts_with("x-forwarded-")
            && !matches!(h.name.as_str(), "forwarded" | "x-real-ip" | "cdn-loop" | "referer")
    });
    if headers.len() > 64 {
        return Err(StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE);
    }
    let request = LinkRequest {
        v: 1,
        host,
        method: method.into(),
        client: client.to_canonical().to_string(),
        path: uri.path().into(),
        headers,
    };
    let body = request.encode().map_err(|_| StatusCode::NOT_FOUND)?;
    Ok(Subscription {
        host: request.host,
        head: method == "HEAD",
        body,
    })
}

/// A Worker is registered as a dedicated Edge machine. Never serve a
/// disabled, reassigned or unassigned machine, even on a routed domain.
pub fn active_hosts(snapshot: &Snapshot) -> &[String] {
    snapshot
        .node
        .as_ref()
        .filter(|n| n.role == "edge" && n.status != "disabled")
        .and_then(|n| n.edge.as_ref())
        .map_or(&[], |edge| edge.hosts.as_slice())
}

pub fn answer(raw: &[u8], head: bool) -> Option<Response<Vec<u8>>> {
    if raw.len() > MAX_DOCUMENT {
        return None;
    }
    let answer = LinkAnswer::decode(raw).ok()?;
    if answer.body.len() > 8 << 20 {
        return None;
    }
    let mut response = Response::new(Vec::new());
    *response.status_mut() = StatusCode::from_u16(answer.status).ok()?;
    *response.headers_mut() = links::response_headers(answer.headers)?;
    // Both CDN directives can take precedence over Cache-Control.
    response.headers_mut().remove("cloudflare-cdn-cache-control");
    response.headers_mut().remove("cdn-cache-control");
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("private, no-store"));
    if !head && !matches!(answer.status, 204 | 205 | 304) {
        *response.body_mut() = answer.body.into_bytes();
    }
    Some(response)
}

/// One scheduled invocation is one short-lived agent with no traffic deltas.
/// Cloudflare owns TLS. Do not invent expiry times for its certificates.
pub fn heartbeat(snapshot: &Snapshot, now: u64) -> Report {
    let hosts = active_hosts(snapshot);
    let mut report = Report {
        v: 1,
        version: concat!("abyss-cloudflare/", env!("CARGO_PKG_VERSION")).into(),
        boot_id: Uuid::new_v4().to_string(),
        seq: 1,
        from: now,
        to: now,
        node_id: snapshot.node.as_ref().map(|n| n.id.clone()),
        generation: snapshot.generation,
        roles: vec!["edge".into()],
        by_role: Some(Default::default()),
        edge: hosts
            .iter()
            .map(|host| ReportEdge {
                host: host.clone(),
                ..Default::default()
            })
            .collect(),
        ..Default::default()
    };
    report.inbound.listening = !hosts.is_empty();
    report
}
