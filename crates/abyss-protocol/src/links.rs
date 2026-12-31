//! HTTP headers carried by Node API v1 subscription requests and answers.
use std::collections::HashSet;

use http::{HeaderMap, HeaderName, HeaderValue, header};

use crate::LinkHeader;

fn hop_by_hop(name: &str) -> bool {
    matches!(
        name,
        "connection"
            | "proxy-connection"
            | "keep-alive"
            | "te"
            | "trailer"
            | "transfer-encoding"
            | "upgrade"
            | "content-length"
    )
}

pub fn request_headers(headers: &HeaderMap) -> Vec<LinkHeader> {
    let named: HashSet<_> = headers
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .map(|s| s.trim().to_ascii_lowercase())
        .collect();
    let mut sent = Vec::new();
    for key in headers.keys() {
        let name = key.as_str();
        if name.len() > 64
            || hop_by_hop(name)
            || named.contains(name)
            || matches!(name, "host" | "cookie" | "authorization" | "proxy-authorization")
        {
            continue;
        }
        let value = headers
            .get_all(key)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .collect::<Vec<_>>()
            .join(", ");
        if value.len() <= 2048 {
            sent.push(LinkHeader {
                name: name.to_owned(),
                value,
            });
        }
    }
    sent.sort_by(|a, b| a.name.cmp(&b.name));
    sent
}

pub fn response_headers(headers: Vec<LinkHeader>) -> Option<HeaderMap> {
    let mut result = HeaderMap::new();
    let named: HashSet<_> = headers
        .iter()
        .filter(|h| h.name == "connection")
        .flat_map(|h| h.value.split(','))
        .map(|s| s.trim().to_ascii_lowercase())
        .collect();
    for header in headers {
        if hop_by_hop(&header.name) || named.contains(&header.name) {
            continue;
        }
        result.append(
            HeaderName::from_bytes(header.name.as_bytes()).ok()?,
            HeaderValue::from_str(&header.value).ok()?,
        );
    }
    Some(result)
}
