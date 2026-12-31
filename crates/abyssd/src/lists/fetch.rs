use super::{MAX, Version};
use abyss_core::egress::destination_allowed;
use reqwest::{Client, StatusCode, Url, header, redirect};
use std::{net::IpAddr, time::Duration};

/// Follow redirects explicitly. Validate and pin the actual set of dial
/// addresses on every hop, including redirects back to the original host.
pub(super) async fn download(
    source: &str,
    own: &[IpAddr],
    have: &Version,
) -> Result<Option<(Version, Vec<u8>)>, &'static str> {
    let mut url = Url::parse(source).map_err(|_| "refused")?;
    let origin = url.origin();
    for _ in 0..10 {
        if url.scheme() != "https" || !url.username().is_empty() || url.password().is_some() {
            return Err("refused");
        }
        let host = url.domain().ok_or("refused")?;
        let port = url.port_or_known_default().ok_or("refused")?;
        let addresses: Vec<_> = tokio::net::lookup_host((host, port))
            .await
            .map_err(|_| "unreachable")?
            .collect();
        if addresses.is_empty() || addresses.iter().any(|a| !destination_allowed(a.ip(), own, false)) {
            return Err("refused");
        }
        let client = Client::builder()
            .no_proxy()
            .redirect(redirect::Policy::none())
            .resolve_to_addrs(host, &addresses)
            .connect_timeout(Duration::from_secs(10))
            .build()
            .map_err(|_| "unreachable")?;
        let mut request = client.get(url.clone());
        let conditional = url.origin() == origin && (!have.etag.is_empty() || !have.last_modified.is_empty());
        if conditional {
            if !have.etag.is_empty() {
                request = request.header(header::IF_NONE_MATCH, &have.etag);
            }
            if !have.last_modified.is_empty() {
                request = request.header(header::IF_MODIFIED_SINCE, &have.last_modified);
            }
        }
        let mut reply = request.send().await.map_err(|_| "unreachable")?;
        match reply.status() {
            StatusCode::NOT_MODIFIED if conditional => return Ok(None),
            StatusCode::OK => {}
            StatusCode::MOVED_PERMANENTLY
            | StatusCode::FOUND
            | StatusCode::SEE_OTHER
            | StatusCode::TEMPORARY_REDIRECT
            | StatusCode::PERMANENT_REDIRECT => {
                let to = reply
                    .headers()
                    .get(header::LOCATION)
                    .and_then(|v| v.to_str().ok())
                    .ok_or("refused")?;
                url = url.join(to).map_err(|_| "refused")?;
                continue;
            }
            _ => return Err("refused"),
        }
        if reply.content_length().is_some_and(|n| n > MAX as u64) {
            return Err("too_large");
        }
        let field = |name: header::HeaderName| {
            reply
                .headers()
                .get(name)
                .and_then(|v| v.to_str().ok())
                .filter(|s| s.len() <= 8192)
                .unwrap_or_default()
                .to_owned()
        };
        let version = if url.origin() == origin {
            Version {
                etag: field(header::ETAG),
                last_modified: field(header::LAST_MODIFIED),
            }
        } else {
            Version::default()
        };
        let mut data = Vec::new();
        while let Some(bytes) = reply.chunk().await.map_err(|_| "unreachable")? {
            if data.len() + bytes.len() > MAX {
                return Err("too_large");
            }
            data.extend_from_slice(&bytes);
        }
        return Ok(Some((version, data)));
    }
    Err("refused")
}
