//! HTTPS transport for the Node API. Credentials travel only to the configured
//! origin and never appear in a URL, log message, Debug or returned error.
#![forbid(unsafe_code)]

use std::{
    net::IpAddr,
    sync::{
        Arc,
        atomic::{AtomicI64, Ordering},
    },
    time::{Duration, SystemTime},
};

use abyss_protocol::{
    DeviceCallRequest, DeviceCalls, DeviceChallengeRequest, DeviceMapAnswer, DeviceReport, LinkAnswer, LinkRequest,
    Report, Snapshot,
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use reqwest::{Certificate, RequestBuilder, StatusCode, Url, header};

const PREFIX: &str = "/api/node/v1";
const MAX_BODY: usize = 64 << 20;
const POST_TIMEOUT: Duration = Duration::from_secs(30);
const POLL_TIMEOUT: Duration = Duration::from_secs(40);
const STOPPING_TIMEOUT: Duration = Duration::from_secs(2);
const CALL_TIMEOUT: Duration = Duration::from_secs(4);
/// The panel asks the provider of its DNS meanwhile.
const CHALLENGE_TIMEOUT: Duration = Duration::from_secs(30);
const CALL_WAIT: &str = "25";

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("invalid panel address, expected HTTPS without credentials, query or fragment")]
    Address,
    #[error("invalid panel TLS configuration")]
    Tls,
    #[error("invalid join key")]
    JoinKey,
    #[error("invalid enrollment data")]
    Enrollment,
    #[error("this panel has no private networks yet")]
    NoMesh,
    #[error("cannot show the approval code")]
    Prompt,
    #[error("device approval timed out")]
    Expired,
    #[error("device approval was denied")]
    Denied,
    #[error("invalid or missing credentials")]
    Credentials,
    #[error("this state directory is already used by another agent role")]
    WrongRole,
    #[error("local identity changed during enrollment")]
    Changed,
    #[error("panel request failed")]
    Transport,
    #[error("the panel response exceeds its size limit")]
    TooLarge,
    #[error("the panel returned HTTP {status}")]
    Http { status: u16, retry_after: Option<Duration> },
    #[error("the panel confirmed that this machine has been removed")]
    Deleted,
    #[error("this computer was removed from the network")]
    DeviceRemoved,
    #[error("the machine deletion was not confirmed")]
    Unconfirmed,
    #[error("local state: {0}")]
    State(#[from] std::io::Error),
    #[error(transparent)]
    Protocol(#[from] abyss_protocol::Error),
}

impl Error {
    pub fn status(&self) -> Option<u16> {
        match self {
            Self::Http { status, .. } => Some(*status),
            Self::Deleted => Some(410),
            _ => None,
        }
    }

    /// A rate limit is honored up to the longest normal delay. For outages
    /// use bounded exponential backoff with jitter to avoid reconnection waves.
    pub fn retry_delay(&self, failures: u32) -> Duration {
        if let Self::Http {
            status: 429,
            retry_after: Some(delay),
        } = self
            && !delay.is_zero()
        {
            return (*delay).min(Duration::from_secs(300));
        }
        let cap = match self {
            Self::Transport
            | Self::Http {
                status: 502..=504 | 520..=526 | 530,
                ..
            } => 15,
            Self::Http { status: 401, .. } => 300,
            _ => 60,
        };
        let seconds = (1u64 << failures.saturating_sub(1).min(30)).min(cap);
        Duration::from_secs(seconds).mul_f64(rand::random_range(0.8..=1.2))
    }
}

fn retry_after(value: &str) -> Option<Duration> {
    if !value.is_empty() && value.bytes().all(|b| b.is_ascii_digit()) {
        return Some(Duration::from_secs(value.parse().unwrap_or(u64::MAX)));
    }
    httpdate::parse_http_date(value)
        .ok()?
        .duration_since(SystemTime::now())
        .ok()
}

/// Plain HTTP is restricted to explicit, literal addresses in local labs.
#[derive(Clone, Copy)]
pub enum HttpPolicy {
    HttpsOnly,
    Loopback,
    Private,
}

impl HttpPolicy {
    pub fn normalize(self, raw: &str) -> Result<String, Error> {
        let url = Url::parse(raw).map_err(|_| Error::Address)?;
        let authority = raw
            .split_once("://")
            .map(|(_, rest)| rest.split('/').next().unwrap_or_default())
            .ok_or(Error::Address)?;
        if authority.is_empty()
            || authority.contains('@')
            || url.host().is_none()
            || url.port() == Some(0)
            || !url.username().is_empty()
            || url.password().is_some()
            || url.query().is_some()
            || url.fragment().is_some()
            || raw.contains(['\\', '\n', '\r', '\t', ' '])
        {
            return Err(Error::Address);
        }
        if url.scheme() != "https" {
            let addr = if let Some(ipv6) = authority.strip_prefix('[') {
                ipv6.split_once(']').map(|(host, _)| host)
            } else {
                authority.split(':').next()
            }
            .and_then(|host| host.parse::<IpAddr>().ok())
            .map(|ip| ip.to_canonical());
            let allowed = addr.is_some_and(|ip| match self {
                Self::HttpsOnly => false,
                Self::Loopback => ip.is_loopback(),
                Self::Private => {
                    ip.is_loopback()
                        || match ip {
                            IpAddr::V4(ip) => ip.is_private(),
                            IpAddr::V6(ip) => ip.is_unique_local(),
                        }
                }
            });
            if url.scheme() != "http" || !allowed {
                return Err(Error::Address);
            }
        }
        Ok(url.as_str().trim_end_matches('/').to_owned())
    }
}

#[derive(Clone)]
pub struct Client {
    base: String,
    http: http::Http,
    ahead_ms: Arc<AtomicI64>,
}

impl Client {
    pub fn new(url: &str) -> Result<Self, Error> {
        Self::configured(url, None, HttpPolicy::Loopback)
    }

    /// A given CA bundle is the entire trust store for this panel.
    pub fn configured(url: &str, ca: Option<&[u8]>, policy: HttpPolicy) -> Result<Self, Error> {
        Self::with_transport(url, ca, policy, http::Http::new)
    }

    /// Keep the origin, TLS verification and HTTP policy while the host
    /// supplies the TCP connection for that origin over a Unix socket.
    #[cfg(unix)]
    pub fn via_socket(
        url: &str,
        ca: Option<&[u8]>,
        policy: HttpPolicy,
        socket: &std::path::Path,
    ) -> Result<Self, Error> {
        Self::with_transport(url, ca, policy, |roots| http::Http::via_socket(roots, socket))
    }

    fn with_transport(
        url: &str,
        ca: Option<&[u8]>,
        policy: HttpPolicy,
        http: impl FnOnce(Option<Vec<Certificate>>) -> reqwest::Result<http::Http>,
    ) -> Result<Self, Error> {
        let base = policy.normalize(url)?;
        let roots = match ca {
            Some(pem) => {
                let certs = Certificate::from_pem_bundle(pem).map_err(|_| Error::Tls)?;
                if certs.is_empty() {
                    return Err(Error::Tls);
                }
                Some(certs)
            }
            None => None,
        };
        Ok(Self {
            base,
            http: http(roots).map_err(|_| Error::Tls)?,
            ahead_ms: Arc::new(AtomicI64::new(i64::MIN)),
        })
    }

    pub fn url(&self) -> &str {
        &self.base
    }

    /// Local clock minus the last HTTP Date, purely diagnostic. A server
    /// timestamp must never alter signature, map expiry or TLS checks.
    pub fn ahead_ms(&self) -> Option<i64> {
        let offset = self.ahead_ms.load(Ordering::Relaxed);
        (offset != i64::MIN).then_some(offset)
    }

    fn post(&self, path: &str, body: Vec<u8>) -> RequestBuilder {
        self.http
            .client()
            .post(format!("{}{PREFIX}/{path}", self.base))
            .header(header::CONTENT_TYPE, "application/json")
            .body(body)
    }

    fn get(&self, path: &str, bearer: &str, after: Option<&str>) -> RequestBuilder {
        let mut request = self
            .http
            .client()
            .get(format!("{}{PREFIX}/{path}", self.base))
            .bearer_auth(bearer)
            .timeout(POLL_TIMEOUT);
        if let Some(revision) = after.filter(|s| !s.is_empty()) {
            request = request.query(&[("after", revision)]);
        }
        request
    }

    /// Avoid collecting an unbounded chunked body, even when there is no Content-Length.
    async fn send(&self, request: RequestBuilder, expect: Expected, limit: usize) -> Result<Option<Vec<u8>>, Error> {
        self.send_with_budget(request, expect, limit, |_| true).await
    }

    async fn send_with_budget(
        &self,
        request: RequestBuilder,
        expect: Expected,
        limit: usize,
        reserve: impl FnMut(usize) -> bool,
    ) -> Result<Option<Vec<u8>>, Error> {
        let response = self.execute(request).await?;
        match (response.status(), expect) {
            (StatusCode::NO_CONTENT, Expected::Poll | Expected::Report) => Ok(None),
            (StatusCode::OK, Expected::Poll | Expected::Document) => {
                Self::read_body(response, limit, reserve).await.map(Some)
            }
            _ => Err(Self::http_error(&response)),
        }
    }

    async fn execute(&self, request: RequestBuilder) -> Result<reqwest::Response, Error> {
        let response = request.send().await.map_err(|_| Error::Transport)?;
        if let Some(date) = response
            .headers()
            .get(header::DATE)
            .and_then(|h| h.to_str().ok())
            .and_then(|h| httpdate::parse_http_date(h).ok())
        {
            let offset = match SystemTime::now().duration_since(date) {
                Ok(ahead) => ahead.as_millis() as i64,
                Err(behind) => -(behind.duration().as_millis() as i64),
            };
            self.ahead_ms.store(offset, Ordering::Relaxed);
        }
        Ok(response)
    }

    fn http_error(response: &reqwest::Response) -> Error {
        Error::Http {
            status: response.status().as_u16(),
            retry_after: response
                .headers()
                .get(header::RETRY_AFTER)
                .and_then(|v| v.to_str().ok())
                .and_then(retry_after),
        }
    }

    async fn read_body(
        mut response: reqwest::Response,
        limit: usize,
        mut reserve: impl FnMut(usize) -> bool,
    ) -> Result<Vec<u8>, Error> {
        if response
            .content_length()
            .is_some_and(|len| len > limit as u64 || !reserve(len as usize))
        {
            return Err(Error::TooLarge);
        }
        let mut data = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(|_| Error::Transport)? {
            if chunk.len() > limit - data.len() || !reserve(data.len() + chunk.len()) {
                return Err(Error::TooLarge);
            }
            data.extend_from_slice(&chunk);
        }
        Ok(data)
    }

    /// 410 alone cannot authorize erasing local state. A misconfigured reverse
    /// proxy may send it to everyone. Require the API's documented distinction
    /// between a deleted installation and a nonmatching credential.
    async fn machine_request(
        &self,
        req: RequestBuilder,
        bearer: &str,
        expected: Expected,
    ) -> Result<Option<Vec<u8>>, Error> {
        let result = self.send(req, expected, MAX_BODY).await;
        if !matches!(result, Err(Error::Http { status: 410, .. })) {
            return result;
        }
        let Some(prefix) = bearer
            .get(..47)
            .filter(|s| s.starts_with("abyss-mk1-") && s.ends_with('-'))
        else {
            return Err(Error::Unconfirmed);
        };
        for _ in 0..10 {
            let unknown = format!("{prefix}{}", URL_SAFE_NO_PAD.encode(rand::random::<[u8; 32]>()));
            for (credential, expected) in [(unknown.as_str(), 401), (bearer, 410)] {
                let request = self.get("config", credential, None).timeout(POST_TIMEOUT);
                if !matches!(
                    self.send(request, Expected::Poll, 0).await,
                    Err(Error::Http { status, .. }) if status == expected
                ) {
                    return Err(Error::Unconfirmed);
                }
            }
        }
        Err(Error::Deleted)
    }

    pub async fn config(&self, bearer: &str, after: Option<&str>) -> Result<Option<Snapshot>, Error> {
        let req = self.get("config", bearer, after);
        let bytes = self.machine_request(req, bearer, Expected::Poll).await?;
        Ok(bytes.map(|data| Snapshot::from_panel(&data)).transpose()?)
    }

    /// Reports carry deltas. On failure the caller must retain the exact
    /// original report, including boot_id and seq, until the retry succeeds.
    pub async fn report(&self, bearer: &str, report: &Report) -> Result<(), Error> {
        let request = self.post("report", report.encode()?).bearer_auth(bearer);
        self.machine_request(request, bearer, Expected::Report).await?;
        Ok(())
    }

    /// Obtain the caller's memory permit before buffering a large response.
    /// The caller can hold the returned permit while serving a slow client.
    pub async fn links_with_budget<P>(
        &self,
        bearer: &str,
        link: &LinkRequest,
        reserve: impl FnOnce() -> Option<P>,
    ) -> Result<(LinkAnswer, Option<P>), Error> {
        let req = self
            .post("links", link.encode()?)
            .bearer_auth(bearer)
            .timeout(Duration::from_secs(10));
        let mut permit = None;
        let mut reserve = Some(reserve);
        let data = self
            .send_with_budget(req, Expected::Document, 17 << 20, |n| {
                if n < 1 << 20 || permit.is_some() {
                    return true;
                }
                permit = reserve.take().and_then(|f| f());
                permit.is_some()
            })
            .await?
            .ok_or(Error::Transport)?;
        let answer = LinkAnswer::decode(&data)?;
        if answer.body.len() > 8 << 20 {
            return Err(Error::TooLarge);
        }
        Ok((answer, permit))
    }

    pub async fn device_map(
        &self,
        bearer: &str,
        after: Option<&str>,
        version: &str,
    ) -> Result<Option<DeviceMapAnswer>, Error> {
        let req = self.get("devices/map", bearer, after).query(&[("version", version)]);
        let bytes = self.send(req, Expected::Poll, MAX_BODY).await?;
        Ok(bytes.map(|data| DeviceMapAnswer::decode(&data)).transpose()?)
    }

    /// The sealed calls of other devices. Without waiting this tells whether
    /// the panel carries calls at all, as an older one answers 404.
    pub async fn device_calls(&self, bearer: &str, wait: bool) -> Result<Vec<(String, Vec<u8>)>, Error> {
        let mut req = self.get("devices/calls", bearer, None);
        if wait {
            req = req.query(&[("wait", CALL_WAIT)]);
        }
        let Some(data) = self.send(req, Expected::Poll, 64 << 10).await? else {
            return Ok(Vec::new());
        };
        let calls = DeviceCalls::decode(&data)?.calls.into_iter();
        Ok(calls
            .filter_map(|c| Some((c.from, URL_SAFE_NO_PAD.decode(c.call).ok()?)))
            .collect())
    }

    /// A call that is late is of no use: the other attempt is over by then.
    pub async fn device_call(&self, bearer: &str, to: &str, sealed: &[u8]) -> Result<(), Error> {
        let call = DeviceCallRequest {
            to: to.to_owned(),
            call: URL_SAFE_NO_PAD.encode(sealed),
        };
        let req = self
            .post("devices/calls", call.encode()?)
            .bearer_auth(bearer)
            .timeout(CALL_TIMEOUT);
        self.send(req, Expected::Report, 0).await.map(drop)
    }

    /// What a CA wants to see in the DNS under the name of this device. None
    /// withdraws it.
    pub async fn device_challenge(&self, bearer: &str, value: Option<&str>) -> Result<(), Error> {
        let url = format!("{}{PREFIX}/devices/challenge", self.base);
        let client = self.http.client();
        let req = match value {
            Some(value) => {
                let body = DeviceChallengeRequest {
                    value: value.to_owned(),
                };
                client
                    .put(url)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(body.encode()?)
            }
            None => client.delete(url),
        };
        let req = req.bearer_auth(bearer).timeout(CHALLENGE_TIMEOUT);
        self.send(req, Expected::Report, 0).await.map(drop)
    }

    /// What the device is and what it exchanged. Like those of a machine these
    /// are deltas: repeat the same report until the panel has answered.
    pub async fn device_report(&self, bearer: &str, report: &DeviceReport) -> Result<(), Error> {
        let req = self.post("devices/report", report.encode()?).bearer_auth(bearer);
        self.send(req, Expected::Report, 0).await.map(drop)
    }

    /// A courtesy at the end of the process. Any answer will do, as an older
    /// panel does not know the call.
    pub async fn device_stopping(&self, bearer: &str) -> Result<(), Error> {
        let req = self
            .http
            .client()
            .post(format!("{}{PREFIX}/devices/stopping", self.base))
            .header(header::CONTENT_LENGTH, 0)
            .bearer_auth(bearer)
            .timeout(STOPPING_TIMEOUT);
        self.execute(req).await.map(drop)
    }
}

enum Expected {
    Poll,
    Document,
    Report,
}

mod credentials;
mod enroll;
mod http;
pub use credentials::{Credentials, DeviceCredentials, JoinState, Wireguard};
pub use enroll::{Code, DeviceInfo};
