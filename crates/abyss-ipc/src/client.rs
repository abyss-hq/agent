use crate::{DEFAULT_SOCKET, Error, ExitStatus, ExposeChange, MAX_REQUEST, MAX_RESPONSE, Status, routes};
use reqwest::{StatusCode, redirect, retry};
use serde::de::DeserializeOwned;
use serde_json::Value;
use std::{error::Error as _, io, path::PathBuf, time::Duration};

#[derive(Clone)]
pub struct Client(reqwest::Client);

impl Client {
    /// Check the installed agent before returning a client.
    pub async fn connect() -> Result<Self, Error> {
        let client = Self::at(DEFAULT_SOCKET)?;
        client.health().await?;
        Ok(client)
    }

    /// Use an explicit socket, for example a development agent's status.sock.
    pub fn at(path: impl Into<PathBuf>) -> Result<Self, Error> {
        let builder = reqwest::Client::builder();
        #[cfg(unix)]
        let builder = builder.unix_socket(path.into());
        #[cfg(windows)]
        let builder = builder.windows_named_pipe(crate::pipe(&path.into()));
        let http = builder
            .no_proxy()
            .redirect(redirect::Policy::none())
            .retry(retry::never())
            .pool_max_idle_per_host(0)
            .timeout(Duration::from_secs(10))
            .build()?;
        Ok(Self(http))
    }

    pub async fn health(&self) -> Result<(), Error> {
        let reply = self.request(routes::HEALTH, None).await?;
        if reply != b"ok\n" {
            return Err(Error::InvalidResponse);
        }
        Ok(())
    }

    pub async fn status(&self) -> Result<Status, Error> {
        self.get(routes::STATUS).await
    }

    /// Only while displaying the Mesh map. Replies arrive asynchronously
    /// and are reflected in subsequent snapshots. Older agents ignore the hint.
    pub async fn map_status(&self) -> Result<Status, Error> {
        self.get(routes::MAP_STATUS).await
    }

    pub async fn internet(&self) -> Result<ExitStatus, Error> {
        match self.status().await? {
            Status::Device(device) => device.internet.ok_or(Error::Unsupported),
            _ => Err(Error::NotDevice),
        }
    }

    /// Full diagnostics for the CLI. Use `status` for a UI.
    pub async fn status_document(&self) -> Result<Value, Error> {
        self.get(routes::STATUS).await
    }

    /// Server-only counters, unavailable on Mesh computers.
    pub async fn users(&self) -> Result<Value, Error> {
        self.get(routes::USERS).await
    }

    /// Success means the daemon accepted the command. Check `internet`
    /// before assuming the selected exit is carrying traffic.
    pub async fn exit_use(&self, name: impl Into<String>) -> Result<(), Error> {
        self.post(routes::USE, name.into()).await
    }

    pub async fn exit_auto(&self) -> Result<(), Error> {
        self.post(routes::AUTO, String::new()).await
    }

    pub async fn exit_off(&self) -> Result<(), Error> {
        self.post(routes::OFF, String::new()).await
    }

    pub async fn exit_import(&self, subscription: String) -> Result<(), Error> {
        self.post(routes::IMPORT, subscription).await
    }

    /// Open a program of this computer to the Mesh, or stop that.
    pub async fn expose(&self, change: &ExposeChange) -> Result<(), Error> {
        let body = serde_json::to_string(change).map_err(|_| Error::Refused)?;
        self.post(routes::EXPOSE, body).await
    }

    async fn post(&self, path: &str, body: String) -> Result<(), Error> {
        self.request(path, Some(body)).await.map(|_| ())
    }

    async fn get<T: DeserializeOwned>(&self, path: &'static str) -> Result<T, Error> {
        let data = self.request(path, None).await?;
        serde_json::from_slice(&data).map_err(|_| Error::InvalidResponse)
    }

    async fn request(&self, path: &str, body: Option<String>) -> Result<Vec<u8>, Error> {
        if body.as_ref().is_some_and(|body| body.len() > MAX_REQUEST) {
            return Err(Error::RequestTooLarge);
        }
        let url = format!("http://unix{path}");
        let request = match body {
            None => self.0.get(url),
            Some(data) => self.0.post(url).timeout(Duration::from_secs(30)).body(data),
        };
        let mut response = send(request).await?;
        let status = response.status();
        match status {
            StatusCode::OK | StatusCode::NO_CONTENT | StatusCode::CONFLICT => {}
            StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN => return Err(Error::Denied),
            StatusCode::NOT_FOUND | StatusCode::METHOD_NOT_ALLOWED => return Err(Error::Unsupported),
            StatusCode::PAYLOAD_TOO_LARGE => return Err(Error::RequestTooLarge),
            _ => return Err(Error::Refused),
        }
        let mut data = Vec::new();
        while let Some(chunk) = response.chunk().await? {
            if chunk.len() > MAX_RESPONSE - data.len() {
                return Err(Error::ResponseTooLarge);
            }
            data.extend_from_slice(&chunk);
        }
        if status == StatusCode::CONFLICT {
            // Older daemons send plain text. Recognize safe, actionable failures
            // without forwarding raw response text from a custom socket.
            return Err(match data.as_slice() {
                b"This agent is not a Mesh computer" => Error::NotDevice,
                b"No such exit. See abyssd exit list" => Error::UnknownExit,
                b"Add exits first with abyssd exit import" => Error::NoExits,
                _ if strict_reverse_path_filter(&data) => Error::StrictReversePathFilter,
                _ => Error::Refused,
            });
        }
        Ok(data)
    }
}

#[cfg(not(windows))]
async fn send(request: reqwest::RequestBuilder) -> reqwest::Result<reqwest::Response> {
    request.send().await
}

/// A pipe has no queue. While all of its instances serve somebody, another
/// client has to ask again. Nothing of its request has been sent until then.
#[cfg(windows)]
async fn send(request: reqwest::RequestBuilder) -> reqwest::Result<reqwest::Response> {
    const BUSY: i32 = 231;
    for _ in 0..50 {
        let Some(copy) = request.try_clone() else { break };
        match copy.send().await {
            Err(err) if code(&err) == Some(BUSY) => tokio::time::sleep(Duration::from_millis(20)).await,
            result => return result,
        }
    }
    request.send().await
}

#[cfg(windows)]
fn code(error: &reqwest::Error) -> Option<i32> {
    let mut cause = error.source();
    while let Some(err) = cause {
        if let Some(io) = err.downcast_ref::<io::Error>() {
            return io.raw_os_error();
        }
        cause = err.source();
    }
    None
}

// Linux v1 daemons include the interface twice. Check the entire message
// and keep even the interface name out of the client's error.
fn strict_reverse_path_filter(data: &[u8]) -> bool {
    let Some((card, setting)) = std::str::from_utf8(data)
        .ok()
        .and_then(|s| s.strip_prefix("Strict reverse path filtering on "))
        .and_then(|s| s.strip_suffix(".rp_filter to 2"))
        .and_then(|s| s.split_once(" would drop replies to the agent. Set net.ipv4.conf."))
    else {
        return false;
    };
    !card.is_empty() && card.len() < 16 && card == setting
}

impl From<reqwest::Error> for Error {
    fn from(error: reqwest::Error) -> Self {
        if error.is_timeout() {
            return Self::Timeout;
        }
        let mut cause = error.source();
        while let Some(err) = cause {
            if err
                .downcast_ref::<io::Error>()
                .is_some_and(|e| e.kind() == io::ErrorKind::PermissionDenied)
            {
                return Self::Denied;
            }
            cause = err.source();
        }
        Self::Unavailable
    }
}
