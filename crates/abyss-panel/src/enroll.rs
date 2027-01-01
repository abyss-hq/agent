use abyss_core::StateDir;
use abyss_protocol::{
    DeviceCodeRequest, DeviceCodeResponse, DeviceEnrollRequest, DeviceEnrolled, DeviceJoinCode, DeviceJoinCodeRequest,
    DeviceMeshRequest, DeviceTokenRequest, DeviceTokenResponse, EnrollRequest, EnrollResponse, NodeDeviceError,
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use oauth2::{
    ClientId, DeviceAuthorizationUrl, DeviceCodeErrorResponseType, HttpRequest, HttpResponse, RequestTokenError,
    StandardDeviceAuthorizationResponse, TokenUrl, basic::BasicClient,
};
use reqwest::{RequestBuilder, StatusCode};
use serde::{Deserialize, de::DeserializeOwned};
use std::{
    sync::{
        OnceLock,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};
use tokio::time::{sleep, timeout};

use crate::{
    Client, Credentials, DeviceCredentials, Error, Expected, HttpPolicy, JoinState, PREFIX, Url, Wireguard,
    credentials::{valid_id, valid_secret},
};

const MAX_REQUEST: usize = 4096;
const MAX_RESPONSE: usize = 64 << 10;

/// The approval prompt deliberately cannot expose a device bearer or device code.
pub struct Code {
    pub verification_uri: String,
    pub user_code: String,
    pub expires_in: u64,
}

/// Public display fields from the approval. They stay out of credentials.
pub struct DeviceInfo {
    pub name: String,
    pub network: String,
    pub ipv4: String,
}

enum Registration {
    Network,
    Personal(String),
    Choice(String),
}

enum Granted {
    Network(DeviceTokenResponse),
    Personal(DeviceEnrolled),
}

impl Granted {
    fn decode(raw: &[u8]) -> Result<Self, abyss_protocol::Error> {
        // The formats must be disjoint even if extensions are ignored by a v1 decoder.
        let doc: serde_json::Value = serde_json::from_slice(raw).map_err(|_| abyss_protocol::Error::Json)?;
        match (doc.get("device_id"), doc.get("machine_id")) {
            (Some(_), None) => DeviceEnrolled::decode(raw).map(Self::Personal),
            (None, Some(_)) => DeviceTokenResponse::decode(raw).map(Self::Network),
            _ => Err(abyss_protocol::Error::Invalid("enrollment identity")),
        }
    }
}

impl DeviceInfo {
    fn from_answer(answer: &DeviceEnrolled) -> Self {
        Self {
            name: answer.name.clone(),
            network: answer
                .network
                .name
                .chars()
                .filter(|c| !c.is_control() && !matches!(*c,'\u{202a}'..='\u{202e}'|'\u{2066}'..='\u{2069}'))
                .collect(),
            ipv4: answer.ipv4.clone(),
        }
    }
}

fn printable(s: &str) -> bool {
    s.bytes().all(|b| b.is_ascii_graphic())
        && Url::parse(s).is_ok_and(|u| {
            matches!(u.scheme(), "http" | "https")
                && u.host().is_some()
                && u.username().is_empty()
                && u.password().is_none()
        })
}

fn origin(token: &str) -> Result<String, Error> {
    #[derive(Deserialize)]
    struct Payload {
        v: u8,
        url: String,
        key: String,
        secret: String,
    }
    if token.len() > 1024 {
        return Err(Error::JoinKey);
    }
    let input = token.strip_prefix("abyss-mj1.").ok_or(Error::JoinKey)?;
    let bytes = URL_SAFE_NO_PAD.decode(input).map_err(|_| Error::JoinKey)?;
    let data: Payload = serde_json::from_slice(&bytes).map_err(|_| Error::JoinKey)?;
    if data.v != 1 || !valid_id(&data.key) || !valid_secret(&data.secret) {
        return Err(Error::JoinKey);
    }
    HttpPolicy::Private.normalize(&data.url)
}

impl Client {
    pub fn join_key_url(token: &str, policy: HttpPolicy) -> Result<String, Error> {
        policy.normalize(&origin(token)?)
    }

    /// Redeem a join key. Reject a valid key if it belongs to another origin.
    pub async fn enroll<'a>(
        &self,
        state: impl Into<JoinState<'a>>,
        token: &str,
        hostname: &str,
        version: &str,
    ) -> Result<Credentials, Error> {
        if self.base != origin(token)? {
            return Err(Error::JoinKey);
        }
        let join = state.into();
        let previous = join.machine()?;
        let request = EnrollRequest {
            v: 1,
            token: token.into(),
            install_id: join.dir.install_id()?,
            hostname: hostname.into(),
            version: version.into(),
        };
        let body = request.encode()?;
        if body.len() > MAX_REQUEST {
            return Err(Error::TooLarge);
        }
        let bytes = self
            .send(self.post("enroll", body), Expected::Document, MAX_RESPONSE)
            .await?
            .ok_or(Error::Enrollment)?;
        let answer = EnrollResponse::decode(&bytes)?;
        Credentials::store(join, previous, self.url(), token, answer.machine_id, answer.bearer)
    }

    pub async fn join(
        &self,
        state: &StateDir,
        hostname: &str,
        version: &str,
        show: impl FnOnce(&Code),
    ) -> Result<Credentials, Error> {
        self.try_join(state, hostname, version, |c| {
            show(c);
            Ok(())
        })
        .await
    }

    pub async fn try_join<'a>(
        &self,
        state: impl Into<JoinState<'a>>,
        hostname: &str,
        version: &str,
        show: impl FnOnce(&Code) -> Result<(), Error>,
    ) -> Result<Credentials, Error> {
        let join = state.into();
        let previous = join.machine()?;
        let (code, answer) = self
            .authorize(
                join.dir,
                hostname,
                version,
                Registration::Network,
                show,
                DeviceTokenResponse::decode,
            )
            .await?;
        Credentials::store(
            join,
            previous,
            self.url(),
            &code,
            answer.machine_id,
            answer.access_token,
        )
    }

    /// A device may have been removed while its daemon was stopped. In that
    /// case only a signed removal authorizes generating a fresh key on rejoin.
    pub async fn learn_removal(&self, state: &StateDir, current: &DeviceCredentials, version: &str) {
        if self.base != current.url || current.removed(state) {
            return;
        }
        let Ok(key) = Wireguard::load(state) else {
            return;
        };
        let Ok(identity) = current.identity(&key) else {
            return;
        };
        let Ok(Ok(Some(map))) = timeout(Duration::from_secs(10), self.device_map(&current.bearer, None, version)).await
        else {
            return;
        };
        if matches!(
            map.verify(&identity, abyss_core::now(), 0),
            Ok(abyss_protocol::VerifiedMap::Gone(_))
        ) {
            let _ = current.save_map(state, &map);
        }
    }

    pub async fn join_device(
        &self,
        state: &StateDir,
        hostname: &str,
        version: &str,
        show: impl FnOnce(&Code),
    ) -> Result<DeviceCredentials, Error> {
        self.try_join_device(state, hostname, version, |c| {
            show(c);
            Ok(())
        })
        .await
        .map(|(credentials, _)| credentials)
    }

    pub async fn try_join_device<'a>(
        &self,
        state: impl Into<JoinState<'a>>,
        hostname: &str,
        version: &str,
        show: impl FnOnce(&Code) -> Result<(), Error>,
    ) -> Result<(DeviceCredentials, DeviceInfo), Error> {
        let join = state.into();
        let pending = Wireguard::prepare(join)?;
        let public_key = URL_SAFE_NO_PAD.encode(pending.key.public_key());
        let (code, answer) = self
            .authorize(
                join.dir,
                hostname,
                version,
                Registration::Personal(public_key),
                show,
                DeviceEnrolled::decode,
            )
            .await?;
        let info = DeviceInfo::from_answer(&answer);
        let credentials = DeviceCredentials::store(join, self.url(), &code, answer, pending)?;
        Ok((credentials, info))
    }

    /// One installation, one code. Only an unregistered directory may take
    /// either kind of credential. Rejoins keep the original ownership.
    pub async fn try_join_any<'a>(
        &self,
        state: impl Into<JoinState<'a>>,
        hostname: &str,
        version: &str,
        show: impl FnOnce(&Code) -> Result<(), Error>,
    ) -> Result<Option<DeviceInfo>, Error> {
        let join = state.into();
        let previous = join.machine()?;
        if previous.is_some() {
            return self.try_join(join, hostname, version, show).await.map(|_| None);
        }
        let pending = Wireguard::for_choice(join)?;
        let key = URL_SAFE_NO_PAD.encode(pending.key.public_key());
        let (code, grant) = self
            .authorize(
                join.dir,
                hostname,
                version,
                Registration::Choice(key),
                show,
                Granted::decode,
            )
            .await?;
        match grant {
            Granted::Network(answer) => {
                Credentials::store(
                    join,
                    previous,
                    self.url(),
                    &code,
                    answer.machine_id,
                    answer.access_token,
                )?;
                Ok(None)
            }
            Granted::Personal(answer) => {
                let info = DeviceInfo::from_answer(&answer);
                DeviceCredentials::store(join, self.url(), &code, answer, pending)?;
                Ok(Some(info))
            }
        }
    }

    /// The machine bearer selects exactly one network device. This is a
    /// private state directory for its map, never the main registration.
    pub async fn network_mesh(
        &self,
        state: &StateDir,
        machine: &Credentials,
    ) -> Result<Option<DeviceCredentials>, Error> {
        if self.url() != machine.url {
            return Err(Error::Changed);
        }
        let join = state.into();
        let pending = Wireguard::prepare(join)?;
        let body = DeviceMeshRequest {
            public_key: URL_SAFE_NO_PAD.encode(pending.key.public_key()),
        }
        .encode()?;
        let req = self.post("devices/mesh", body).bearer_auth(&machine.bearer);
        let Some(bytes) = self.send(req, Expected::Poll, MAX_RESPONSE).await? else {
            return Ok(None);
        };
        let answer = DeviceEnrolled::decode(&bytes)?;
        // A bearer rotation is not authority to replace a pinned map signer.
        if let Ok(old) = DeviceCredentials::load(state)
            && !old.removed(state)
            && (old.url != self.url()
                || old.signer != answer.signer
                || old.network_id != answer.network.id
                || old.device_id != answer.device_id)
        {
            return Err(Error::Changed);
        }
        DeviceCredentials::store(join, self.url(), &machine.bearer, answer, pending).map(Some)
    }

    /// No server profile is requested until the local owner opts in.
    pub async fn personal_functions(&self, state: &StateDir, device: &DeviceCredentials) -> Result<Credentials, Error> {
        if self.url() != device.url {
            return Err(Error::Changed);
        }
        let join = JoinState::from(state);
        let previous = join.machine()?;
        let req = self.post("devices/functions", vec![]).bearer_auth(&device.bearer);
        let body = self
            .send(req, Expected::Document, MAX_RESPONSE)
            .await?
            .ok_or(Error::Enrollment)?;
        let answer = EnrollResponse::decode(&body)?;
        Credentials::store(
            join,
            previous,
            self.url(),
            &device.bearer,
            answer.machine_id,
            answer.bearer,
        )
    }

    async fn authorize<T>(
        &self,
        state: &StateDir,
        hostname: &str,
        version: &str,
        registration: Registration,
        show: impl FnOnce(&Code) -> Result<(), Error>,
        decode: fn(&[u8]) -> Result<T, abyss_protocol::Error>,
    ) -> Result<(String, T), Error> {
        let install_id = state.install_id()?;
        let mesh = matches!(registration, Registration::Personal(_));
        let choice = matches!(registration, Registration::Choice(_));
        let path = if mesh { "devices" } else { "enroll" };
        let base = format!("{}{PREFIX}/{path}", self.base);
        let oauth = BasicClient::new(ClientId::new("abyssd".into()))
            .set_device_authorization_url(
                DeviceAuthorizationUrl::new(format!("{base}/code")).map_err(|_| Error::Address)?,
            )
            .set_token_uri(TokenUrl::new(format!("{base}/token")).map_err(|_| Error::Address)?);
        let mut request = oauth
            .exchange_device_code()
            .add_extra_param("install_id", install_id.as_str())
            .add_extra_param("hostname", hostname)
            .add_extra_param("version", version);
        if let Registration::Choice(key) | Registration::Personal(key) = registration {
            request = request.add_extra_param("public_key", key);
        }
        let pending: StandardDeviceAuthorizationResponse = request
            .request_async(&|req| async {
                if mesh {
                    self.oauth_request(req, DeviceJoinCodeRequest::validate, DeviceJoinCode::decode)
                        .await
                } else {
                    self.oauth_request(req, DeviceCodeRequest::validate, DeviceCodeResponse::decode)
                        .await
                }
            })
            .await
            .map_err(|err| match err {
                RequestTokenError::Request(Error::Http { status: 404, .. }) if mesh => Error::NoMesh,
                RequestTokenError::Request(e) => e,
                _ => Error::Enrollment,
            })?;
        let uri = pending.verification_uri().as_str();
        let complete = pending.verification_uri_complete().ok_or(Error::Enrollment)?.secret();
        let secret = pending.device_code().secret();
        if !printable(uri)
            || !printable(complete)
            || (mesh && uri != complete)
            || uri.contains(secret)
            || complete.contains(secret)
        {
            return Err(Error::Enrollment);
        }
        show(&Code {
            verification_uri: if choice { uri.to_owned() } else { complete.clone() },
            user_code: pending.user_code().secret().clone(),
            expires_in: pending.expires_in().as_secs(),
        })?;

        // oauth2 applies RFC 8628 slow_down permanently. Transient HTTP
        // failures and connection backoff apply only until the next response.
        let interval = AtomicU64::new(pending.interval().as_secs());
        let lifetime = pending.expires_in();
        let answer = OnceLock::new();
        let save = |body: &[u8]| {
            let _ = answer.set(Ok(decode(body)?));
            Ok(())
        };
        let http = |req: HttpRequest| {
            let minimum = Duration::from_secs(interval.load(Ordering::Relaxed));
            let result = &answer;
            async move {
                let mut wait = minimum;
                loop {
                    let response = if mesh {
                        self.oauth_request(req.clone(), DeviceEnrollRequest::validate, save)
                            .await
                    } else {
                        self.oauth_request(req.clone(), DeviceTokenRequest::validate, save)
                            .await
                    };
                    wait = match response {
                        Ok(reply) => return Ok::<_, Error>(reply),
                        Err(Error::Transport) => 2 * wait.min(lifetime),
                        Err(Error::Http {
                            status: 429 | 500..=599,
                            retry_after,
                        }) => minimum.max(retry_after.unwrap_or_default()),
                        Err(err) => {
                            // Keep terminal errors local: oauth2 would retry an
                            // HTTP adapter error. An empty response stops polling.
                            let _ = result.set(Err(err));
                            return Ok(HttpResponse::default());
                        }
                    };
                    sleep(wait.min(lifetime)).await;
                }
            }
        };
        let pause = |delay: Duration| {
            interval.store(delay.as_secs(), Ordering::Relaxed);
            sleep(delay)
        };
        let poll = oauth
            .exchange_device_access_token(&pending)
            .add_extra_param("install_id", install_id.as_str())
            .request_async(&http, pause, None);
        let result = timeout(lifetime, poll).await.map_err(|_| Error::Expired)?;
        let answer = answer.into_inner().transpose()?;
        result.map_err(|err| match err {
            RequestTokenError::ServerResponse(e) => match e.error() {
                DeviceCodeErrorResponseType::AccessDenied => Error::Denied,
                DeviceCodeErrorResponseType::ExpiredToken => Error::Expired,
                _ => Error::Enrollment,
            },
            _ => Error::Enrollment,
        })?;
        Ok((pending.device_code().secret().clone(), answer.ok_or(Error::Enrollment)?))
    }

    /// Keep the configured CA, origin policy, timeouts and streaming body limit.
    async fn oauth_request<R: DeserializeOwned, T>(
        &self,
        request: HttpRequest,
        validate: fn(&R) -> Result<(), abyss_protocol::Error>,
        check: impl FnOnce(&[u8]) -> Result<T, abyss_protocol::Error>,
    ) -> Result<HttpResponse, Error> {
        if request.body().len() > MAX_REQUEST {
            return Err(Error::TooLarge);
        }
        validate(&serde_urlencoded::from_bytes(request.body()).map_err(|_| Error::Enrollment)?)?;
        let request = request.try_into().map_err(|_| Error::Enrollment)?;
        let mut response = self
            .execute(RequestBuilder::from_parts(self.http.client(), request))
            .await?;
        let status = response.status();
        if !matches!(status, StatusCode::OK | StatusCode::BAD_REQUEST) {
            return Err(Self::http_error(&response));
        }
        let headers = std::mem::take(response.headers_mut());
        let data = Self::read_body(response, MAX_RESPONSE, |_| true).await?;
        // Validate the wire document before oauth2 applies defaults or discards API fields.
        if status == StatusCode::BAD_REQUEST {
            NodeDeviceError::decode(&data)?;
        } else {
            check(&data)?;
        }
        let mut result = HttpResponse::new(data);
        *result.status_mut() = status;
        *result.headers_mut() = headers;
        Ok(result)
    }
}
