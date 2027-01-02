//! Only subscription names may serve HTTP. Extra names (Hysteria) may
//! answer a TLS-ALPN-01 challenge and retrieve the issued PEM pair.
use abyss_core::now;
use abyss_protocol::ReportEdge;
use std::{
    collections::{BTreeSet, HashMap},
    io,
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};
use tokio_rustls::rustls::{
    ServerConfig,
    server::{ClientHello, ResolvesServerCertUsingSni},
};
use weirdnet_tls::{ACME_TLS_ALPN, CertPair, Resolver, cert::certified_key, crypto_provider};
use zeroize::Zeroizing;

pub(super) fn invalid_cert() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, "invalid Edge TLS identity or hosts")
}

pub(super) struct Identity {
    pub cert: Vec<u8>,
    pub key: Zeroizing<Vec<u8>>,
    pub until: u64,
    pub renew: u64,
    config: Arc<ServerConfig>,
}

impl Identity {
    pub fn config(&self) -> &ServerConfig {
        &self.config
    }

    pub fn from_pem(hosts: &[String], cert: &[u8], key: &[u8]) -> io::Result<Self> {
        Self::new(
            hosts,
            CertPair {
                chain_pem: str::from_utf8(cert).map_err(|_| invalid_cert())?.into(),
                key_pem: str::from_utf8(key).map_err(|_| invalid_cert())?.into(),
            },
        )
    }

    pub fn new(hosts: &[String], pair: CertPair) -> io::Result<Self> {
        let parsed = certified_key(&pair);
        let key = Zeroizing::new(pair.key_pem.into_bytes());
        let (cert, info) = parsed.map_err(|_| invalid_cert())?;
        let time = SystemTime::now();
        if time < info.not_before || info.expired(time) {
            return Err(invalid_cert());
        }
        let until = info.not_after.duration_since(UNIX_EPOCH).unwrap_or_default().as_secs();
        let renew = until.saturating_sub((info.lifetime().as_secs() / 3).min(30 * 86400));
        // rustls validates the SAN of every configured name before publication.
        let mut resolver = ResolvesServerCertUsingSni::new();
        for host in hosts {
            resolver.add(host, (*cert).clone()).map_err(|_| invalid_cert())?;
        }
        let mut config = ServerConfig::builder_with_provider(crypto_provider())
            .with_safe_default_protocol_versions()
            .map_err(|_| invalid_cert())?
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(resolver));
        config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        Ok(Self {
            cert: pair.chain_pem.into_bytes(),
            key,
            until,
            renew,
            config: Arc::new(config),
        })
    }
}

#[derive(Default)]
pub(super) struct Hosts {
    pub names: BTreeSet<String>,
    pub certs: HashMap<String, Arc<Identity>>,
    pub challenges: HashMap<String, Arc<Resolver>>,
    pub problems: HashMap<String, &'static str>,
}

impl Hosts {
    pub fn new(hosts: &[String], cert: &[u8], key: &[u8]) -> io::Result<Self> {
        let mut state = Self::default();
        if hosts.is_empty() {
            return Err(invalid_cert());
        }
        let id = Arc::new(Identity::from_pem(hosts, cert, key)?);
        for name in hosts {
            if name != &name.to_ascii_lowercase() || !name.contains('.') || !state.names.insert(name.clone()) {
                return Err(invalid_cert());
            }
            state.certs.insert(name.clone(), id.clone());
        }
        Ok(state)
    }

    /// Keep a subscription's ClientHello away from fallback services even
    /// while the first certificate is pending.
    pub fn owns(&self, hello: &ClientHello<'_>) -> bool {
        hello
            .server_name()
            .is_some_and(|s| self.names.contains(&s.to_ascii_lowercase()))
            || self.select(hello).is_some()
    }

    pub fn select(&self, hello: &ClientHello<'_>) -> Option<(Arc<ServerConfig>, bool)> {
        let host = hello.server_name()?.to_ascii_lowercase();
        if hello
            .alpn()
            .is_some_and(|mut names| names.next() == Some(ACME_TLS_ALPN) && names.next().is_none())
        {
            let resolver = self.challenges.get(&host).filter(|r| r.has_alpn(&host))?;
            return Some((resolver.challenge_config().ok()?, true));
        }
        if !self.names.contains(&host) {
            return None;
        }
        self.identity(&host).map(|id| (id.config.clone(), false))
    }

    pub fn identity(&self, name: &str) -> Option<&Arc<Identity>> {
        self.certs.get(name).filter(|cert| cert.until > now())
    }

    pub fn report(&self) -> Vec<ReportEdge> {
        self.names
            .iter()
            .map(|name| ReportEdge {
                host: name.clone(),
                until: self.identity(name).map_or(0, |cert| cert.until),
                problem: self.problems.get(name).copied().unwrap_or_default().to_owned(),
            })
            .collect()
    }
}
