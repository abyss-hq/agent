//! Connections to the panel, which a selected exit must not carry.
use crate::POST_TIMEOUT;
use reqwest::{Certificate, Client, redirect};
use std::{net::IpAddr, time::Duration};

fn builder(roots: Option<&[Certificate]>, from: Option<IpAddr>) -> reqwest::ClientBuilder {
    let mut builder = Client::builder()
        .use_rustls_tls()
        .no_proxy()
        .redirect(redirect::Policy::none())
        .connect_timeout(Duration::from_secs(10))
        .timeout(POST_TIMEOUT)
        .local_address(from)
        .min_tls_version(reqwest::tls::Version::TLS_1_2);
    if let Some(certs) = roots {
        builder = builder.tls_built_in_root_certs(false);
        for cert in certs {
            builder = builder.add_root_certificate(cert.clone());
        }
    }
    builder
}

#[cfg(not(windows))]
#[derive(Clone)]
pub struct Http(Client);

#[cfg(not(windows))]
impl Http {
    pub fn new(roots: Option<Vec<Certificate>>) -> reqwest::Result<Self> {
        Ok(Self(builder(roots.as_deref(), None).build()?))
    }

    #[cfg(unix)]
    pub fn via_socket(roots: Option<Vec<Certificate>>, socket: &std::path::Path) -> reqwest::Result<Self> {
        Ok(Self(builder(roots.as_deref(), None).unix_socket(socket).build()?))
    }

    pub fn client(&self) -> Client {
        self.0.clone()
    }
}

/// Windows sends a packet only through the card that has its source address.
/// The client can set that address but not the card.
#[cfg(windows)]
#[derive(Clone)]
pub struct Http {
    roots: std::sync::Arc<Option<Vec<Certificate>>>,
    current: std::sync::Arc<std::sync::Mutex<(Option<IpAddr>, Client)>>,
}

#[cfg(windows)]
impl Http {
    pub fn new(roots: Option<Vec<Certificate>>) -> reqwest::Result<Self> {
        let client = builder(roots.as_deref(), None).build()?;
        Ok(Self {
            roots: roots.into(),
            current: std::sync::Mutex::new((None, client)).into(),
        })
    }

    pub fn client(&self) -> Client {
        let uplink = abyss_core::uplink::current().unwrap_or_default();
        let from = (uplink.v4.map(|card| card.address.into())).or(uplink.v6.map(|card| card.address.into()));
        let mut current = self.current.lock().unwrap();
        if current.0 != from
            && let Ok(client) = builder(self.roots.as_deref(), from).build()
        {
            *current = (from, client);
        }
        current.1.clone()
    }
}
