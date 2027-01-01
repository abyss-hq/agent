//! Mesh follows the routes of other systems, whoever they belong to.
use super::Tunnel;
use std::net::IpAddr;

pub(crate) struct Routes;

impl Routes {
    pub fn read() -> anyhow::Result<Self> {
        Ok(Self)
    }

    pub fn tunnel(&self, _: IpAddr) -> Option<Tunnel> {
        None
    }
}
