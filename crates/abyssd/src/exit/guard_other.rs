//! Other systems have no kill switch, and so cannot select an exit.
use super::Interface;
use abyss_core::StateDir;
use anyhow::{Result, bail};
use std::sync::Arc;
use tun_rs::AsyncDevice;

pub enum Guard {}

impl Guard {
    pub async fn open(_: &StateDir, _: u32, _: u16, _: bool) -> Result<Self> {
        bail!("An internet exit requires Linux, macOS or Windows")
    }
    pub fn tun(&self) -> Arc<AsyncDevice> {
        match *self {}
    }
    pub async fn set_mesh(&mut self, _: Option<Interface>) -> Result<()> {
        match *self {}
    }
    pub async fn changed(&self) {
        match *self {}
    }
    pub async fn verify(&mut self) -> Result<()> {
        match *self {}
    }
    pub async fn leave(self) -> Result<()> {
        match self {}
    }
    pub async fn close(&mut self) -> Result<()> {
        match *self {}
    }
}

pub async fn protect(_: &StateDir, _: u32) -> Result<()> {
    Ok(())
}
pub async fn recover(_: &StateDir, _: u32) -> Result<()> {
    Ok(())
}
