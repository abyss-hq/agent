//! Systems on which the host owns the DNS, as Android does.
use super::Link;
use anyhow::Result;

pub(super) async fn apply(_: &Link) -> Result<()> {
    Ok(())
}

pub(super) async fn remove() -> Result<()> {
    Ok(())
}
