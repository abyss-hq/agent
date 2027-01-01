//! Optional desktop listener. Failure here must never prevent Mesh,
//! the private admin listener or the kill switch from starting.
use super::endpoint::Handler;
use abyss_ipc::{
    DESKTOP_SOCKET,
    server::{Peer, Permission, Server},
};
use anyhow::{Result, ensure};
use std::{
    fs,
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::Path,
};
#[cfg(target_os = "linux")]
use zbus_polkit::policykit1::{AuthorityProxy, CheckAuthorizationFlags as Flags, Subject};
#[cfg(target_os = "linux")]
use {anyhow::Context, std::sync::Arc, tokio::sync::Mutex, zbus::Connection};

pub(super) fn bind(handler: Handler) -> Result<Option<Server>> {
    let path = Path::new(DESKTOP_SOCKET);
    let directory = path.parent().unwrap();
    // Only the device unit creates this dedicated systemd runtime directory.
    // Old installations and hand-run agents keep just the private socket.
    #[cfg(target_os = "linux")]
    if !directory.try_exists()? {
        return Ok(None);
    }
    #[cfg(target_os = "macos")]
    {
        use std::os::unix::fs::DirBuilderExt;
        // /var/run is root-owned and cleared on reboot. launchd sets umask 077.
        ensure!(rustix::process::geteuid().is_root(), "Expected the system agent");
        fs::DirBuilder::new().recursive(true).mode(0o700).create(directory)?;
    }
    let meta = fs::symlink_metadata(directory)?;
    ensure!(
        meta.is_dir() && meta.uid() == rustix::process::geteuid().as_raw() && meta.mode() & 0o022 == 0,
        "Invalid desktop socket directory"
    );
    let listener = Server::bind_desktop(path, handler)?;
    fs::set_permissions(directory, fs::Permissions::from_mode(0o711))?;
    Ok(Some(listener))
}

/// Reuse the bus connection, never a cached authorization. The lock is
/// released before asking polkit, so one prompt does not block status reads.
#[cfg(target_os = "linux")]
#[derive(Clone, Default)]
pub(super) struct Policy(Arc<Mutex<Option<Connection>>>);

#[cfg(target_os = "linux")]
impl Policy {
    async fn bus(&self) -> Result<Connection> {
        let mut bus = self.0.lock().await;
        if let Some(connected) = &*bus
            && !connected.is_closed()
        {
            return Ok(connected.clone());
        }
        Ok(bus.insert(Connection::system().await?).clone())
    }

    pub(super) async fn check(&self, peer: &Peer, permission: Permission) -> Result<bool> {
        if !Path::new("/usr/share/polkit-1/actions/net.abyss.agent.policy").is_file() {
            return Ok(false);
        }
        let uid = peer.credentials.uid().cast_signed();
        let subject = match &peer.pidfd {
            Some(fd) => Subject::new_for_owner(fd, uid),
            None => {
                let pid = peer.credentials.pid().context("No peer PID")?;
                Subject::new_for_pid(pid.try_into()?, None, Some(uid))?
            }
        };
        let (action, flags) = match permission {
            Permission::View => ("net.abyss.agent.view", Flags::empty()),
            Permission::Control => ("net.abyss.agent.control", Flags::ALLOW_USER_INTERACTION),
        };
        let authority = AuthorityProxy::new(&self.bus().await?).await?;
        let answer = authority
            .check_authorization(&subject, action, &Default::default(), flags, "")
            .await?;
        Ok(answer.is_authorized)
    }
}

#[cfg(target_os = "macos")]
#[derive(Clone, Default)]
pub(super) struct Policy {}

#[cfg(target_os = "macos")]
impl Policy {
    pub(super) async fn check(&self, peer: &Peer, permission: Permission) -> Result<bool> {
        use nix::unistd::{Group, Uid, User};

        // getpeereid supplies the uid. Check console ownership for every
        // request, including after fast user switching or logout.
        let uid = peer.credentials.uid();
        if uid == 0 || uid != fs::metadata("/dev/console")?.uid() {
            return Ok(false);
        }
        if permission == Permission::View {
            return Ok(true);
        }
        // Only a local administrator may change the persistent kill switch.
        // Directory Services may block, so keep it off the runtime workers.
        tokio::task::spawn_blocking(move || {
            let Some(user) = User::from_uid(Uid::from_raw(uid))? else {
                return Ok(false);
            };
            let Some(admin) = Group::from_name("admin")? else {
                return Ok(false);
            };
            Ok((user.gid == admin.gid || admin.mem.contains(&user.name)) && uid == fs::metadata("/dev/console")?.uid())
        })
        .await?
    }
}
