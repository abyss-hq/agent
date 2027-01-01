//! Named pipes that only some accounts can open.
use crate::acl::{Account, Descriptor};
use std::{
    ffi::OsStr,
    io,
    os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle},
    ptr::null_mut,
};
use tokio::net::windows::named_pipe::{NamedPipeServer, ServerOptions};
use windows_sys::Win32::{
    Security::{
        GetTokenInformation, IsWellKnownSid, RevertToSelf, SID_AND_ATTRIBUTES, TOKEN_GROUPS, TOKEN_QUERY, TokenGroups,
        WinBuiltinAdministratorsSid,
    },
    System::{
        Pipes::ImpersonateNamedPipeClient,
        Threading::{GetCurrentThread, OpenThreadToken},
    },
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Clients {
    /// Administrators, or also this account if it is not one.
    Private,
    /// Also everybody who is logged in to this computer.
    Desktop,
}

/// All instances of the pipe at once. A client can add an instance of its own
/// as long as there are fewer, and would then receive requests of others.
pub fn listen(name: impl AsRef<OsStr>, clients: Clients, instances: usize) -> io::Result<Vec<NamedPipeServer>> {
    let mut entries = Account::current()?.entries("");
    if clients == Clients::Desktop {
        entries += "(A;;FRFW;;;IU)";
    }
    let descriptor = Descriptor::new(&format!("D:P{entries}"))?;
    (0..instances)
        .map(|at| {
            let mut attributes = descriptor.attributes();
            // SAFETY: the attributes and their descriptor outlive the call.
            unsafe {
                ServerOptions::new()
                    .first_pipe_instance(at == 0)
                    .max_instances(instances)
                    .reject_remote_clients(true)
                    .create_with_security_attributes_raw(name.as_ref(), (&raw mut attributes).cast())
            }
        })
        .collect()
}

/// Whether the account at the other end is an administrator, also without
/// its rights in effect. Call this after the first bytes have arrived:
/// the system does not know the account before.
pub fn client_is_administrator(pipe: &NamedPipeServer) -> io::Result<bool> {
    let mut token = null_mut();
    // SAFETY: the pipe is open. The thread takes its own account back before
    // it does anything else, and the token is owned from here on.
    let token = unsafe {
        if ImpersonateNamedPipeClient(pipe.as_raw_handle()) == 0 {
            return Err(io::Error::last_os_error());
        }
        let opened = OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, 1, &mut token);
        let error = io::Error::last_os_error();
        if RevertToSelf() == 0 {
            // Nothing may continue under somebody else's account.
            std::process::abort();
        }
        if opened == 0 {
            return Err(error);
        }
        OwnedHandle::from_raw_handle(token)
    };
    let mut size = 0;
    // SAFETY: the first call only asks for the size. The second one has a
    // buffer of it, aligned for the list and the SIDs inside.
    unsafe {
        GetTokenInformation(token.as_raw_handle(), TokenGroups, null_mut(), 0, &mut size);
        let mut buffer = vec![0_u64; (size as usize).div_ceil(8)];
        if GetTokenInformation(
            token.as_raw_handle(),
            TokenGroups,
            buffer.as_mut_ptr().cast(),
            size,
            &mut size,
        ) == 0
        {
            return Err(io::Error::last_os_error());
        }
        let list = buffer.as_ptr().cast::<TOKEN_GROUPS>();
        let groups = std::slice::from_raw_parts(
            (&raw const (*list).Groups).cast::<SID_AND_ATTRIBUTES>(),
            (*list).GroupCount as usize,
        );
        Ok(groups
            .iter()
            .any(|group| IsWellKnownSid(group.Sid, WinBuiltinAdministratorsSid) != 0))
    }
}
