//! Access to files and pipes of the agent: for the system, administrators and,
//! when somebody starts the agent by hand, for this person.
use crate::{string, wide};
use std::{
    fs, io,
    os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle},
    path::Path,
    ptr::null_mut,
};
use windows_sys::Win32::{
    Foundation::{ERROR_ALREADY_EXISTS, ERROR_SUCCESS, LocalFree},
    Security::{
        ACCESS_ALLOWED_ACE, ACE_HEADER, ACL,
        Authorization::{
            ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, GetNamedSecurityInfoW,
            SDDL_REVISION_1, SE_FILE_OBJECT,
        },
        DACL_SECURITY_INFORMATION, GetAce, GetTokenInformation, OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID,
        SECURITY_ATTRIBUTES, TOKEN_ELEVATION, TOKEN_QUERY, TOKEN_USER, TokenElevation, TokenUser,
    },
    Storage::FileSystem::CreateDirectoryW,
    System::Threading::{GetCurrentProcess, OpenProcessToken},
};

const SYSTEM: &str = "S-1-5-18";
const ADMINISTRATORS: &str = "S-1-5-32-544";
const ACCESS_ALLOWED: u8 = 0;
const ACCESS_DENIED: u8 = 1;

/// A security descriptor from its text form.
pub(crate) struct Descriptor(PSECURITY_DESCRIPTOR);

impl Descriptor {
    pub(crate) fn new(sddl: &str) -> io::Result<Self> {
        let text = wide(sddl);
        let mut descriptor = null_mut();
        // SAFETY: both pointers are valid for the call. The result is freed in `drop`.
        let done = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                text.as_ptr(),
                SDDL_REVISION_1,
                &mut descriptor,
                null_mut(),
            )
        };
        if done == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self(descriptor))
    }

    /// Valid for as long as this descriptor.
    pub(crate) fn attributes(&self) -> SECURITY_ATTRIBUTES {
        SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: self.0,
            bInheritHandle: 0,
        }
    }
}

impl Drop for Descriptor {
    fn drop(&mut self) {
        // SAFETY: the system has allocated it for us.
        unsafe { LocalFree(self.0) };
    }
}

/// # Safety
/// `sid` must point to a valid SID.
unsafe fn name(sid: PSID) -> io::Result<String> {
    let mut text = null_mut();
    // SAFETY: the caller guarantees the SID, and the text is freed after the copy.
    unsafe {
        if ConvertSidToStringSidW(sid, &mut text) == 0 {
            return Err(io::Error::last_os_error());
        }
        let name = string(text);
        LocalFree(text.cast());
        Ok(name)
    }
}

pub(crate) struct Account {
    pub sid: String,
    /// Has the rights of an administrator in effect.
    pub elevated: bool,
}

impl Account {
    /// Of this process.
    pub(crate) fn current() -> io::Result<Self> {
        let mut token = null_mut();
        // SAFETY: the process handle is a constant, and the token is owned from here on.
        let token = unsafe {
            if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
                return Err(io::Error::last_os_error());
            }
            OwnedHandle::from_raw_handle(token)
        };
        let mut size = 0;
        // A SID has at most 68 bytes. Use words to align the structure.
        let mut user = [0_u64; 16];
        let mut elevation = TOKEN_ELEVATION { TokenIsElevated: 0 };
        // SAFETY: both buffers have the size that the calls are told, and the
        // SID that the first one points to lies in the same buffer.
        unsafe {
            if GetTokenInformation(
                token.as_raw_handle(),
                TokenUser,
                user.as_mut_ptr().cast(),
                size_of_val(&user) as u32,
                &mut size,
            ) == 0
                || GetTokenInformation(
                    token.as_raw_handle(),
                    TokenElevation,
                    (&raw mut elevation).cast(),
                    size_of_val(&elevation) as u32,
                    &mut size,
                ) == 0
            {
                return Err(io::Error::last_os_error());
            }
            Ok(Self {
                sid: name((*user.as_ptr().cast::<TOKEN_USER>()).User.Sid)?,
                elevated: elevation.TokenIsElevated != 0,
            })
        }
    }

    /// Entries for everybody who may use what this process creates.
    pub(crate) fn entries(&self, flags: &str) -> String {
        let mut text = format!("(A;{flags};FA;;;SY)(A;{flags};FA;;;BA)");
        if !self.elevated {
            text += &format!("(A;{flags};FA;;;{})", self.sid);
        }
        text
    }
}

/// Whether this process can manage the service.
pub fn elevated() -> bool {
    Account::current().is_ok_and(|account| account.elevated)
}

/// Creates the directory unless it exists. Files in it inherit its access.
pub fn create_private_dir(path: &Path) -> io::Result<()> {
    if let Some(parent) = path.parent().filter(|parent| !parent.as_os_str().is_empty()) {
        fs::create_dir_all(parent)?;
    }
    let account = Account::current()?;
    let owner = if account.elevated { "O:BA" } else { "" };
    let descriptor = Descriptor::new(&format!("{owner}D:P{}", account.entries("OICI")))?;
    let text = wide(path);
    // SAFETY: the path ends with a zero, and the descriptor outlives the call.
    if unsafe { CreateDirectoryW(text.as_ptr(), &descriptor.attributes()) } == 0 {
        let error = io::Error::last_os_error();
        if error.raw_os_error() != Some(ERROR_ALREADY_EXISTS as i32) {
            return Err(error);
        }
    }
    Ok(())
}

/// Whether only the system, administrators and this account can use the
/// file or directory. Anybody can create a directory in `C:\ProgramData`, so
/// its owner counts too: an owner can always give out more access.
pub fn is_private(path: &Path) -> io::Result<bool> {
    let account = Account::current()?;
    let trusted = |sid: &str| sid == SYSTEM || sid == ADMINISTRATORS || sid == account.sid;
    let text = wide(path);
    let mut owner = null_mut();
    let mut list: *mut ACL = null_mut();
    let mut descriptor = null_mut();
    // SAFETY: the path ends with a zero and the results are valid until the descriptor is freed.
    let code = unsafe {
        GetNamedSecurityInfoW(
            text.as_ptr(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &mut owner,
            null_mut(),
            &mut list,
            null_mut(),
            &mut descriptor,
        )
    };
    if code != ERROR_SUCCESS {
        return Err(io::Error::from_raw_os_error(code as i32));
    }
    let _descriptor = Descriptor(descriptor);
    // SAFETY: the system has returned a valid owner.
    if !trusted(&unsafe { name(owner) }?) {
        return Ok(false);
    }
    // Without a list everybody has access.
    if list.is_null() {
        return Ok(false);
    }
    // SAFETY: not null, and valid like the owner.
    for at in 0..unsafe { (*list).AceCount } {
        let mut entry = null_mut();
        // SAFETY: the index is below the count of the same list.
        if unsafe { GetAce(list, at.into(), &mut entry) } == 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: every entry starts with this header.
        let kind = unsafe { (*entry.cast::<ACE_HEADER>()).AceType };
        let sid = match kind {
            ACCESS_DENIED => continue,
            // SAFETY: an entry of this kind ends with the SID.
            ACCESS_ALLOWED => unsafe { name((&raw mut (*entry.cast::<ACCESS_ALLOWED_ACE>()).SidStart).cast())? },
            _ => return Ok(false),
        };
        if !trusted(&sid) {
            return Ok(false);
        }
    }
    Ok(true)
}
