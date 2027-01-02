//! Calls to Windows that have no maintained safe crate. The rest of the agent
//! contains no `unsafe` for this system, so keep this crate small and the
//! interface of every function free of pointers and handles.
#![cfg(windows)]
#![deny(unsafe_op_in_unsafe_fn, clippy::undocumented_unsafe_blocks)]

pub mod acl;
pub mod net;
pub mod pipe;
pub mod service;

use std::{
    ffi::OsStr,
    fs::File,
    io,
    os::windows::{ffi::OsStrExt, io::IntoRawHandle},
    path::PathBuf,
    ptr::null_mut,
};
use windows_sys::{
    Win32::{
        Storage::FileSystem::GetDiskFreeSpaceExW,
        System::{
            Com::CoTaskMemFree,
            Console::{STD_ERROR_HANDLE, SetStdHandle},
            Power::{
                POWER_PLATFORM_ROLE_V2, PlatformRoleDesktop, PlatformRoleEnterpriseServer, PlatformRoleMobile,
                PlatformRolePerformanceServer, PlatformRoleSOHOServer, PlatformRoleSlate, PlatformRoleWorkstation,
                PowerDeterminePlatformRoleEx,
            },
        },
        UI::Shell::{FOLDERID_ProgramData, FOLDERID_ProgramFiles, KF_FLAG_DEFAULT, SHGetKnownFolderPath},
    },
    core::GUID,
};

fn wide(text: impl AsRef<OsStr>) -> Vec<u16> {
    text.as_ref().encode_wide().chain([0]).collect()
}

/// # Safety
/// `text` must point to a string that ends with a zero.
unsafe fn string(text: *const u16) -> String {
    let mut len = 0;
    // SAFETY: the caller guarantees the final zero.
    while unsafe { *text.add(len) } != 0 {
        len += 1;
    }
    // SAFETY: all of these characters precede it.
    String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(text, len) })
}

/// Ask the system, not the environment, which a user can change.
fn known_folder(id: &GUID) -> Option<PathBuf> {
    let mut path = null_mut();
    // SAFETY: `path` receives a string that the next lines read and free.
    unsafe {
        let found = SHGetKnownFolderPath(id, KF_FLAG_DEFAULT as u32, null_mut(), &mut path) >= 0;
        let text = found.then(|| string(path));
        CoTaskMemFree(path.cast());
        text.map(PathBuf::from)
    }
}

/// `C:\ProgramData` on most computers.
pub fn program_data() -> PathBuf {
    known_folder(&FOLDERID_ProgramData).unwrap_or_else(|| r"C:\ProgramData".into())
}

/// All bytes of the disk with the system, and those that are free.
pub fn system_disk() -> io::Result<(u64, u64)> {
    let path = wide(program_data());
    let (mut free, mut total) = (0, 0);
    // SAFETY: the path ends with a zero, and both results are valid for the call.
    if unsafe { GetDiskFreeSpaceExW(path.as_ptr(), &mut free, &mut total, null_mut()) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok((total, free))
}

/// What the maker of the computer says that it is. Empty when it says nothing.
pub fn form() -> &'static str {
    // SAFETY: the call takes a number and returns one.
    let role = unsafe { PowerDeterminePlatformRoleEx(POWER_PLATFORM_ROLE_V2) };
    #[allow(non_upper_case_globals)]
    match role {
        PlatformRoleDesktop | PlatformRoleWorkstation => "desktop",
        PlatformRoleMobile => "laptop",
        PlatformRoleSlate => "tablet",
        PlatformRoleEnterpriseServer | PlatformRoleSOHOServer | PlatformRolePerformanceServer => "server",
        _ => "",
    }
}

/// `C:\Program Files` on most computers.
pub fn program_files() -> PathBuf {
    known_folder(&FOLDERID_ProgramFiles).unwrap_or_else(|| r"C:\Program Files".into())
}

/// A service has no console. The standard library looks the handle up for
/// every message, so this also covers what other threads write.
pub fn redirect_stderr(file: File) -> io::Result<()> {
    // SAFETY: the process owns the handle from here on and never closes it.
    if unsafe { SetStdHandle(STD_ERROR_HANDLE, file.into_raw_handle()) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}
