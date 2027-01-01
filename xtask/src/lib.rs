//! Native artifacts named for the panel's /agent routes.
#![forbid(unsafe_code)]

use sha2::{Digest, Sha256};
use std::{
    env,
    fs::{self, File},
    io::{self, Write},
    path::Path,
};
use tempfile::{NamedTempFile, TempPath};

const TARGETS: [(&str, &str); 5] = [
    ("x86_64-apple-darwin", "abyssd-darwin-amd64"),
    ("aarch64-apple-darwin", "abyssd-darwin-arm64"),
    ("x86_64-unknown-linux-musl", "abyssd-linux-amd64"),
    ("aarch64-unknown-linux-musl", "abyssd-linux-arm64"),
    ("x86_64-pc-windows-msvc", "abyssd-windows-amd64.exe"),
];

/// The driver of the network interfaces on Windows. WireGuard signs and
/// publishes it, and the agent works with no other file.
pub const WINTUN: &str = "wintun-windows-amd64.dll";
pub const WINTUN_SHA256: &str = "e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce";

pub fn target_name(target: &str) -> io::Result<&'static str> {
    TARGETS
        .iter()
        .find_map(|&(triple, name)| (target == triple).then_some(name))
        .ok_or_else(|| {
            io::Error::other(
                "expected x86_64-pc-windows-msvc, or an x86_64 or aarch64 target for apple-darwin or unknown-linux-musl",
            )
        })
}

pub fn native_name() -> io::Result<String> {
    let (os, end) = match env::consts::OS {
        "linux" => ("linux", ""),
        "macos" => ("darwin", ""),
        "windows" => ("windows", ".exe"),
        _ => return Err(io::Error::other("the agent supports Linux, macOS and Windows")),
    };
    let arch = match env::consts::ARCH {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        _ => return Err(io::Error::other("the agent supports amd64 and arm64")),
    };
    Ok(format!("abyssd-{os}-{arch}{end}"))
}

/// Nobody can read a half-written file under its final name.
fn publish(draft: TempPath, path: &Path) -> io::Result<()> {
    draft.persist(path).map_err(Into::into)
}

/// Publish the driver after a check that it is the one that we know.
pub fn wintun(file: &Path, dir: &Path) -> io::Result<()> {
    if format!("{:x}", Sha256::digest(fs::read(file)?)) != WINTUN_SHA256 {
        return Err(io::Error::other(
            "expected wintun/bin/amd64/wintun.dll of https://www.wintun.net/builds/wintun-0.14.1.zip",
        ));
    }
    package(file, dir, WINTUN)
}

/// Write the binary before publishing its checksum. Rehash existing binaries
/// for other platforms, excluding unrelated files and symbolic links.
pub fn package(binary: &Path, dir: &Path, name: &str) -> io::Result<()> {
    if name != WINTUN && !TARGETS.iter().any(|&(_, file)| file == name) {
        return Err(io::Error::other("invalid agent filename"));
    }
    fs::create_dir_all(dir)?;
    // Windows cannot lock a directory.
    #[cfg(windows)]
    let lock = File::create(dir.join(".lock"))?;
    #[cfg(not(windows))]
    let lock = File::open(dir)?;
    lock.lock()?;
    let mut temp = NamedTempFile::new_in(dir)?;
    let mut source = File::open(binary)?;
    io::copy(&mut source, temp.as_file_mut())?;
    temp.as_file().set_permissions(source.metadata()?.permissions())?;
    temp.as_file().sync_all()?;
    // Close the writer before the new executable becomes visible. A
    // concurrent exec on Linux can otherwise fail with ETXTBSY.
    publish(temp.into_temp_path(), &dir.join(name))?;
    let mut manifest = NamedTempFile::new_in(dir)?;
    for entry in TARGETS.iter().map(|&(_, name)| name).chain([WINTUN]) {
        let path = dir.join(entry);
        match path.symlink_metadata() {
            Ok(meta) if meta.is_file() => {}
            Ok(_) => continue,
            Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
            Err(err) => return Err(err),
        }
        let mut hash = Sha256::new();
        io::copy(&mut File::open(path)?, &mut hash)?;
        writeln!(manifest, "{:x}  {entry}", hash.finalize())?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        manifest.as_file().set_permissions(fs::Permissions::from_mode(0o644))?;
    }
    manifest.as_file().sync_all()?;
    publish(manifest.into_temp_path(), &dir.join("SHA256SUMS"))?;
    lock.sync_all()
}
