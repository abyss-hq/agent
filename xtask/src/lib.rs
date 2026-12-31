//! Native artifacts named for the panel's /agent routes.
#![forbid(unsafe_code)]

use sha2::{Digest, Sha256};
use std::{
    env,
    fs::{self, File},
    io::{self, Write},
    path::Path,
};
use tempfile::NamedTempFile;

const TARGETS: [(&str, &str); 4] = [
    ("x86_64-apple-darwin", "abyssd-darwin-amd64"),
    ("aarch64-apple-darwin", "abyssd-darwin-arm64"),
    ("x86_64-unknown-linux-musl", "abyssd-linux-amd64"),
    ("aarch64-unknown-linux-musl", "abyssd-linux-arm64"),
];

pub fn target_name(target: &str) -> io::Result<&'static str> {
    TARGETS
        .iter()
        .find_map(|&(triple, name)| (target == triple).then_some(name))
        .ok_or_else(|| io::Error::other("expected an x86_64 or aarch64 target for apple-darwin or unknown-linux-musl"))
}

pub fn native_name() -> io::Result<String> {
    let os = match env::consts::OS {
        "linux" => "linux",
        "macos" => "darwin",
        _ => return Err(io::Error::other("the agent supports Linux and macOS")),
    };
    let arch = match env::consts::ARCH {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        _ => return Err(io::Error::other("the agent supports amd64 and arm64")),
    };
    Ok(format!("abyssd-{os}-{arch}"))
}

/// Write the binary before publishing its checksum. Rehash existing binaries
/// for other platforms, excluding unrelated files and symbolic links.
pub fn package(binary: &Path, dir: &Path, name: &str) -> io::Result<()> {
    if !TARGETS.iter().any(|&(_, file)| file == name) {
        return Err(io::Error::other("invalid agent filename"));
    }
    fs::create_dir_all(dir)?;
    let lock = File::open(dir)?;
    lock.lock()?;
    let mut temp = NamedTempFile::new_in(dir)?;
    let mut source = File::open(binary)?;
    io::copy(&mut source, temp.as_file_mut())?;
    temp.as_file().set_permissions(source.metadata()?.permissions())?;
    temp.as_file().sync_all()?;
    // Close the writer before the new executable becomes visible. A
    // concurrent exec on Linux can otherwise fail with ETXTBSY.
    temp.into_temp_path().persist(dir.join(name))?;
    let mut manifest = NamedTempFile::new_in(dir)?;
    for (_, entry) in TARGETS {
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
    manifest.persist(dir.join("SHA256SUMS"))?;
    lock.sync_all()
}
