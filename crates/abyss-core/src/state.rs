#[cfg(unix)]
use rustix::fs::OFlags;
#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, fchown};
#[cfg(windows)]
use std::os::windows::fs::OpenOptionsExt;
use std::{
    fs::{self, File},
    io::{self, Read, Write},
    path::{Path, PathBuf},
};
use tempfile::Builder;
use uuid::Uuid;

const MAX_FILE: u64 = 64 << 20;
const TEMP_CHARS: usize = 12;
/// Windows cannot lock a directory, so this file stands for it.
#[cfg(windows)]
const LOCK: &str = ".lock";
/// Open a link itself instead of its target.
#[cfg(windows)]
const OPEN_REPARSE_POINT: u32 = 0x0020_0000;

/// Private, crash-safe state shared by a running daemon and the join command.
/// Local read-modify-write operations can be serialized by keeping lock()'s
/// handle alive across them. Never keep the lock across network I/O.
#[derive(Clone)]
pub struct StateDir(PathBuf);

fn invalid(why: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, why)
}

/// A certificate of this device for its own name in the Mesh.
pub fn is_device_certificate(file: &str) -> bool {
    file.strip_prefix("expose-")
        .is_some_and(|digest| digest.len() == 64 && digest.bytes().all(|c| c.is_ascii_hexdigit()))
}

impl StateDir {
    pub fn open(path: impl AsRef<Path>) -> io::Result<Self> {
        let path = path.as_ref();
        // Never change permissions on an existing directory chosen by the caller.
        #[cfg(unix)]
        fs::DirBuilder::new().mode(0o700).recursive(true).create(path)?;
        #[cfg(windows)]
        abyss_win::acl::create_private_dir(path)?;
        let meta = path.symlink_metadata()?;
        if !meta.is_dir() {
            return Err(invalid("state path must be a real directory"));
        }
        #[cfg(unix)]
        if meta.mode() & 0o077 != 0 {
            return Err(invalid("state directory must be private (mode 0700)"));
        }
        #[cfg(windows)]
        if !abyss_win::acl::is_private(path)? {
            return Err(invalid(
                "state directory must be private (owner and access: SYSTEM and Administrators)",
            ));
        }
        Ok(Self(path.to_owned()))
    }

    fn file(&self, name: &str) -> io::Result<PathBuf> {
        if Path::new(name).file_name().is_none_or(|part| part != name) {
            return Err(invalid("invalid state file name"));
        }
        Ok(self.0.join(name))
    }

    pub fn subdir(&self, name: &str) -> io::Result<Self> {
        Self::open(self.file(name)?)
    }

    /// List ordinary files only. Skip links, directories and names that
    /// cannot be passed back to this API without a lossy conversion.
    pub fn files(&self) -> io::Result<Vec<String>> {
        let mut files = Vec::new();
        for entry in fs::read_dir(&self.0)? {
            let entry = entry?;
            if entry.file_type()?.is_file()
                && let Ok(name) = entry.file_name().into_string()
            {
                #[cfg(windows)]
                if name == LOCK {
                    continue;
                }
                files.push(name);
            }
        }
        Ok(files)
    }

    pub fn lock(&self) -> io::Result<File> {
        #[cfg(unix)]
        let lock = File::open(&self.0)?;
        #[cfg(windows)]
        let lock = File::options()
            .create(true)
            .truncate(false)
            .write(true)
            .custom_flags(OPEN_REPARSE_POINT)
            .open(self.0.join(LOCK))?;
        lock.lock()?;
        Ok(lock)
    }

    /// Hold a lock file for as long as the returned handle lives, also
    /// across network I/O. None means that another process holds it.
    pub fn claim(&self, name: &str, create: bool) -> io::Result<Option<File>> {
        if create && self.open_file(name)?.is_none() {
            self.write(name, b"")?;
        }
        let file = self.open_file(name)?.ok_or(io::ErrorKind::NotFound)?;
        match file.try_lock() {
            Ok(()) => Ok(Some(file)),
            Err(fs::TryLockError::WouldBlock) => Ok(None),
            Err(fs::TryLockError::Error(err)) => Err(err),
        }
    }

    /// Make a rename or removal survive a power loss. Only Unix can sync a directory.
    fn sync(&self) -> io::Result<()> {
        #[cfg(unix)]
        File::open(&self.0)?.sync_all()?;
        Ok(())
    }

    fn open_file(&self, name: &str) -> io::Result<Option<File>> {
        let mut options = File::options();
        options.read(true);
        // Never follow a link or wait on a planted FIFO.
        #[cfg(unix)]
        options.custom_flags((OFlags::NOFOLLOW | OFlags::NONBLOCK).bits() as i32);
        #[cfg(windows)]
        options.custom_flags(OPEN_REPARSE_POINT);
        let file = match options.open(self.file(name)?) {
            Ok(file) => file,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e),
        };
        let meta = file.metadata()?;
        if !meta.is_file() {
            return Err(invalid("state entry must be a regular file"));
        }
        #[cfg(unix)]
        if meta.mode() & 0o177 != 0 {
            return Err(invalid("state file must have mode 0600 or stricter"));
        }
        Ok(Some(file))
    }

    pub fn modified(&self, name: &str) -> io::Result<std::time::SystemTime> {
        self.open_file(name)?
            .ok_or(io::ErrorKind::NotFound)?
            .metadata()?
            .modified()
    }

    pub fn read(&self, name: &str) -> io::Result<Option<Vec<u8>>> {
        let Some(file) = self.open_file(name)? else {
            return Ok(None);
        };
        let mut data = Vec::new();
        file.take(MAX_FILE + 1).read_to_end(&mut data)?;
        if data.len() as u64 > MAX_FILE {
            return Err(invalid("state file too large"));
        }
        Ok(Some(data))
    }

    pub fn write(&self, name: &str, data: &[u8]) -> io::Result<()> {
        if data.len() as u64 > MAX_FILE {
            return Err(invalid("state file too large"));
        }
        let path = self.file(name)?;
        // A killed process cannot run NamedTempFile's destructor. Keep the
        // target in the prefix so the next process can identify its drafts.
        let mut file = Builder::new()
            .prefix(&format!("{name}.tmp-"))
            .rand_bytes(TEMP_CHARS)
            .tempfile_in(&self.0)?;
        // A root-run join must leave the result readable by the service account.
        #[cfg(unix)]
        if file.as_file().metadata()?.uid() == 0 {
            let owner = self.0.metadata()?;
            if owner.uid() != 0 {
                fchown(file.as_file(), Some(owner.uid()), Some(owner.gid()))?;
            }
        }
        file.write_all(data)?;
        file.as_file().sync_all()?;
        // The crate does not replace a file that somebody has open there.
        #[cfg(windows)]
        {
            let draft = file.into_temp_path().keep()?;
            if let Err(error) = fs::rename(&draft, path) {
                let _ = fs::remove_file(draft);
                return Err(error);
            }
        }
        #[cfg(unix)]
        file.persist(path)?;
        self.sync()
    }

    pub fn remove(&self, name: &str) -> io::Result<()> {
        match fs::remove_file(self.file(name)?) {
            Ok(()) => self.sync(),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e),
        }
    }

    /// Clean interrupted state writes left by the previous daemon under its
    /// directory lock. A user-supplied filename outside this list is retained.
    pub fn cleanup_interrupted_writes(&self) -> io::Result<()> {
        let _guard = self.lock()?;
        for file in self.files()? {
            let Some((base, suffix)) = file.split_once(".tmp-") else {
                continue;
            };
            if suffix.len() != TEMP_CHARS || !suffix.bytes().all(|c| c.is_ascii_alphanumeric()) {
                continue;
            }
            if matches!(
                base,
                "install_id"
                    | "credentials.json"
                    | "map.json"
                    | "wireguard.json"
                    | "display.json"
                    | "reality.key"
                    | "link.key"
                    | "snapshot.json"
                    | "certificate.json"
                    | "exit.json"
                    | "exits"
                    | "exit.lock"
                    | "expose.json"
            ) || is_device_certificate(base)
                || base
                    .strip_prefix("acme-")
                    .is_some_and(|id| id.len() == 64 && id.bytes().all(|c| c.is_ascii_hexdigit()))
            {
                self.remove(&file)?;
            }
        }
        Ok(())
    }

    /// Discard data tied to the former node. The caller holds the state
    /// lock and decides whether its cached snapshot should outlive this.
    /// Keep install_id, credentials and the device's WireGuard identity.
    pub fn remove_node_data(&self) -> io::Result<()> {
        self.remove_role_data(true)
    }

    /// The last role using managed TLS was removed. The caller holds the
    /// state lock. Keep manually supplied TLS files and unrelated node keys.
    pub fn remove_edge_data(&self) -> io::Result<()> {
        self.remove_role_data(false)
    }

    fn remove_role_data(&self, whole_node: bool) -> io::Result<()> {
        for entry in fs::read_dir(&self.0)? {
            let entry = entry?;
            let name = entry.file_name();
            let Some(name) = name.to_str() else { continue };
            let certificate = name
                .strip_prefix("acme-")
                .is_some_and(|digest| digest.len() == 64 && digest.bytes().all(|b| b.is_ascii_hexdigit()));
            if !whole_node && !certificate {
                continue;
            }
            if name == "lists" && entry.file_type()?.is_dir() {
                // remove_dir_all unlinks symlinks without visiting their targets.
                fs::remove_dir_all(entry.path())?;
            } else if certificate || matches!(name, "lists" | "reality.key" | "link.key" | "certificate.json") {
                self.remove(name)?;
            }
        }
        self.sync()
    }

    /// Persist the installation id before the first request. Corruption must
    /// be reported, since a replacement would register a second computer.
    pub fn install_id(&self) -> io::Result<String> {
        let _lock = self.lock()?;
        if let Some(data) = self.read("install_id")? {
            let id = std::str::from_utf8(&data).unwrap_or_default().trim();
            if Uuid::parse_str(id).is_ok_and(|u| u.to_string() == id) {
                return Ok(id.to_owned());
            }
            return Err(invalid("invalid installation UUID"));
        }
        let id = Uuid::new_v4().to_string();
        self.write("install_id", format!("{id}\n").as_bytes())?;
        Ok(id)
    }
}
