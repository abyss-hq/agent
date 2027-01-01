//! An administrator's one-shot update, independent of registration and the panel.
mod install;
mod release;
mod service;

use crate::cli::{self, Options};
use anyhow::{Context, Result, bail, ensure};
use release::Version;
use rustix::fs::OFlags;
use std::{
    env,
    fs::{File, Permissions},
    io::{self, IsTerminal},
    os::unix::{
        fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
        process::CommandExt,
    },
    path::Path,
    process::Command,
};
use tokio::signal::unix::{SignalKind, signal};

const BINARY: &str = "/usr/local/bin/abyssd";
const LOCK: &str = if cfg!(target_os = "macos") {
    "/var/run/abyssd-install.lock"
} else {
    "/run/abyssd-install.lock"
};

/// Both the Linux installer and the managed updater use this same flock.
fn claim() -> Result<File> {
    let lock = File::options()
        .create(true)
        .append(true)
        .mode(0o600)
        .custom_flags((OFlags::NOFOLLOW | OFlags::NONBLOCK).bits() as i32)
        .open(LOCK)
        .context("Cannot open the agent installation lock")?;
    let meta = lock.metadata()?;
    ensure!(meta.is_file() && meta.uid() == 0, "Invalid agent installation lock");
    lock.try_lock().context("Another agent installation is in progress")?;
    Ok(lock)
}

/// Only the standard, root-owned installation may replace itself. In particular
/// a checkout, a copied CLI or a custom state directory is not an install target.
fn installed(path: &Path) -> Result<()> {
    let current = env::current_exe()?.metadata()?;
    let binary = path.symlink_metadata().context("Cannot find the installed agent")?;
    ensure!(
        binary.is_file() && binary.dev() == current.dev() && binary.ino() == current.ino(),
        "Run upgrade with the installed /usr/local/bin/abyss"
    );
    for entry in path.ancestors() {
        let meta = entry.symlink_metadata()?;
        ensure!(
            meta.uid() == 0 && meta.mode() & 0o022 == 0 && !meta.is_symlink(),
            "The installed agent and its directories must be protected and owned by root"
        );
    }
    Ok(())
}

pub(crate) async fn run(opts: &Options, check: bool) -> Result<()> {
    ensure!(
        opts.config.is_none() && opts.state_dir.is_none() && opts.ca.is_none(),
        "Upgrade uses the system installation. Omit --state-dir, --config and --ca"
    );
    let current = env!("CARGO_PKG_VERSION").parse::<Version>()?;
    let latest = release::latest().await?;
    if latest <= current {
        return cli::ready("Abyss is up to date", "Version", current);
    }
    if check {
        return cli::ready(
            "A newer Abyss release is available",
            "Upgrade",
            format_args!("{current} → {latest}"),
        );
    }

    let path = Path::new(BINARY);
    installed(path)?;
    if !rustix::process::geteuid().is_root() {
        ensure!(
            io::stdin().is_terminal() && io::stderr().is_terminal(),
            "Run sudo abyss upgrade to install the update"
        );
        eprintln!("Abyss {current} → {latest}. Installation needs sudo and briefly restarts the agent.");
        // The root process resolves the release independently. No paths, URLs
        // or files from the unprivileged process are passed to the installer.
        let _ = Command::new("/usr/bin/sudo").args([BINARY, "upgrade"]).exec();
        bail!("Cannot start sudo. Run abyss upgrade as root");
    }

    let _lock = claim()?;
    let pid = service::running().await?;
    let stage = tempfile::Builder::new()
        .prefix(".abyssd-")
        .permissions(Permissions::from_mode(0o700))
        .tempdir_in(path.parent().unwrap())
        .context("Cannot stage the update beside the installed agent")?;
    let candidate = stage.path().join("abyssd");
    eprintln!("Downloading Abyss {latest} from GitHub…");
    {
        let mut file = File::options()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(&candidate)?;
        crate::interruptible(release::download(latest, &mut file)).await?;
        file.set_permissions(Permissions::from_mode(0o755))?;
        file.sync_all()?;
    }
    // Linux refuses to execute the candidate while its writer is open.
    service::verify(&candidate, latest).await?;
    ensure!(
        service::running().await? == pid,
        "The agent changed during the download. Retry the upgrade"
    );
    installed(path)?;
    service::verify(path, current).await?;

    // A Ctrl+C or a terminal disconnect during restart must not abandon a
    // stopped service. Finish the transaction, including rollback, first.
    let _signals = [
        signal(SignalKind::interrupt())?,
        signal(SignalKind::terminate())?,
        signal(SignalKind::hangup())?,
    ];
    eprintln!("Verified Abyss {latest}. Restarting the agent…");
    install::replace(path, stage, async |restore| service::restart(pid, restore).await).await?;
    cli::ready("Abyss upgraded", "Version", latest)
}
