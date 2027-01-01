#![forbid(unsafe_code)]
use abyssd::{
    cli::{self, Options},
    run,
};
use std::{process::ExitCode, time::Duration};

#[cfg(target_os = "macos")]
fn trim_launchd_log() {
    use rustix::{
        fs::{FileType, fstat, ftruncate},
        process::getppid,
    };
    let stderr = std::io::stderr();
    if getppid().is_some_and(|pid| pid.is_init())
        && let Ok(stat) = fstat(&stderr)
        && FileType::from_raw_mode(stat.st_mode) == FileType::RegularFile
        && stat.st_size > (10 << 20)
    {
        let _ = ftruncate(stderr, 0);
    }
}

fn main() -> ExitCode {
    #[cfg(target_os = "macos")]
    trim_launchd_log();
    let options = Options::read();
    #[cfg(windows)]
    if matches!(options.command, Some(cli::Command::Service { action: None }))
        && abyss_win::service::run(service).is_ok()
    {
        return ExitCode::SUCCESS;
    }
    ExitCode::from(block_on(options))
}

/// What the service manager of Windows starts. A removed computer is no
/// failure that another start could help.
#[cfg(windows)]
fn service() -> u32 {
    use clap::Parser;
    let _ = open_log();
    match block_on(Options::parse_from(["abyssd"])) {
        REMOVED => 0,
        code => code.into(),
    }
}

#[cfg(windows)]
fn open_log() -> std::io::Result<()> {
    use std::fs::File;
    let path = abyssd::settings::log();
    abyss_core::StateDir::open(abyssd::settings::default_state())?;
    if path.metadata().is_ok_and(|log| log.len() > (10 << 20)) {
        std::fs::remove_file(&path)?;
    }
    abyss_win::redirect_stderr(File::options().create(true).append(true).open(path)?)
}

const REMOVED: u8 = 3;

fn block_on(options: Options) -> u8 {
    let runtime = tokio::runtime::Runtime::new().expect("cannot start the async runtime");
    let code = runtime.block_on(start(options));
    // A thread may still look up a name. A silent name server must not hold
    // up the end of the service.
    runtime.shutdown_timeout(Duration::from_millis(100));
    code
}

async fn start(options: Options) -> u8 {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    match run(options).await {
        Ok(()) => 0,
        Err(err) => {
            // No debug formatting, error chains or input snippets in the journal.
            #[cfg(windows)]
            if err.downcast_ref() == Some(&abyss_ipc::Error::Denied) {
                cli::error(&format!("{err}. {}", cli::ELEVATE));
                return 1;
            }
            cli::error(&err.to_string());
            match err.downcast_ref::<abyss_panel::Error>() {
                // launchd has no code that ends a service for good.
                Some(abyss_panel::Error::Deleted | abyss_panel::Error::DeviceRemoved) => {
                    if cfg!(target_os = "macos") {
                        0
                    } else {
                        REMOVED
                    }
                }
                _ => 1,
            }
        }
    }
}
