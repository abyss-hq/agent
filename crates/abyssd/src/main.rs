#![forbid(unsafe_code)]
use abyssd::{
    cli::{self, Options},
    run,
};
use std::process::ExitCode;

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

#[tokio::main]
async fn main() -> ExitCode {
    #[cfg(target_os = "macos")]
    trim_launchd_log();
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let options = Options::read();
    let status = matches!(options.command, Some(cli::Command::Status { .. }));
    match run(options).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            // No debug formatting, error chains or input snippets in the journal.
            if status {
                eprintln!("abyss status: {err}");
            } else {
                cli::error(&err.to_string());
            }
            match err.downcast_ref::<abyss_panel::Error>() {
                Some(abyss_panel::Error::Deleted | abyss_panel::Error::DeviceRemoved) => {
                    if cfg!(target_os = "macos") {
                        ExitCode::SUCCESS
                    } else {
                        ExitCode::from(3)
                    }
                }
                _ => ExitCode::FAILURE,
            }
        }
    }
}
