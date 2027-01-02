//! One TOML file, and flags for what a person starts by hand.
//! Credentials, panel snapshots and keys stay in the private state directory.
use crate::cli::{Command, Options};
use abyss_panel::{Client, HttpPolicy};
use anyhow::{Context, Result, anyhow, ensure};
use serde::Deserialize;
use std::{
    fs,
    io::{self, Read},
    net::{IpAddr, Ipv4Addr},
    path::{Path, PathBuf},
};

/// For help and messages. Windows can have this folder elsewhere.
pub const CONFIG_NAME: &str = if cfg!(windows) {
    r"C:\ProgramData\Abyss\config.toml"
} else {
    "/etc/abyssd/config.toml"
};

pub fn default_config() -> PathBuf {
    #[cfg(windows)]
    return default_state().join("config.toml");
    #[cfg(not(windows))]
    CONFIG_NAME.into()
}

/// What the service would say in a terminal.
#[cfg(windows)]
pub fn log() -> PathBuf {
    default_state().join("abyssd.log")
}

pub fn default_state() -> PathBuf {
    #[cfg(windows)]
    return abyss_win::program_data().join("Abyss");
    #[cfg(target_os = "macos")]
    return "/var/db/abyssd".into();
    #[cfg(not(any(windows, target_os = "macos")))]
    "/var/lib/abyssd".into()
}
pub use abyss_ipc::DEFAULT_SOCKET;

pub struct Settings {
    pub state_dir: PathBuf,
    pub ca: Option<PathBuf>,
    pub panel: Option<String>,
    pub hostname: Option<String>,
    pub run: Run,
    pub status_socket: Option<PathBuf>,
    pub log_level: String,
    pub allow_private_destinations: bool,
    /// Whether the panel gets to know how busy this machine is. None leaves it
    /// to whose machine it is: a server of the network says it, a personal
    /// computer does not.
    pub monitor: Option<bool>,
    pub http: HttpPolicy,
    pub installed: bool,
}

pub struct Run {
    pub listen: IpAddr,
    pub edge_port: u16,
    /// None turns ACME off, an empty address stands for the default CA.
    pub acme_directory: Option<String>,
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
struct Panel {
    ca_file: Option<PathBuf>,
    allow_insecure_http: bool,
}

/// The file. Every key is optional.
#[derive(Deserialize)]
#[serde(deny_unknown_fields, default)]
struct File {
    state_dir: PathBuf,
    status_socket: Option<PathBuf>,
    listen: IpAddr,
    edge_port: u16,
    acme_directory: String,
    log_level: String,
    allow_private_destinations: bool,
    monitor: Option<bool>,
    panel: Panel,
}

impl Default for File {
    fn default() -> Self {
        Self {
            state_dir: default_state(),
            status_socket: None,
            listen: Ipv4Addr::UNSPECIFIED.into(),
            edge_port: 443,
            acme_directory: String::new(),
            log_level: "info".into(),
            allow_private_destinations: false,
            monitor: None,
            panel: Panel::default(),
        }
    }
}

/// The parser quotes the file in its errors, which may hold a secret. Name
/// the line instead.
fn parse<T: serde::de::DeserializeOwned>(path: &Path, text: &str) -> Result<T> {
    toml::from_str(text).map_err(|err| {
        let line = err
            .span()
            .map_or(1, |span| 1 + text[..span.start].matches('\n').count());
        anyhow!("{}, line {line}: unknown key or invalid value", path.display())
    })
}

fn read(path: &Path, optional: bool) -> Result<Option<String>> {
    const LIMIT: u64 = 4 << 20;
    let file = match fs::File::open(path) {
        Err(e) if optional && e.kind() == io::ErrorKind::NotFound => return Ok(None),
        r => r.map_err(|e| anyhow!("Cannot open configuration: {e}"))?,
    };
    let mut text = String::new();
    file.take(LIMIT + 1)
        .read_to_string(&mut text)
        .context("Cannot read the configuration")?;
    ensure!(text.len() <= LIMIT as usize, "Configuration exceeds 4 MiB");
    Ok(Some(text))
}

impl Settings {
    pub fn load(args: &Options) -> Result<Self> {
        // A state directory or a snapshot of one's own is a run by hand. It
        // takes no settings of the installed service.
        let by_hand = args.config.is_none()
            && (args.state_dir.is_some()
                || matches!(
                    args.command,
                    Some(Command::Run { snapshot: Some(_), .. } | Command::Check { .. })
                ));
        let mut settings = if by_hand {
            Self::by_hand(args.state_dir.as_deref())
        } else {
            Self::installed(args.config.as_deref(), args.state_dir.as_deref())?
        };
        if let Some(path) = &args.ca {
            settings.ca = Some(path.clone());
        }
        if args.verbose {
            settings.log_level = "debug".into();
        }
        match &args.command {
            // The console user's read-only queries use the same filtered status
            // as the Mac app. Keep the daemon and privileged commands private.
            #[cfg(target_os = "macos")]
            Some(
                Command::Status {
                    socket: None,
                    users: false,
                    ..
                }
                | Command::Exit {
                    socket: None,
                    action: crate::cli::ExitAction::List { .. },
                },
            ) if settings.status_socket.as_deref() == Some(Path::new(DEFAULT_SOCKET))
                && !rustix::process::geteuid().is_root() =>
            {
                settings.status_socket = Some(abyss_ipc::DESKTOP_SOCKET.into());
            }
            Some(Command::Join { hostname, panel, .. }) => {
                if let Some(v) = hostname {
                    settings.hostname = Some(v.clone());
                }
                if let Some(v) = panel {
                    settings.panel = Some(v.clone());
                }
            }
            Some(Command::Enroll { hostname: Some(v) }) => settings.hostname = Some(v.clone()),
            Some(Command::Run {
                listen,
                edge_port,
                acme_directory,
                lab_private,
                ..
            }) => {
                if let Some(ip) = listen {
                    settings.run.listen = *ip;
                }
                if let Some(port) = edge_port {
                    settings.run.edge_port = *port;
                }
                if let Some(url) = acme_directory {
                    settings.run.acme_directory = Some(url.clone());
                }
                if *lab_private {
                    ensure!(
                        settings.run.listen.is_loopback(),
                        "--lab-private requires a loopback listener"
                    );
                    settings.allow_private_destinations = true;
                }
            }
            _ => {}
        }
        ensure!(
            !settings.state_dir.as_os_str().is_empty(),
            "config: state_dir: required"
        );
        ensure!(
            settings.ca.as_ref().is_none_or(|p| !p.as_os_str().is_empty()),
            "The CA bundle path cannot be empty"
        );
        ensure!(
            settings.run.edge_port != 0,
            "The HTTPS port for domains must be in 1..=65535"
        );
        ensure!(
            matches!(settings.log_level.as_str(), "error" | "warn" | "info" | "debug"),
            "config: invalid log_level"
        );
        if let Some(url) = &settings.run.acme_directory
            && !url.is_empty()
        {
            ensure!(
                reqwest::Url::parse(url).is_ok_and(|u| u.scheme() == "https"
                    && u.host().is_some()
                    && u.username().is_empty()
                    && u.password().is_none()),
                "config: acme_directory must be an HTTPS URL"
            );
        }
        Ok(settings)
    }

    /// The state directory alone, for the commands that manage the kill
    /// switch. A mistake elsewhere in the file must not keep it from
    /// protecting this computer, or from being released.
    pub fn state_dir(args: &Options) -> PathBuf {
        if let Some(dir) = &args.state_dir {
            return dir.clone();
        }
        let path = args.config.clone().unwrap_or_else(default_config);
        let text = read(&path, true).ok().flatten().unwrap_or_default();
        toml::from_str::<serde_json::Value>(&text)
            .ok()
            .and_then(|value| value["state_dir"].as_str().map(PathBuf::from))
            .filter(|dir| !dir.as_os_str().is_empty())
            .unwrap_or_else(default_state)
    }

    /// Nothing is open to others until a flag says so.
    fn by_hand(state_dir: Option<&Path>) -> Self {
        let state_dir = state_dir.map_or_else(default_state, Path::to_owned);
        Self {
            status_socket: Some(state_dir.join("status.sock")),
            state_dir,
            ca: None,
            panel: None,
            hostname: None,
            run: Run {
                listen: Ipv4Addr::LOCALHOST.into(),
                edge_port: 443,
                acme_directory: None,
            },
            log_level: "info".into(),
            allow_private_destinations: false,
            monitor: None,
            http: HttpPolicy::Loopback,
            installed: false,
        }
    }

    fn installed(path: Option<&Path>, state_dir: Option<&Path>) -> Result<Self> {
        let name = path.map_or_else(default_config, Path::to_owned);
        let file = match read(&name, path.is_none())? {
            Some(text) => parse(&name, &text)?,
            None => {
                let json = name.with_extension("json");
                ensure!(
                    !json.exists(),
                    "{} is not read. Move it to {}",
                    json.display(),
                    name.display()
                );
                File::default()
            }
        };
        let state_dir = state_dir.map_or(file.state_dir, Path::to_owned);
        // Two agents on one machine must not share a socket.
        let socket = file.status_socket.unwrap_or_else(|| {
            if state_dir == default_state() {
                DEFAULT_SOCKET.into()
            } else {
                state_dir.join("status.sock")
            }
        });
        Ok(Self {
            state_dir,
            ca: file.panel.ca_file,
            panel: None,
            hostname: None,
            run: Run {
                listen: file.listen,
                edge_port: file.edge_port,
                acme_directory: Some(file.acme_directory),
            },
            status_socket: (!socket.as_os_str().is_empty()).then_some(socket),
            log_level: file.log_level,
            allow_private_destinations: file.allow_private_destinations,
            monitor: file.monitor,
            http: if file.panel.allow_insecure_http {
                HttpPolicy::Private
            } else {
                HttpPolicy::HttpsOnly
            },
            installed: true,
        })
    }

    pub fn hostname(&self) -> String {
        #[cfg(unix)]
        let host = || rustix::system::uname().nodename().to_string_lossy().into_owned();
        #[cfg(not(unix))]
        let host = || std::env::var("COMPUTERNAME").unwrap_or_default();
        let value = self.hostname.clone().unwrap_or_else(host);
        if value.len() > 253 { String::new() } else { value }
    }

    pub fn client(&self, url: &str) -> Result<Client> {
        let pem = self
            .ca
            .as_ref()
            .map(fs::read)
            .transpose()
            .context("Cannot read the panel CA bundle")?;
        Ok(Client::configured(url, pem.as_deref(), self.http)?)
    }
}
