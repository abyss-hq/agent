//! Settings of an installed agent (JSON) and explicit local profiles (TOML).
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

pub const DEFAULT_CONFIG: &str = "/etc/abyssd/config.json";
pub const DEFAULT_STATE: &str = if cfg!(target_os = "macos") {
    "/var/db/abyssd"
} else {
    "/var/lib/abyssd"
};
pub const DEFAULT_SOCKET: &str = if cfg!(target_os = "macos") {
    "/var/run/abyssd/abyssd.sock"
} else {
    "/run/abyssd/abyssd.sock"
};

pub struct Settings {
    pub state_dir: PathBuf,
    pub ca: Option<PathBuf>,
    pub panel: Option<String>,
    pub hostname: Option<String>,
    pub run: Run,
    pub status_socket: Option<PathBuf>,
    pub log_level: String,
    pub allow_private_destinations: bool,
    pub http: HttpPolicy,
    pub installed: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, default)]
struct Profile {
    state_dir: PathBuf,
    ca: Option<PathBuf>,
    panel: Option<String>,
    hostname: Option<String>,
    run: Run,
}

impl Default for Profile {
    fn default() -> Self {
        Self {
            state_dir: DEFAULT_STATE.into(),
            ca: None,
            panel: None,
            hostname: None,
            run: Run::default(),
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Run {
    pub listen: Option<IpAddr>,
    pub edge_port: u16,
    pub acme_directory: Option<String>,
}

impl Default for Run {
    fn default() -> Self {
        Self {
            listen: None,
            edge_port: 443,
            acme_directory: None,
        }
    }
}

impl Run {
    pub fn address(&self) -> IpAddr {
        self.listen.unwrap_or(Ipv4Addr::LOCALHOST.into())
    }
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
struct Controller {
    ca_file: PathBuf,
    allow_insecure_http: bool,
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
struct Installed {
    controller: Controller,
    state_dir: PathBuf,
    listen: String,
    status_socket: PathBuf,
    log_level: String,
    allow_private_destinations: bool,
    acme_directory: String,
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
        let local = args.config.as_deref().map_or_else(
            || {
                args.state_dir.is_some()
                    || matches!(
                        args.command,
                        Some(Command::Run { snapshot: Some(_), .. } | Command::Check { .. })
                    )
            },
            |p| p.extension().is_some_and(|ext| ext == "toml"),
        );
        let mut settings = if local {
            Self::profile(args.config.as_deref())?
        } else {
            Self::installed(args.config.as_deref())?
        };
        if let Some(dir) = &args.state_dir {
            settings.state_dir.clone_from(dir);
            if !settings.installed {
                settings.status_socket = Some(dir.join("status.sock"));
            }
        }
        if let Some(path) = &args.ca {
            settings.ca = Some(path.clone());
        }
        if args.verbose {
            settings.log_level = "debug".into();
        }
        match &args.command {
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
                    settings.run.listen = Some(*ip);
                }
                if let Some(port) = edge_port {
                    settings.run.edge_port = *port;
                }
                if let Some(url) = acme_directory {
                    settings.run.acme_directory = Some(url.clone());
                }
                if *lab_private {
                    ensure!(
                        settings.run.address().is_loopback(),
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
        ensure!(settings.run.edge_port != 0, "The Edge port must be in 1..=65535");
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
        let path = args.config.as_deref().unwrap_or(Path::new(DEFAULT_CONFIG));
        let text = read(path, true).ok().flatten().unwrap_or_default();
        let value = if path.extension().is_some_and(|ext| ext == "toml") {
            toml::from_str::<serde_json::Value>(&text).ok()
        } else {
            serde_json::from_str::<serde_json::Value>(&text).ok()
        };
        value
            .and_then(|value| value["state_dir"].as_str().map(PathBuf::from))
            .filter(|dir| !dir.as_os_str().is_empty())
            .unwrap_or_else(|| DEFAULT_STATE.into())
    }

    fn profile(path: Option<&Path>) -> Result<Self> {
        let profile = match path {
            Some(path) => {
                let text = read(path, false)?.context("Missing TOML configuration")?;
                // The parser error quotes the file, so it is dropped.
                toml::from_str(text.trim_start_matches('\u{feff}'))
                    .map_err(|_| anyhow!("Invalid TOML configuration. Check field names and types with --help"))?
            }
            None => Profile::default(),
        };
        Ok(Self {
            status_socket: Some(profile.state_dir.join("status.sock")),
            state_dir: profile.state_dir,
            ca: profile.ca,
            panel: profile.panel,
            hostname: profile.hostname,
            run: profile.run,
            log_level: "info".into(),
            allow_private_destinations: false,
            http: HttpPolicy::Loopback,
            installed: false,
        })
    }

    fn installed(path: Option<&Path>) -> Result<Self> {
        let file = path.unwrap_or(Path::new(DEFAULT_CONFIG));
        let cfg: Installed = match read(file, path.is_none())? {
            Some(text) => serde_json::from_str(&text).map_err(|_| anyhow!("config: invalid JSON or unknown field"))?,
            None => Installed {
                state_dir: DEFAULT_STATE.into(),
                status_socket: DEFAULT_SOCKET.into(),
                ..Default::default()
            },
        };
        let listen = if cfg.listen.is_empty() {
            Ipv4Addr::UNSPECIFIED.into()
        } else {
            cfg.listen
                .parse::<IpAddr>()
                .context("config: listen must be an IP address without a port")?
        };
        let ca = cfg.controller.ca_file;
        Ok(Self {
            state_dir: cfg.state_dir,
            ca: (!ca.as_os_str().is_empty()).then_some(ca),
            panel: None,
            hostname: None,
            run: Run {
                listen: Some(listen),
                edge_port: 443,
                acme_directory: Some(cfg.acme_directory),
            },
            status_socket: (!cfg.status_socket.as_os_str().is_empty()).then_some(cfg.status_socket),
            log_level: if cfg.log_level.is_empty() {
                "info".into()
            } else {
                cfg.log_level
            },
            allow_private_destinations: cfg.allow_private_destinations,
            http: if cfg.controller.allow_insecure_http {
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
