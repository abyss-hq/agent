//! Human-readable commands and the read-only local status endpoint.
//! Machine-readable output is independent of terminal styling.
use crate::exit::Handle;
use abyss_core::StateDir;
use abyss_device::DeviceHandle;
use abyss_panel::{Code, Credentials, DeviceCredentials};
use anyhow::{Context as _, Result, bail};
use clap::{
    CommandFactory, Parser, Subcommand,
    builder::styling::{AnsiColor, Style},
    error::ErrorKind,
};
use clap_complete::Shell;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    io::{self, IsTerminal, Write},
    net::{IpAddr, Ipv4Addr},
    path::PathBuf,
    time::Instant,
};
use tokio::sync::watch;

const EXAMPLES: &str = "Examples
  abyssd -c /etc/abyssd/config.json -v
  abyssd join --if-changed -
  abyssd unit --device
  abyssd join --panel https://panel.example.org --device --hostname \"Work laptop\"
  abyssd device
  abyssd --config /etc/abyss/agent.toml run
  abyssd status --json
  abyssd exit import
  abyssd exit use Germany
  abyssd completions zsh

TOML keys
  state_dir, ca, panel, hostname
  [run] listen, edge_port, acme_directory

The installed service reads /etc/abyssd/config.json when present.
Without a command the agent runs as the registered machine or computer.
Use join - to keep the key out of the process list.
exit import reads vless:// links or a subscription from stdin.";

#[derive(Parser)]
#[command(version, about = "Abyss · VPN and Mesh agent", after_help = EXAMPLES)]
pub struct Options {
    /// Enable debug logging for the agent
    #[arg(short = 'v', long, global = true)]
    pub verbose: bool,
    /// Load installed JSON or local TOML settings from this file
    #[arg(short = 'c', long, global = true, value_name = "FILE")]
    pub config: Option<PathBuf>,
    /// Override the private state directory (0700)
    #[arg(long, global = true, value_name = "DIR")]
    pub state_dir: Option<PathBuf>,
    /// Trust only this PEM bundle for the panel, replacing the system roots
    #[arg(long, global = true, value_name = "FILE")]
    pub ca: Option<PathBuf>,
    #[command(subcommand)]
    pub command: Option<Command>,
}

#[derive(Subcommand)]
pub enum Command {
    /// Register with an approval code or a join key
    Join {
        /// Read the key from stdin with "-" or pass it as an argument
        #[arg(value_name = "KEY", conflicts_with_all = ["device", "panel"])]
        key: Option<String>,
        /// Keep the previous registration with the same panel or key
        #[arg(long)]
        if_changed: bool,
        /// Panel URL, defaults to the previously joined panel
        #[arg(
            long = "url",
            visible_alias = "panel",
            value_name = "URL",
            value_parser = clap::builder::NonEmptyStringValueParser::new()
        )]
        panel: Option<String>,
        /// Register a Mesh computer instead of a machine
        #[arg(long)]
        device: bool,
        /// Name shown in the panel
        #[arg(long)]
        hostname: Option<String>,
    },
    /// Register a machine with a join key from stdin
    Enroll {
        /// Name shown in the panel
        #[arg(long)]
        hostname: Option<String>,
    },
    /// Print the systemd unit or macOS launchd job for the installed service
    Unit {
        /// Request permission to create the Mesh interface on this computer
        #[arg(long)]
        device: bool,
        /// Print the unit that restores the kill switch before the network starts
        #[arg(long, conflicts_with = "device")]
        guard: bool,
    },
    /// Validate a Node API snapshot offline
    Check { snapshot: PathBuf },
    /// Show registration and local daemon state
    Status {
        /// Query another Unix socket
        #[arg(short = 's', long, value_name = "SOCKET", value_parser = clap::builder::NonEmptyStringValueParser::new())]
        socket: Option<String>,
        /// List served devices and traffic counters
        #[arg(long)]
        users: bool,
        /// Write one JSON object suitable for scripts
        #[arg(long)]
        json: bool,
    },
    /// Start Mesh with a signed device map
    Device,
    /// Serve the machine's assigned roles
    Run {
        /// Load an offline snapshot for local testing
        #[arg(long)]
        snapshot: Option<PathBuf>,
        /// Listener IP address, defaults to 127.0.0.1
        #[arg(long)]
        listen: Option<IpAddr>,
        /// HTTPS port for Edge, defaults to 443
        #[arg(long, value_parser=clap::value_parser!(u16).range(1..))]
        edge_port: Option<u16>,
        /// Permit private destinations on a loopback-only test listener
        #[arg(long, requires = "snapshot")]
        lab_private: bool,
        /// ACME directory for TLS-ALPN-01, defaults to provisioned PEM files
        #[arg(long, value_name = "URL")]
        acme_directory: Option<String>,
    },
    /// Send all internet traffic of this computer through an Exit node
    ///
    /// Selecting an exit also enables a persistent kill switch. When the
    /// exit does not work, nothing reaches the internet around it, also
    /// after a restart. Only "exit off" and "exit recover" lift the block.
    Exit {
        #[command(subcommand)]
        action: ExitAction,
        /// Control another Unix socket
        #[arg(short = 's', long, global = true, value_name = "SOCKET", value_parser = clap::builder::NonEmptyStringValueParser::new())]
        socket: Option<String>,
    },
    /// Print a completion script to stdout, detecting the shell when omitted
    Completions {
        #[arg(value_enum)]
        shell: Option<Shell>,
    },
}

#[derive(Clone, Debug, Subcommand)]
pub enum ExitAction {
    /// Show the exits and the state of the kill switch
    List {
        /// Write one JSON object suitable for scripts
        #[arg(long)]
        json: bool,
    },
    /// Replace the list of exits with vless:// links or a subscription from stdin
    Import,
    /// Use one exit, given by its name or number
    Use { name: String },
    /// Use any exit and change to another one when it fails
    Auto,
    /// Disable the kill switch and connect directly
    Off,
    /// Release the kill switch when the agent cannot start
    Recover,
    /// Block the internet before the network starts, if an exit is selected
    #[command(hide = true)]
    Protect,
}

impl Options {
    pub fn read() -> Self {
        match Self::try_parse() {
            Ok(options) => options,
            Err(err)
                if matches!(
                    err.kind(),
                    ErrorKind::DisplayHelp
                        | ErrorKind::DisplayVersion
                        | ErrorKind::DisplayHelpOnMissingArgumentOrSubcommand
                ) =>
            {
                err.exit()
            }
            Err(err) => {
                // clap normally includes invalid tokens verbatim. They may
                // contain a join key pasted on the command line by mistake.
                error(argument_error(err.kind()));
                std::process::exit(2)
            }
        }
    }
}

fn argument_error(kind: ErrorKind) -> &'static str {
    match kind {
        ErrorKind::InvalidSubcommand => "Unknown command. Run abyssd --help to list commands.",
        ErrorKind::MissingRequiredArgument => "Missing required argument. Check the command with --help.",
        ErrorKind::ArgumentConflict => "Conflicting arguments. Check the command with --help.",
        ErrorKind::InvalidValue | ErrorKind::ValueValidation => "Invalid option value. Check the command with --help.",
        _ => "Invalid arguments. Run abyssd --help for usage.",
    }
}

pub fn completions(shell: Option<Shell>) -> Result<()> {
    let shell = shell
        .or_else(Shell::from_env)
        .context("Choose a shell with abyssd completions --help")?;
    let mut script = Vec::new();
    clap_complete::generate(shell, &mut Options::command(), "abyssd", &mut script);
    io::stdout().lock().write_all(&script)?;
    Ok(())
}

fn rich(terminal: bool) -> bool {
    terminal && std::env::var_os("NO_COLOR").is_none() && !std::env::var("TERM").is_ok_and(|t| t == "dumb")
}

fn notice(title: &str, color: AnsiColor, body: &str, stderr: bool) -> Result<()> {
    let terminal = if stderr {
        io::stderr().is_terminal()
    } else {
        io::stdout().is_terminal()
    };
    let style = if rich(terminal) {
        color.on_default().bold()
    } else {
        Style::new()
    };
    if stderr {
        writeln!(io::stderr().lock(), "{style}{title}{style:#}  {body}")?;
    } else {
        writeln!(io::stdout().lock(), "{style}{title}{style:#}\n{body}")?;
    }
    Ok(())
}

pub fn error(message: &str) {
    let _ = notice("Error", AnsiColor::Red, message, true);
}

pub fn success(title: &str, message: &str) -> Result<()> {
    notice(title, AnsiColor::Green, message, false)
}

fn approve(code: &Code, device: bool) -> Result<(), abyss_panel::Error> {
    let label = if device {
        "Approve this computer"
    } else {
        "Approve this server"
    };
    let (n, unit) = if code.expires_in >= 60 {
        (code.expires_in / 60, "minute")
    } else {
        (code.expires_in, "second")
    };
    let plural = if n == 1 { "" } else { "s" };
    let Some((first, last)) = code.user_code.split_at_checked(4) else {
        return Err(abyss_panel::Error::Enrollment);
    };
    notice(
        label,
        AnsiColor::Cyan,
        &format!(
            "Open     {}\nCode     {first}-{last}\nExpires  in {n} {unit}{plural}",
            code.verification_uri
        ),
        false,
    )
    .map_err(|_| abyss_panel::Error::Prompt)
}

#[derive(Default, Clone)]
enum Source {
    #[default]
    Waiting,
    Node {
        roles: Vec<String>,
        online: u64,
    },
    Mesh {
        ipv4: Ipv4Addr,
        handle: DeviceHandle,
    },
}

/// Obtains counters on demand, without periodically writing to disk or
/// inserting the terminal renderer into the data plane.
#[derive(Clone, Default)]
pub struct RuntimeStatus {
    source: watch::Sender<Source>,
    info: watch::Sender<Value>,
    mesh_requests: watch::Sender<()>,
    node_requests: watch::Sender<u64>,
    node_ready: watch::Sender<u64>,
    users: watch::Sender<Vec<User>>,
    exit: watch::Sender<Option<Handle>>,
    level: String,
}

pub(crate) struct NodeRequests {
    pending: watch::Receiver<u64>,
    ready: watch::Sender<u64>,
}

impl NodeRequests {
    // Coalesce readers that arrived before sampling. Readers arriving during
    // the sample need another one, even if a panel event also updates info.
    pub(crate) async fn serve(&mut self, sample: impl FnOnce()) {
        if self.pending.changed().await.is_err() {
            return std::future::pending().await;
        }
        let id = *self.pending.borrow_and_update();
        sample();
        self.ready.send_replace(id);
    }
}

/// A served device, identified by its panel ID. This never includes a
/// protocol credential, client address or destination.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct User {
    pub id: String,
    pub connections: u64,
    pub up: u64,
    pub down: u64,
    pub expires_at: u64,
}

impl RuntimeStatus {
    pub fn new(level: String) -> Self {
        Self {
            level,
            ..Default::default()
        }
    }

    pub fn log_level(&self) -> String {
        if self.level.is_empty() {
            "info".into()
        } else {
            self.level.clone()
        }
    }

    pub fn set_users(&self, mut users: Vec<User>) {
        users.sort_unstable_by(|a, b| a.id.cmp(&b.id));
        self.users.send_replace(users);
    }

    /// Present while this computer runs as a Mesh client.
    pub fn set_exit(&self, exit: Option<Handle>) {
        self.exit.send_replace(exit);
    }

    pub fn exit(&self) -> Option<Handle> {
        self.exit.borrow().clone()
    }

    pub fn set_info(&self, info: Value) {
        let Value::Object(fields) = info else { return };
        self.info.send_modify(move |current| match current {
            Value::Object(existing) => existing.extend(fields),
            _ => *current = Value::Object(fields),
        });
    }

    pub(crate) fn mesh_requests(&self) -> watch::Receiver<()> {
        self.mesh_requests.subscribe()
    }

    pub(crate) fn node_requests(&self) -> NodeRequests {
        NodeRequests {
            pending: self.node_requests.subscribe(),
            ready: self.node_ready.clone(),
        }
    }

    #[cfg(unix)]
    async fn refresh_node(&self) {
        if self.node_requests.receiver_count() == 0 {
            return;
        }
        let mut requested = 0;
        self.node_requests.send_modify(|id| {
            *id += 1;
            requested = *id;
        });
        let mut ready = self.node_ready.subscribe();
        // A listener reconfiguration or shutdown can delay the control loop.
        // In that case the most recent periodic sample remains available.
        let _ = tokio::time::timeout(std::time::Duration::from_secs(1), ready.wait_for(|&id| id >= requested)).await;
    }

    // The Mesh actor owns the current map and lane states. Multiple readers
    // may share a snapshot, but a response from before the request is stale.
    async fn refresh_mesh(&self) {
        let mut info = self.info.subscribe();
        if self.mesh_requests.send(()).is_ok() {
            let _ = info.changed().await;
        }
    }

    pub fn set_node(&self, roles: Vec<String>, online: u64) {
        self.source.send_replace(Source::Node { roles, online });
    }

    pub fn set_mesh(&self, ipv4: Ipv4Addr, handle: DeviceHandle) {
        self.source.send_replace(Source::Mesh { ipv4, handle });
    }

    pub fn waiting(&self) {
        self.source.send_replace(Source::Waiting);
    }

    async fn snapshot(&self, start: Instant) -> Runtime {
        let source = self.source.borrow().clone();
        let details = match source {
            Source::Waiting => Details::Waiting,
            Source::Node { roles, online } => Details::Node { roles, online },
            Source::Mesh { ipv4, handle } => match handle.status().await {
                Ok(s) => Details::Mesh {
                    ipv4,
                    peers: s.peers,
                    relays: s.relays,
                    direct: s.direct,
                    tun_rx: s.tun_rx,
                    tun_tx: s.tun_tx,
                    dropped: s.dropped,
                },
                Err(_) => Details::Waiting,
            },
        };
        Runtime {
            uptime_secs: start.elapsed().as_secs(),
            details,
        }
    }
}

#[derive(Serialize, Deserialize)]
struct Runtime {
    uptime_secs: u64,
    #[serde(flatten)]
    details: Details,
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
enum Details {
    Waiting,
    Node {
        roles: Vec<String>,
        online: u64,
    },
    Mesh {
        ipv4: Ipv4Addr,
        peers: usize,
        relays: usize,
        direct: usize,
        tun_rx: u64,
        tun_tx: u64,
        dropped: u64,
    },
}

mod exit;
pub use exit::exit;
#[cfg(unix)]
mod endpoint;
#[cfg(unix)]
pub use endpoint::Server;
mod join;
pub use join::{join, join_key};
mod status;
pub use status::show as status;
pub(crate) use status::{check_removal, span};

#[derive(Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum Registration {
    Machine {
        machine_id: String,
    },
    #[serde(rename = "device")]
    Computer {
        device_id: String,
        network_id: String,
    },
    Unregistered,
}

#[derive(Serialize)]
struct Status {
    #[serde(flatten)]
    registration: Registration,
    runtime: Option<Runtime>,
}

impl Registration {
    fn read(state: &StateDir) -> Result<Self> {
        let registration = if let Ok(c) = DeviceCredentials::load(state) {
            Registration::Computer {
                device_id: c.device_id,
                network_id: c.network_id,
            }
        } else if let Ok(c) = Credentials::load(state) {
            Registration::Machine {
                machine_id: c.machine_id,
            }
        } else if state.read("credentials.json")?.is_some() {
            bail!("Invalid registration in the state directory");
        } else {
            Registration::Unregistered
        };
        Ok(registration)
    }
}

impl Status {
    fn lines(&self) -> String {
        let mut rows = vec![];
        match &self.registration {
            Registration::Computer { device_id, network_id } => {
                rows.push(format!("Computer    {device_id}"));
                rows.push(format!("Network     {network_id}"));
            }
            Registration::Machine { machine_id } => rows.push(format!("Machine     {machine_id}")),
            Registration::Unregistered => rows.push("Account     Unregistered".into()),
        }
        match &self.runtime {
            None => rows.push("Daemon      Unavailable".into()),
            Some(Runtime {
                uptime_secs: s,
                details,
            }) => {
                rows.push(format!("Uptime      {}h {:02}m {:02}s", s / 3600, s / 60 % 60, s % 60));
                match details {
                    // render_device shows a computer's Mesh.
                    Details::Waiting | Details::Mesh { .. } => {
                        rows.push("Daemon      Waiting for assignment".into());
                    }
                    Details::Node { roles, online } => {
                        let roles = roles
                            .iter()
                            .filter_map(|v| match v.as_str() {
                                "exit_node" => Some("Exit node"),
                                "relay" => Some("Relay"),
                                "forwarder" => Some("Forwarder"),
                                "edge" => Some("Edge"),
                                _ => None,
                            })
                            .collect::<Vec<_>>()
                            .join("  ·  ");
                        rows.push(format!(
                            "Roles       {}",
                            if roles.is_empty() { "None" } else { &roles }
                        ));
                        rows.push(format!("Online      {online}"));
                    }
                }
            }
        }
        if self.runtime.is_none() {
            rows.push(
                match self.registration {
                    Registration::Computer { .. } => "Start       abyssd device",
                    Registration::Machine { .. } => "Start       abyssd run",
                    Registration::Unregistered => "Join        abyssd join --help",
                }
                .into(),
            );
        }
        rows.join("\n")
    }
}

pub fn unit(device: bool, guard: bool) -> Result<()> {
    let unit = if guard {
        include_str!("../../../deploy/abyssd-guard.service").to_owned()
    } else if cfg!(target_os = "macos") {
        include_str!("../../../deploy/io.abyssd.daemon.plist").to_owned()
    } else {
        let server = include_str!("../../../deploy/abyssd.service");
        if device {
            server.replace("CAP_NET_BIND_SERVICE", "CAP_NET_ADMIN").replacen(
                "[Unit]\n",
                "[Unit]\nWants=abyssd-guard.service\n",
                1,
            )
        } else {
            server.to_owned()
        }
    };
    io::stdout().lock().write_all(unit.as_bytes())?;
    Ok(())
}
