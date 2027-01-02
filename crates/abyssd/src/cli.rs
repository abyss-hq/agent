//! Human-readable commands and the agent side of the local API.
//! Machine-readable output is independent of terminal styling.
use crate::{exit::Handle, expose::Exposed, settings::CONFIG_NAME};
use abyss_core::StateDir;
use abyss_device::DeviceHandle;
use abyss_panel::{Credentials, DeviceCredentials};
use anyhow::{Context as _, Result, bail};
use clap::{CommandFactory, Parser, Subcommand, builder::StyledStr, error::ErrorKind};
use clap_complete::Shell;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    io::{self, Write},
    net::{IpAddr, Ipv4Addr},
    path::PathBuf,
    time::Instant,
};
use tokio::sync::watch;

type Examples = &'static [(&'static str, &'static [(&'static str, &'static str)])];

const SHORT: Examples = &[(
    "Examples",
    &[
        ("join", "join a device with a code"),
        ("functions", "inspect local server permissions"),
        ("join --device", "require a personal device"),
        ("status", "see what the agent does"),
        ("upgrade", "install the latest stable release"),
        ("exit use Germany", "send the internet traffic through an exit"),
        ("expose 3000", "open a local website to the Mesh"),
    ],
)];

const LONG: Examples = &[
    (
        "Join",
        &[
            ("join", "choose the device owner in the panel"),
            ("join --device", "require a personal device"),
            ("join --if-changed -", "with a key from stdin, for scripts"),
        ],
    ),
    (
        "Look",
        &[
            ("status", "what the agent does"),
            ("status --users", "the devices that this server serves"),
            ("status --json", "for a program to read"),
            ("upgrade --check", "compare versions without installing"),
        ],
    ),
    (
        "Internet exit",
        &[
            ("exit import", "vless:// links or a subscription from stdin"),
            ("exit use Germany", "through this exit, with the kill switch"),
            ("exit auto", "through any exit that works"),
            ("exit off", "directly again"),
        ],
    ),
    (
        "Set up",
        &[
            ("functions allow lighthouse", "allow Lighthouse locally"),
            ("functions deny exit-node", "block Exit node locally"),
            ("upgrade", "update the installed agent and restart its service"),
            ("unit --device", "the service of a personal device"),
            ("completions zsh", "completions for the shell"),
            ("--config ./config.toml run", "with another configuration"),
        ],
    ),
];

const NOTES: &str = if cfg!(windows) {
    r"The service reads C:\ProgramData\Abyss\config.toml when present.
To join, import exits or recover, open the terminal as administrator.
Without a command the agent runs as the registered computer.
A key on the command line is visible to other processes, join - is not."
} else {
    "The service reads /etc/abyssd/config.toml when present.
Without a command the agent runs as the registered machine or computer.
A key on the command line is visible to other processes, join - is not."
};

/// Commands with what they are for, under the name that the program was
/// called by: the installer links it as `abyss`.
fn examples(groups: Examples, notes: &str) -> StyledStr {
    let called = std::env::args_os().next().map(PathBuf::from);
    let name = match called.as_deref().and_then(|path| path.file_stem()) {
        Some(name) if name == "abyss" => "abyss",
        _ => "abyssd",
    };
    let mut text = String::new();
    for (title, commands) in groups {
        text += &format!("{DIM}{title}:{DIM:#}\n");
        for (command, purpose) in *commands {
            // Windows has no units, and the installer updates the agent there.
            if cfg!(windows) && (command.starts_with("unit") || command.starts_with("upgrade")) {
                continue;
            }
            text += &format!("  {name} {command:<26}  {DIM}# {purpose}{DIM:#}\n");
        }
        text.push('\n');
    }
    (text + notes).trim_end().to_owned().into()
}

#[derive(Subcommand)]
pub enum ExposeAction {
    /// Show what is open to the Mesh, and to whom
    List {
        #[arg(long)]
        json: bool,
    },
    /// Close one port, or all of them
    Off { port: Option<u16> },
}

#[derive(Parser)]
#[command(
    version,
    about = "Abyss · VPN and Mesh agent",
    styles = HELP,
    after_help = examples(SHORT, ""),
    after_long_help = examples(LONG, NOTES)
)]
pub struct Options {
    /// Enable debug logging for the agent
    #[arg(short = 'v', long, global = true)]
    pub verbose: bool,
    #[arg(short = 'c', long, global = true, value_name = "FILE", help = format!("Read this TOML file instead of {CONFIG_NAME}"))]
    pub config: Option<PathBuf>,
    /// Override the private state directory (0700)
    #[arg(long, global = true, hide_short_help = true, value_name = "DIR")]
    pub state_dir: Option<PathBuf>,
    /// Trust only this PEM bundle for the panel, replacing the system roots
    #[arg(long, global = true, hide_short_help = true, value_name = "FILE")]
    pub ca: Option<PathBuf>,
    #[command(subcommand)]
    pub command: Option<Command>,
}

#[derive(Subcommand)]
pub enum Command {
    /// View or change local server permissions. Mesh remains connected.
    #[command(visible_alias = "roles", display_order = 3)]
    Functions {
        #[command(subcommand)]
        action: Option<crate::functions::Change>,
    },
    /// Join a device with a code or a network key
    #[command(display_order = 1)]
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
    /// Join this server with a key from stdin
    #[command(display_order = 6)]
    Enroll {
        /// Name shown in the panel
        #[arg(long)]
        hostname: Option<String>,
    },
    /// Print the systemd unit or the launchd job of the service
    #[command(display_order = 7, hide = cfg!(windows))]
    Unit {
        /// Request permission to create the Mesh interface on this computer
        #[arg(long)]
        device: bool,
        /// Print the unit that restores the kill switch before the network starts
        #[arg(long, conflicts_with = "device")]
        guard: bool,
    },
    /// Open a program of this computer to the Mesh
    #[command(display_order = 5, args_conflicts_with_subcommands = true)]
    Expose {
        #[command(subcommand)]
        action: Option<ExposeAction>,
        /// Port of the program on this computer, or http://localhost:PORT
        #[arg(value_name = "TARGET")]
        target: Option<String>,
        /// Port in the Mesh for websites and other HTTP, 80 unless given
        #[arg(long, value_name = "PORT", conflicts_with = "tcp", requires = "target", value_parser = clap::value_parser!(u16).range(1..))]
        http: Option<u16>,
        /// The same with a certificate that browsers know, 443 unless given
        #[arg(long, value_name = "PORT", conflicts_with_all = ["http", "tcp"], requires = "target", num_args = 0..=1, default_missing_value = "443", value_parser = clap::value_parser!(u16).range(1..))]
        https: Option<u16>,
        /// Port in the Mesh for any other protocol over TCP, the same unless given
        #[arg(long, value_name = "PORT", requires = "target", num_args = 0..=1, default_missing_value = "0")]
        tcp: Option<u16>,
        /// Control another Unix socket or Windows pipe
        #[arg(short = 's', long, global = true, value_name = "SOCKET")]
        socket: Option<PathBuf>,
    },
    /// Let the service tell systemd-resolved about the names of the Mesh
    #[cfg(target_os = "linux")]
    #[command(hide = true)]
    PermitNames,
    /// Check a Node API snapshot offline
    #[command(display_order = 8)]
    Check { snapshot: PathBuf },
    /// Show what the agent does
    #[command(display_order = 2)]
    Status {
        /// Query another Unix socket or Windows pipe
        #[arg(short = 's', long, value_name = "SOCKET", value_parser = clap::builder::NonEmptyStringValueParser::new())]
        socket: Option<String>,
        /// List served devices and traffic counters
        #[arg(long)]
        users: bool,
        /// Write one JSON object suitable for scripts
        #[arg(long)]
        json: bool,
    },
    /// Run as a computer of a private network
    #[command(display_order = 5)]
    Device,
    /// Run as a server with the roles from the panel
    #[command(display_order = 4)]
    Run {
        /// Load an offline snapshot for local testing
        #[arg(long)]
        snapshot: Option<PathBuf>,
        /// Listener IP address, defaults to 127.0.0.1
        #[arg(long)]
        listen: Option<IpAddr>,
        /// HTTPS port for the domains of the network, defaults to 443
        #[arg(long, value_parser=clap::value_parser!(u16).range(1..))]
        edge_port: Option<u16>,
        /// Permit private destinations on a loopback-only test listener
        #[arg(long, requires = "snapshot")]
        lab_private: bool,
        /// ACME directory for TLS-ALPN-01, defaults to provisioned PEM files
        #[arg(long, value_name = "URL")]
        acme_directory: Option<String>,
    },
    /// Send the internet traffic of this computer through an exit
    ///
    /// Selecting an exit also enables a persistent kill switch. When the
    /// exit does not work, nothing reaches the internet around it, also
    /// after a restart. Only "exit off" and "exit recover" lift the block.
    #[command(display_order = 3)]
    Exit {
        #[command(subcommand)]
        action: ExitAction,
        /// Control another Unix socket or Windows pipe
        #[arg(short = 's', long, global = true, value_name = "SOCKET", value_parser = clap::builder::NonEmptyStringValueParser::new())]
        socket: Option<String>,
    },
    /// Upgrade the installed agent to the latest stable release
    ///
    /// Downloads the official release from GitHub and verifies its checksum.
    /// The service restarts briefly. Registration and settings are preserved.
    /// In a terminal, installation asks for sudo if needed.
    #[command(visible_alias = "update", display_order = 9, hide = cfg!(windows))]
    Upgrade {
        /// Check for a newer release without downloading the binary or restarting
        #[arg(long)]
        check: bool,
    },
    /// Run or register the Windows service, for the installer
    #[cfg(windows)]
    #[command(hide = true)]
    Service {
        #[command(subcommand)]
        action: Option<ServiceAction>,
    },
    /// Print completions for the shell
    #[command(display_order = 10)]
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
    /// Use one exit, given by its name or number, or chosen from a list
    Use { name: Option<String> },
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

#[cfg(windows)]
#[derive(Clone, Copy, Debug, Subcommand)]
pub enum ServiceAction {
    /// Register this executable or update an earlier registration
    Install,
    /// Start the service and check that it stays
    Start,
    /// End the service and wait for it
    Stop,
    /// Remove the registration
    Remove,
}

#[cfg(windows)]
pub const ELEVATE: &str = "Run this in a terminal that was opened as administrator";

/// On Windows a terminal of everybody can look, and that of an administrator
/// can also choose an exit, as in the desktop application.
async fn connect(socket: &std::path::Path) -> Result<abyss_ipc::Client> {
    let client = abyss_ipc::Client::at(socket)?;
    #[cfg(windows)]
    if socket == std::path::Path::new(abyss_ipc::DEFAULT_SOCKET)
        && client.health().await == Err(abyss_ipc::Error::Denied)
    {
        return Ok(abyss_ipc::Client::at(abyss_ipc::DESKTOP_SOCKET)?);
    }
    Ok(client)
}

#[cfg(windows)]
pub fn service(action: ServiceAction) -> Result<()> {
    use abyss_win::service;
    anyhow::ensure!(abyss_win::acl::elevated(), ELEVATE);
    match action {
        ServiceAction::Install => service::install().context("Cannot register the service abyssd"),
        ServiceAction::Start => service::start().with_context(|| {
            format!(
                "The service abyssd did not start. See {}",
                crate::settings::log().display()
            )
        }),
        ServiceAction::Stop => service::stop().context("Cannot stop the service abyssd"),
        ServiceAction::Remove => service::remove().context("Cannot remove the service abyssd"),
    }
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

/// Something works as it should, with one fact about it.
pub fn ready(title: &str, label: &str, value: impl std::fmt::Display) -> Result<()> {
    let mut page = Page::new(Mark::Good, title);
    page.row(label, value);
    page.print()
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
    network_device: watch::Sender<String>,
    companion: watch::Sender<Option<std::sync::Arc<RuntimeStatus>>>,
    node_requests: watch::Sender<u64>,
    node_ready: watch::Sender<u64>,
    users: watch::Sender<Vec<User>>,
    exit: watch::Sender<Option<Handle>>,
    exposed: watch::Sender<Option<Exposed>>,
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

    /// Programs that this computer opens to the Mesh.
    pub fn set_exposed(&self, exposed: Exposed) {
        self.exposed.send_replace(Some(exposed));
    }

    pub fn exposed(&self) -> Option<Exposed> {
        self.exposed.borrow().clone()
    }

    pub fn set_info(&self, info: Value) {
        let Value::Object(fields) = info else { return };
        self.info.send_modify(move |current| match current {
            Value::Object(existing) => existing.extend(fields),
            _ => *current = Value::Object(fields),
        });
    }

    pub(crate) fn set_network_device(&self, id: &str) {
        self.network_device.send_if_modified(|present| {
            if present == id {
                return false;
            }
            id.clone_into(present);
            true
        });
    }

    pub(crate) fn network_device(&self) -> watch::Receiver<String> {
        self.network_device.subscribe()
    }

    /// An independent service, with only a short summary on the main socket.
    pub fn companion(&self) -> Self {
        let mut service = Self::new(self.log_level());
        // Either of them can be the one that runs the Mesh.
        service.exposed = self.exposed.clone();
        self.companion.send_replace(Some(std::sync::Arc::new(service.clone())));
        service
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
            let _ = tokio::time::timeout(std::time::Duration::from_secs(1), info.changed()).await;
        }
    }

    pub fn probe_map(&self) {
        if let Source::Mesh { handle, .. } = &*self.source.borrow() {
            handle.probe_map();
        }
    }

    /// The same restricted view as the desktop socket, for an embedded client.
    pub async fn device_status(&self) -> abyss_ipc::DeviceStatus {
        self.refresh_mesh().await;
        let mut status: abyss_ipc::DeviceStatus =
            serde_json::from_value(self.info.borrow().clone()).unwrap_or_default();
        if let Some(map) = &mut status.map {
            map.error = map.error.take().map(|_| "unavailable".into());
        }
        if let Some(names) = &mut status.names {
            names.error = names.error.take().map(|_| "unavailable".into());
        }
        status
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

mod view;
pub use view::error;
use view::{DIM, HELP, Mark, Page};
mod exit;
mod expose;
mod prompt;
pub use exit::exit;
pub use expose::expose;
#[cfg(any(target_os = "linux", target_os = "macos"))]
mod desktop;
mod endpoint;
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
    fn page(&self) -> Page {
        let (title, ids, next, command) = match &self.registration {
            Registration::Computer { device_id, network_id } => (
                "This computer is in a private network",
                vec![("Computer", device_id), ("Network", network_id)],
                "Start",
                "abyssd device",
            ),
            Registration::Machine { machine_id } => (
                "This server has joined an account",
                vec![("Machine", machine_id)],
                "Start",
                "abyssd run",
            ),
            Registration::Unregistered => ("Not joined yet", vec![], "Join", "abyssd join --help"),
        };
        let mark = if self.runtime.is_some() { Mark::Good } else { Mark::Off };
        let mut page = Page::new(mark, title);
        for (label, id) in ids {
            page.row(label, id);
        }
        let Some(Runtime { uptime_secs, details }) = &self.runtime else {
            page.row("Agent", "does not run");
            page.row(next, command);
            return page;
        };
        page.row("Agent", format_args!("runs for {}", span(*uptime_secs as i64)));
        match details {
            Details::Node { roles, online } => {
                let roles = status::functions(roles.iter().map(String::as_str));
                page.row("Functions", if roles.is_empty() { "none".into() } else { roles });
                page.row("Online", online);
            }
            // render_device shows a computer's Mesh.
            Details::Waiting | Details::Mesh { .. } => page.row("Functions", "waiting for an assignment"),
        }
        page
    }
}

pub fn functions(state: &StateDir, action: Option<&crate::functions::Change>) -> Result<()> {
    let (permissions, personal) = crate::functions::Local::change(state, action)?;
    let roles = permissions.roles();
    let mut page = Page::new(Mark::Good, if personal { "Personal device" } else { "Network device" });
    for (role, label) in [
        ("exit_node", "Exit node"),
        ("relay", "Lighthouse"),
        ("forwarder", "Transit node"),
        ("edge", "Domains"),
    ] {
        page.row(
            label,
            if roles.iter().any(|r| r == role) {
                "allowed"
            } else {
                "blocked"
            },
        );
    }
    page.note("An administrator assigns allowed functions in the panel.");
    page.print()
}

/// systemd runs this as root before the service, which has no rights of its
/// own there. Versions of polkit before 0.106 read the other file.
#[cfg(target_os = "linux")]
pub fn permit_names() -> Result<()> {
    use std::{fs, os::unix::fs::PermissionsExt, path::Path};
    for (dir, name, text) in [
        (
            "/etc/polkit-1/rules.d",
            "50-abyssd.rules",
            include_str!("../../../deploy/abyssd.rules"),
        ),
        (
            "/etc/polkit-1/localauthority/50-local.d",
            "50-abyssd.pkla",
            include_str!("../../../deploy/abyssd.pkla"),
        ),
    ] {
        let path = Path::new(dir).join(name);
        if !Path::new(dir).is_dir() || fs::read_to_string(&path).is_ok_and(|current| current == text) {
            continue;
        }
        // polkit looks at a file as soon as it appears under its final name.
        let fresh = Path::new(dir).join(format!(".{name}.new"));
        fs::write(&fresh, text).context("Cannot write the permission for polkit")?;
        fs::set_permissions(&fresh, fs::Permissions::from_mode(0o644))?;
        fs::rename(fresh, path)?;
    }
    Ok(())
}

pub fn unit(device: bool, guard: bool) -> Result<()> {
    let unit = if guard {
        include_str!("../../../deploy/abyssd-guard.service").to_owned()
    } else if cfg!(windows) {
        bail!("Windows has no file for a service. The installer registers it")
    } else if cfg!(target_os = "macos") {
        include_str!("../../../deploy/io.abyssd.daemon.plist").to_owned()
    } else {
        let server = include_str!("../../../deploy/abyssd.service");
        if device {
            server
                .replace("RuntimeDirectory=abyssd\n", "RuntimeDirectory=abyssd abyss-ipc\n")
                .replacen("[Unit]\n", "[Unit]\nWants=abyssd-guard.service\n", 1)
        } else {
            server.to_owned()
        }
    };
    io::stdout().lock().write_all(unit.as_bytes())?;
    Ok(())
}
