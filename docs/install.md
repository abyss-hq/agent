# Installing the agent

The service runs as `abyssd`. The installer links `abyss` to the same executable for interactive commands. Linux supports network and personal devices. The installers on macOS and [Windows](#windows) register a personal device.

## Build for the current host

Run this from the root of the workspace on each target machine.

```sh
cargo xtask package
```

For a local build with debug symbols, use `cargo xtask package --debug`. Both modes write to `dist/agent`, so use a separate checkout for local experiments if that directory supplies a live panel. The command builds one native executable and refreshes `SHA256SUMS` from the supported filenames that are present.

| Host | Filename |
| --- | --- |
| Linux x86-64 | `abyssd-linux-amd64` |
| Linux arm64 | `abyssd-linux-arm64` |
| macOS Intel | `abyssd-darwin-amd64` |
| macOS Apple Silicon | `abyssd-darwin-arm64` |
| Windows x86-64 | `abyssd-windows-amd64.exe` and `wintun-windows-amd64.dll` |

## Release targets

On Linux, install the two musl targets of Rust and a matching musl C/C++ cross
toolchain for each. Put the binaries prefixed with
`x86_64-unknown-linux-musl-` and `aarch64-unknown-linux-musl-` on `PATH`,
for example those of [cross-tools/musl-cross](https://github.com/cross-tools/musl-cross). The build needs GCC, G++, ar, ranlib,
the C++ static archive, the target sysroot and GNU readelf. In addition to
the [native build dependencies](development.md#build), use Bash 4
or later. Each command writes one binary and refreshes the checksums.

```sh
rustup target add x86_64-unknown-linux-musl aarch64-unknown-linux-musl
cargo xtask package --target x86_64-unknown-linux-musl
cargo xtask package --target aarch64-unknown-linux-musl
```

The build checks the ELF machine and rejects binaries with a dynamic loader
or shared library dependencies. System CA certificates are still needed for
HTTPS. A later `cargo xtask package` without a target replaces the matching
file with a host build, which can depend on glibc.

On a Mac with the Xcode command line tools, build both architectures.

```sh
rustup target add aarch64-apple-darwin x86_64-apple-darwin
cargo xtask package --target aarch64-apple-darwin
cargo xtask package --target x86_64-apple-darwin
```

On Windows, install the C++ build tools of Visual Studio, CMake, LLVM and NASM. The
program contains the C runtime. The driver of its network interfaces is a library of
its own that [WireGuard](https://www.wintun.net) has signed. The script checks the
download, and the second command adds the library to the package.

```sh
cargo xtask package --target x86_64-pc-windows-msvc
bash xtask/wintun.sh wintun.dll && cargo xtask wintun wintun.dll
```

To combine the platforms, copy the binaries for macOS and Windows from the same
revision into `dist/agent` on Linux before the last Linux packaging command. Check
that `SHA256SUMS` contains all the filenames. From inside `dist/agent`,
verify it with `sha256sum -c SHA256SUMS` on Linux or
`shasum -a 256 -c SHA256SUMS` on macOS. The installer downloads the
checksum and binary from the same source, so that source must be trusted.

## Supply the panel or a local directory

For a self-hosted panel, set its `ABYSS_AGENT_DIR` to the absolute directory containing the binaries and `SHA256SUMS`. The files must be readable inside the server process or container. The existing server exposes them at `/agent/<filename>`. A panel that serves its original installer selects this directory when it finds the checksum file. It still obtains its installer script from its pinned agent package.

The installer in `deploy/install.sh` also works directly. It downloads the latest [release](https://github.com/abyss-hq/agent/releases). A panel with a build of its own replaces that address with its `/agent`. A missing binary or checksum stops installation. To use binaries from a local build, supply the directory explicitly.

```sh
sudo sh deploy/install.sh --url https://panel.example.org --from "$PWD/dist/agent"
```

A fresh installation on Linux offers the owner choice in the panel when Mesh is available. An administrator can choose the network or a member. A member can join a personal device. To require a personal device explicitly, use `--device`. A machine join key always selects the network. A trusted HTTPS directory can also be supplied with `--from`. For interactive installation, use the code so secrets stay out of shell history.

The installer verifies the executable and joins before replacing the running service. Repeat the command with the same panel address or key to upgrade an existing installation. This also updates its service permissions. A personal device whose signed network map confirms removal needs approval again.

Both Linux units run as `abyssd` with `CAP_NET_ADMIN` for the Mesh interface and `CAP_NET_BIND_SERVICE` for privileged ports. Personal devices also get `abyssd-guard.service` to restore the kill switch before networking starts. The macOS installer uses the launchd job `io.abyssd.daemon`.

## Upgrade the agent

Run `abyss upgrade --check` to compare the local version with the latest
stable GitHub release. Anyone can check without downloading a binary or
restarting the service. To install a newer release, run `abyss upgrade`.
`abyss update` accepts the same options. If the installed version is already
current or newer, the command leaves the agent running.

Installation requires the standard root-owned `/usr/local/bin/abyssd` and a
running systemd or launchd service. In a terminal the command asks for sudo
when needed. For unattended use, run it as root. Older agents that lack the
command need one installer update first.

The command downloads the binary and its `SHA256SUMS` from the same release
in `abyss-hq/agent`. You must trust this source, even if you originally
installed from a private panel. After verifying the checksum and version,
it replaces the binary and restarts the agent. Mesh connections may briefly
drop. If the new process fails to start or exits during the first five
seconds of monitoring, the command tries to restore the previous binary
and restart the service.

Registration, settings and the service definition stay in place. Run the
installer again if a release needs new service permissions. A manual
upgrade is independent of the panel's managed update schedule.

## Managed agent updates

On a Linux network device managed through an infra provider, the panel adds
`--managed` to the first installation command. To enable the same updater on
an existing machine, use your panel address and run

```sh
curl -fsSL https://panel.example.com/install.sh | sudo sh -s -- --enable-updates
```

This checks the current agent's identity with the panel and leaves its binary,
credentials and service in place. It requires systemd, Python 3.8 or later,
`flock`, and HTTPS access to the panel and GitHub. The panel refuses personal
devices and machines without a provider binding.

The `abyssd-updates.timer` unit checks once a minute for a version selected by a
network administrator. The root-owned helper pins the panel address and machine
ID. It only accepts a higher stable release from `abyss-hq/agent`, verifies its
SHA256SUMS entry and binary version, and confirms the same request with the panel
immediately before replacement. It replaces `/usr/local/bin/abyssd` and, if the
release brings another one, `abyssd.service`. Put your own settings into a drop-in
(`systemctl edit abyssd`), which stays.

The helper then watches the new agent for a minute. If the process ends or
restarts in that time, the previous binary and unit come back and the panel shows
the failure. The agent continues to run as `abyssd`. A report after that minute
confirms the running version. If you have stopped the agent, start
it first. A new release alone never triggers an installation.

The helper does not replace itself. One that was enabled with agent 0.3.0 or
earlier leaves the unit as it is and checks the new agent for two seconds only. Run the
command above once more to renew it.

Inspect the updater with `sudo journalctl -u abyssd-updates.service`. To stop
checking, run `sudo systemctl disable --now abyssd-updates.timer`. Uninstalling
the agent also removes the updater and its binding.

## Local permissions

By default, the network's devices allow all server functions. Personal devices deny all of them, including on Linux. An administrator still needs to assign each allowed function. A device can join Mesh with no functions assigned.

```sh
sudo abyss functions
sudo abyss functions allow lighthouse transit
sudo abyss functions deny exit-node
sudo abyss functions deny all
```

The functions are `exit-node`, `lighthouse`, `transit` and `domains`, and `all` stands for every one of them. The older words still work: `relay-mesh` is `lighthouse`, `forwarding` is `transit`, `edge` is `domains`, and `relay` is `lighthouse` and `transit` together. Agents before this change know only the older words. The alias `abyss roles` accepts the same arguments. Permissions are local to the agent. A denial stops the function even while the panel is unavailable. The panel can keep the assignment. Re-enabling a function waits for fresh settings from the panel.

Only use a trusted device as an Exit node. Anyone with root access on it can read the credentials the function needs to serve its clients. A personal device leaves with its owner.

The service stores local permissions in `functions.json` in the private state directory. Each additional service uses its own subdirectory for credentials, keys and cached state. Keep them private and back them up together.

## Linux desktop

A Linux Mesh computer with the default status socket can serve the separate
Abyss Desktop application. Its Debian package supplies the polkit actions
`net.abyss.agent.view` and `net.abyss.agent.control`. The active local user
can read Mesh and exit status. Changing the exit requires administrator
authentication through the desktop session. Polkit may remember the grant
briefly. Missing policy, a missing system bus or an inactive session denies
access by default.

The device unit creates a second runtime directory named `abyss-ipc`. The
agent exposes [the desktop API](../crates/abyss-ipc/) at
`/run/abyss-ipc/desktop.sock`. It checks the connecting process on each
request. The private socket remains at `/run/abyssd/abyssd.sock` with mode
0600. Server units keep just the private socket.

To upgrade a computer with an older unit, repeat the device installation
with the same panel address and a compatible agent build. The installer
refreshes both the binary and the unit. Check for
`RuntimeDirectory=abyssd abyss-ipc` in `systemctl cat abyssd.service`.
Run `abyss status -s /run/abyss-ipc/desktop.sock --json` as the logged-in
desktop user to test viewing. Keep the state directory private and run the
GUI without sudo. Imports and [exit recovery](exit.md) stay in the CLI.

## macOS desktop

The system launchd job for a personal device with the default socket also
serves `/var/run/abyss-ipc/desktop.sock`. The logged-in user can read the
same filtered status as the Mac app without sudo.

```sh
abyss status
abyss status --json
abyss exit list
```

An explicit `--socket` or a custom socket in the configuration takes
precedence. For full diagnostics, use `sudo abyss status`. An older CLI
can query the desktop listener with `abyss status -s /var/run/abyss-ipc/desktop.sock`.

The agent checks the kernel-provided peer UID against the current owner of
`/dev/console` on every request. Processes running as the active non-root
user can view filtered device status. To select an exit, choose automatic
selection or turn off VPN, that user must also be a direct member of the
local `admin` group or have it as their primary group. This policy applies
to all processes of that user. The desktop app handles confirmation before
changing the persistent kill switch. The socket does not permit imports,
recovery, server counters or arbitrary commands.

The private socket stays in the root-only directory. Failure to create the
desktop socket does not prevent the private listener or Mesh from starting.

## Windows

The agent needs Windows 10 version 1809, Windows Server 2019 or later on amd64. A
panel serves `install.ps1` with its own address. The script of the repository takes
the address and a directory with binaries.

```powershell
irm https://panel.example.com/install.ps1 | iex
powershell -ExecutionPolicy Bypass -File deploy\install.ps1 -Url https://panel.example.org -From C:\agent
```

Without the rights of an administrator the script asks Windows for them and goes on
in a new window. It checks both files against `SHA256SUMS` and joins before it
replaces anything. Repeat the command to update. If the new version does not start,
the one before comes back.

| | Windows |
| --- | --- |
| Programs | `C:\Program Files\Abyss`, added to the `Path` of the computer |
| State, settings and log | `C:\ProgramData\Abyss` with `config.toml` and `abyssd.log`, open to administrators and the system alone |
| Service | `abyssd`, as the system. Windows starts it with the computer and again 5 seconds after a failure |
| Status | The pipe `\\.\pipe\ProtectedPrefix\Administrators\Abyss\agent` |
| Firewall | The group `Abyss`: incoming connections of the agent, and those of Mesh to the address of this computer. [Access rules](mesh.md) decide which devices get that far. An update keeps your changes to these rules |

Everybody who is logged in can run `abyss status`. An administrator can also choose
an exit in an ordinary terminal. To join, import exits or recover, open the terminal
as administrator. A desktop application uses the pipe `...\Abyss\desktop` under the
same rules. The system tells the agent who is at the other end of each request.

The agent restarts with `Restart-Service abyssd`. To remove it, run the script with a
switch. `-Purge` deletes its identity as well.

```powershell
& ([scriptblock]::Create((irm https://panel.example.com/install.ps1))) -Uninstall -Purge
```

The program has no signature of a publisher yet. Smart App Control, which some new
installations of Windows 11 turn on, blocks such programs.

## Settings and state

The service needs no settings. It reads `/etc/abyssd/config.toml` if present, and [deploy/config.toml](../deploy/config.toml) shows every key with its default. An unknown key or a wrong value stops the agent and names the line. `abyssd -c /path/to/config.toml` uses another file, and flags override it. The optional `-v` selects debug logging.

| Default | Linux | macOS |
| --- | --- | --- |
| State | `/var/lib/abyssd` | `/var/db/abyssd` |
| Status | `/run/abyssd/abyssd.sock` | `/var/run/abyssd/abyssd.sock` |

With a `state_dir` of its own an agent has its status socket there, as `status.sock`. The listener defaults to `0.0.0.0`. `panel.ca_file` selects a replacement PEM trust bundle. Use HTTPS for enrollment and operation. The lab option `panel.allow_insecure_http` allows HTTP only for private and loopback IP literals. Keep `allow_private_destinations` disabled on public servers.

With every report the panel gets to know how busy the machine is: the use of its processors, memory and the disk of `/` or of Windows, and the bytes on its network interfaces. It learns no names of programs, files or connections. `monitor = false` turns this off. A personal computer does not say it until its owner sets `monitor = true`. Restart the service after a change.

Every device of a Mesh also tells the panel [what it is and how much it exchanged](mesh.md#what-the-panel-gets-to-know) with the others. With `monitor = false` it keeps the traffic to itself.

The state directory is private: 0700, and on Windows only the system, administrators and the account that runs the agent may own or open it. Keep `install_id`, `credentials.json`, keys, maps and snapshots together when switching binaries. Stop any other agent using this directory first. The identity selects server or computer mode when `abyssd` runs without a command.

If the computer lost its key file, repeat `join --device --url` with the
panel address. The new key is saved after approval. When credentials are
damaged, an explicit join with a URL or machine key can restore them only
if the remaining private files identify the role unambiguously. Startup
and `join --if-changed` never initiate recovery. Preserve the original
state for inspection if the role is uncertain or an existing key is corrupt.

## A node without an address of its own

An exit node and a relay with the transport `ws` listen for plain HTTP on the port that the panel gives them, and need neither a public IPv4 address nor UDP. A server in front ends TLS for their name: a reverse proxy, a CDN, or the entry of a hosting platform that runs the agent in a container. Both may have the same port. For nginx:

```nginx
server {
    listen 443 ssl;
    server_name node.example.org;
    ssl_certificate     /etc/ssl/node.example.org.pem;
    ssl_certificate_key /etc/ssl/node.example.org.key;
    access_log off;

    location / {
        proxy_pass http://127.0.0.1:8080;
        proxy_http_version 1.1;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection "upgrade";
        proxy_buffering off;
        proxy_read_timeout 1h;
    }
}
```

The path of a relay is a credential of the network, so keep it out of logs. Do not open the port itself to the internet, as nothing encrypts it there. In a container keep the state directory on a volume, or the computers have to learn the new key of the relay after every start. `ABYSS_JOIN_TOKEN` joins without a terminal. Everything but the WebSocket gets a 404, so let the platform check the port and not a page.

REALITY needs an address of the node itself, so an application takes the certificate of the server in front, and whoever runs that server sees the VPN traffic after TLS. Prefer another transport where the node has an address. All clients come from the address of the server in front: an access rule that lets devices in only through a Relay entrance keeps them out here, unless that server provides the entrance.

Such a relay cannot tell computers how the internet sees them. More of their traffic stays on the relay than with one that has an address and UDP.

## Commands

- `abyss join --url https://panel.example.org` displays an approval link and code. On a terminal it asks for an address that it does not know.
- `abyss join --device --url https://panel.example.org` joins a private network.
- `abyss join --if-changed -` reads a single machine join key from standard input. The daemon also understands `ABYSS_JOIN_TOKEN` at startup.
- `abyss unit` prints the unit for the current enrollment. `abyss unit --device` requests a Mesh unit explicitly.
- `sudo abyss exit list` shows the [internet exits](exit.md) and the kill switch of a Mesh computer.
- `sudo abyss status --json` queries the local socket. Use `--users` on a server for counters by device ID or `-s /path/to/socket` to select a socket. The HTTP routes are `GET /v1/healthz`, `GET /v1/status` and, on servers, `GET /v1/users`.

Colors and movement appear on a terminal only. `NO_COLOR=1` turns the colors off, `CLICOLOR_FORCE=1` keeps them in a pipe. Scripts should read `--json`, the text may change.

When the service is stopped or restarted, the agent tells the panel, which shows it as stopped until it is back. An agent that is killed or loses its connection cannot say so, and the panel notices its silence.

To remove the service and preserve its identity, use `sudo sh deploy/install.sh --uninstall`. This also releases the kill switch of a selected exit. Adding `--purge` deletes the default state directory. Removing the panel record is a separate action.
