# Abyss agent

The agent connects Linux, macOS, Windows and Android devices to a private Mesh network.
A Linux device can also serve VPN clients, relay traffic or open subscription links.

## Overview

This repository contains the agent of [Abyss](https://github.com/abyss-hq), the program `abyss`.
On a Linux server, an administrator can enable any combination of three functions.

* **Exit node** accepts VLESS + REALITY and Hysteria 2 connections from ordinary
  clients such as Xray and sing-box. It sends their traffic to the internet.
  Behind an HTTPS server it can take VLESS over WebSocket.
* **Relay** has two independent services. **Connect Mesh computers** helps computers
  find a direct UDP path and carries their encrypted packets when they need it.
  Without one the panel can introduce two computers if one of them accepts UDP
  from outside.
  **Traffic forwarding** accepts connections for a selected Exit node or another
  Relay's Mesh service in the same network. Enable either service or both.
* **Edge** serves subscription links over HTTPS on the network owner's domains.

Exit node and the Mesh service can share one REALITY listener. For example, a
Relay can serve Mesh on TCP 443 and forward TCP 8443 to a second server's
REALITY listener. A UDP forwarding path can lead to a Hysteria 2 inbound.
[Node API v1](protocol/v1/README.md) keeps the service identifiers `relay` and
`forwarder` for compatibility.

A device can have a Mesh address with all three functions off. In a network
with Mesh enabled a Linux device can also use its own Mesh address while
serving traffic. Access rules determine which peers can reach it. A personal
device can send its internet traffic through an exit node with a
[kill switch](docs/exit.md).

On Android the [Abyss app](https://github.com/abyss-hq/app/tree/main/android) embeds
the personal agent. [One Android VPN](docs/android.md) carries Mesh and an optional
internet exit. The app runs without root and updates the agent with the APK.

On servers and desktops the agent is one Rust binary. Edge and the Mesh service of Relay can also run as a
[Cloudflare Worker](crates/abyss-cloudflare/README.md), without a server.
The panel lives in a separate repository. The [node API](protocol/v1/README.md)
describes how the agent and panel communicate.

## Using

On Android, open **Join a network** in the [app](docs/android.md) and enter
your panel address. You can also import an exit without joining Mesh.

For the desktop or server installer use the address of your panel. Run the same command on Linux with systemd
(amd64 or arm64) and on macOS.

```sh
curl -fsSL https://panel.example.com/install.sh | sudo sh
```

On Windows 10 version 1809 or later (amd64), run this in PowerShell. It asks
for the rights of an administrator by itself.

```powershell
irm https://panel.example.com/install.ps1 | iex
```

Open the displayed address and type the code. For a new Linux device the
panel can offer a choice of owner. A network device allows all server
functions by default. A personal device starts with all of them denied.
A Mac and a computer with Windows join as personal devices. Running the installer again updates the
agent and service permissions without changing the owner. On managed Linux
servers the panel can also request a [specific newer release](docs/install.md#managed-agent-updates).

To [upgrade the installed agent](docs/install.md#upgrade-the-agent) from GitHub,
check the latest stable version and install it when ready. The service restarts
briefly if there is an update.

```sh
abyss upgrade --check
abyss upgrade
```

An administrator selects functions in the panel. Local permissions take
precedence. On Linux, to let an administrator assign just the Mesh service
of Relay to a new personal device, then withdraw that permission, use

```sh
sudo abyss functions allow relay-mesh
sudo abyss functions
sudo abyss functions deny relay-mesh
```

See [installation and local permissions](docs/install.md#local-permissions)
for the other functions and the risks of enabling an Exit node. Check status
and remove the service with

```sh
sudo abyss status
curl -fsSL https://panel.example.com/install.sh | sudo sh -s -- --uninstall
```

[Windows](docs/install.md#windows) has its own commands for this.

## Building

We require Rust 1.101, a C and C++ compiler, CMake, Clang and Perl.

```
cargo build --locked -p abyssd   # target/debug/abyssd
cargo xtask check                # format, lints and tests
cargo xtask package              # a release binary in dist/agent
```

[docs/development.md](docs/development.md) has the map of the code and the tests that need
root or real clients. [Releases](https://github.com/abyss-hq/agent/releases) are built by
GitHub from the commit of their tag. To check a download:

```
sha256sum --check --ignore-missing SHA256SUMS
gh attestation verify abyssd-linux-amd64 --repo abyss-hq/agent
```

## Bugs

Please file any issues on [the issue tracker](https://github.com/abyss-hq/agent/issues).
Leave out join keys, client links and the files in `/var/lib/abyssd`.

## Contributing

PRs welcome! Commit messages follow [Conventional Commits](https://www.conventionalcommits.org):
`feat:` and `fix:` make the next release and its changelog.

## Legal

[MPL-2.0](LICENSE). The proxy is built with [meow-rs](https://github.com/meow-rs/meow-rs) (MIT)
and the mesh with [awgtun](https://github.com/AYastrebov/awgtun) (BSD-3-Clause).
On Windows the network interfaces belong to [Wintun](https://www.wintun.net), which a release
carries as its authors have signed it, under the license of their prebuilt binaries.
