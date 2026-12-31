# Abyss agent

Turns a Linux server into a VPN node for stock VLESS and Hysteria 2 clients.
It also connects Linux and macOS computers in a private network.

## Overview

This repository contains the agent of [Abyss](https://github.com/abyss-hq), the program `abyss`.
On a Linux server, an administrator can enable any combination of three functions.

* **Exit node** accepts VLESS + REALITY and Hysteria 2 connections from ordinary
  clients such as Xray and sing-box. It sends their traffic to the internet.
  Behind an HTTPS server it can take VLESS over WebSocket.
* **Relay** has two independent services. **Connect Mesh computers** helps computers
  find a direct UDP path and carries their encrypted packets when they need it.
  **Traffic forwarding** accepts connections for a selected Exit node or another
  Relay's Mesh service in the same network. Enable either service or both.
* **Edge** serves subscription links over HTTPS on the network owner's domains.

Exit node and the Mesh service can share one REALITY listener. For example, a
Relay can serve Mesh on TCP 443 and forward TCP 8443 to a second server's
REALITY listener. A UDP forwarding path can lead to a Hysteria 2 inbound.
[Node API v1](protocol/v1/README.md) keeps the service identifiers `relay` and
`forwarder` for compatibility.

Joining as a computer enables no server functions. The computer gets a **private
network** address that other computers can reach directly or through a Relay,
subject to network access rules. It can also send all of its internet traffic
through an exit node, with a [kill switch](docs/exit.md).

All of it is one Rust binary. Edge and the Mesh service of Relay can also run as a
[Cloudflare Worker](crates/abyss-cloudflare/README.md), without a server.
The panel lives in a separate repository. The [node API](protocol/v1/README.md)
describes how the agent and panel communicate.

## Using

On a server with systemd (amd64 or arm64), with the address of your panel:

```
curl -fsSL https://panel.example.com/install.sh | sudo sh
```

It prints a link and a code; approve the machine in the panel and it is there.
The same command updates the agent. To see what it is doing, or to remove it:

```
sudo abyss status
curl -fsSL https://panel.example.com/install.sh | sudo sh -s -- --uninstall
```

To add a computer to a private network, a Mac as well, run this on it and enter the code
in the panel:

```
curl -fsSL https://panel.example.com/install.sh | sudo sh -s -- --device
```

[docs/install.md](docs/install.md) has the rest: join keys, the config file, the state
directory and a panel with a build of its own.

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
