# Abyss agent

Turns a Linux server into a VPN node for stock VLESS and Hysteria 2 clients.
It also connects Linux and macOS computers in a private network.

## Overview

This repository contains the agent of [Abyss](https://github.com/abyss-hq), the program `abyss`.
It joins a machine to an account once and then does what the panel tells it:

* an **exit node** takes VLESS + REALITY and Hysteria 2 connections from ordinary clients
  (Xray, sing-box and the apps built on them) and sends their traffic to the internet.
  Behind an HTTPS server it takes VLESS over WebSocket
* a **forwarder** passes TCP and UDP to another node. It cannot read the traffic
* a **relay** passes on what the computers of a private network say to each other,
  and cannot read it
* an **edge** opens the links of the members of a network, at domains of its owner and
  over HTTPS: an app gets its settings there

One machine can be all of them at once.

On a computer of a person the same agent joins a **private network**: the computer
gets an address that the others reach, directly or over a relay, and the access rules
of the network say who may open what on it. It can also send all of its internet traffic
through an exit node, with a [kill switch](docs/exit.md).

All of it is one Rust binary. An edge and a relay can also run as a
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
