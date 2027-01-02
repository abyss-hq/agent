# Developing the agent

- [Build](#build)
- [Run it locally](#run-it-locally)
- [Run it with a panel](#run-it-with-a-panel)
- [Code map](#code-map)
- [Checks](#checks)
- [Boundaries](#boundaries)

## Build

The standalone agent runs on Linux and macOS on x86-64 and arm64, and on Windows on x86-64.
The [Android app](android.md) builds the personal agent as a JNI library for arm64 and x86-64. It needs stable Rust 1.101,
a C and C++ compiler, CMake, Clang with libclang, Perl, pkg-config, Git and a linker.
On macOS the Xcode command line tools have most of that. Windows needs the build tools of
Visual Studio and NASM. BoringSSL and AWS-LC are
built from source. The first build downloads what `Cargo.lock` pins.

`cargo xtask package` prepares a binary for this machine and `SHA256SUMS` in
`dist/agent`. [Release targets](install.md#release-targets) says how the static Linux
binaries, both Mac binaries and that for Windows are built. From Linux,
[cargo-xwin](https://github.com/rust-cross/cargo-xwin) checks and builds the Windows code:
`cargo xwin clippy --target x86_64-pc-windows-msvc --workspace --all-targets`.

## Run it locally

An idle snapshot starts the control socket without opening a public port. Use a new
private directory. Ctrl-C stops the daemon and removes the socket.

```sh
target/debug/abyssd check protocol/v1/testdata/config.several.json
target/debug/abyssd --state-dir "$PWD/.state" run \
  --snapshot protocol/v1/testdata/config.idle.json
target/debug/abyssd --state-dir "$PWD/.state" status --json   # in a second terminal
```

The fixtures contain public test identities. Never serve them on a public interface. A
local snapshot is refused in a registered directory. `--lab-private` requires a loopback
listener and permits loopback, RFC 1918 and ULA destinations for local tests.

## Run it with a panel

With a state directory of its own the agent reads no settings of the installed service,
its listeners stay on 127.0.0.1 and ACME is off. Flags change that, see `abyssd run --help`.

```sh
target/debug/abyssd --state-dir "$PWD/.state" join --panel https://panel.example.org
target/debug/abyssd --state-dir "$PWD/.state" run --listen 0.0.0.0
```

Use one state directory for each installation. On a new Linux installation
`join` offers the owner choice in the panel. `join --device` requires a
personal device. Start the agent without a subcommand to select its services
from the saved enrollment. `services.rs` isolates the secondary registration,
and `functions.rs` restricts live and cached server settings. Verify the
active allowance with `abyss functions`. Without ACME put
`tls.pem` and `tls.key` into the state directory. Running listeners pick up a renewed pair
without a restart. [Settings](install.md#settings-and-state) has the file of the service.

## Code map

| Crate | Responsibility |
| --- | --- |
| `abyssd` | Commands, local access policy, configuration, listener lifecycle, reporting, Mesh mode, TUN, internet exit and kill switch |
| [`abyss-jni`](../crates/abyss-jni/) | Personal agent for Android, VPN service commands, tunnel handoff and packet routing |
| [`abyss-ipc`](../crates/abyss-ipc/) | Client for the local Unix socket or Windows pipe, shared status types and optional server for the CLI and Desktop |
| `abyss-protocol` | Schema-generated Node API types, validation and signed map verification |
| `abyss-panel` | Registration, authenticated HTTP requests, session state and subscription forwarding |
| `abyss-core` | Private state files, destination address policy, the network card of the agent's own connections on Windows and Linux TCP diagnostics |
| `abyss-proxy` | Native VLESS, REALITY, Vision, XUDP, XHTTP over HTTP/2, gRPC, WebSocket, Hysteria 2, egress and per-device usage |
| `abyss-node` | Transit node over TCP/UDP, domains and ACME |
| `abyss-relay` | Lighthouse and WATCH. Built for WebAssembly too, there without UDP |
| [`abyss-cloudflare`](../crates/abyss-cloudflare/README.md) | Domains and Lighthouse on Cloudflare Workers |
| `abyss-wire` | Mesh messages, Noise registration, framed streams and the VLESS request without a flow |
| `abyss-mesh`, `abyss-device` | ACLs, peer paths, AmneziaWG and device runtime |
| `abyss-monitor` | How busy the machine is, for the reports: processors, memory, disk and network |
| `abyss-portmap` | Network observation and UDP mappings via PCP, NAT-PMP and UPnP |
| `abyss-win` | All calls to Windows without a safe crate: access to files and pipes, the service, sockets and interfaces |
| `xtask` | Local checks, native packages and interoperability tests |

The transports of the proxy come from meow-rs, and the sessions of the mesh from awgtun.
Authentication, policy, accounting and the lifetime of the listeners are here.

## Checks

```sh
cargo xtask check
ABYSS_STOCK_XRAY=/absolute/path/to/xray cargo xtask interop
```

The first runs rustfmt, Clippy and the tests, then builds the daemon. The second sends TCP
and UDP through a stock Xray client, and with `ABYSS_STOCK_SINGBOX` through sing-box as well.
The Worker has a [separate local test](../crates/abyss-cloudflare/README.md#local-checks) in workerd.
Some tests need root in namespaces of their own, or programs that are not here:

- [Android](android.md#verify) uses the app, an emulator and two isolated exit nodes.
- [exit.md](exit.md#verify): the kill switch, end to end, on Linux and Windows
- `cargo test -p xtask --test install_windows -- --ignored`: the installer and the service on a Windows computer without an agent
- [mesh.md](mesh.md#tests): network interfaces, routers and direct paths
- [clients.md](clients.md): older clients, Chromium, HTTP/3 and DNS
- [lists.md](lists.md#offline-https-integration-test): the lists of an exit node
- [crates/abyss-node](../crates/abyss-node/README.md): certificates from a local Pebble

The protocol between computers and relays is in [wire.md](wire.md).

## Boundaries

- Mesh routes the private IPv4 network 100.64.0.0/10. It adds the
  [names](mesh.md#names) of its devices to the system DNS and leaves the rest
  of that and Internet default routes in place until an [exit](exit.md) is
  selected. An [exposed program](mesh.md#expose-a-program) is open to the
  Mesh alone, over HTTP, HTTPS or plain TCP. Without an exit a computer reaches the internet directly and reveals
  its address. An exit is an ordinary Exit node, never another computer. The
  panel does not offer exits to a computer yet, so their links are imported
  by hand.
- Linux TUN, macOS utun and Wintun have kernel UDP tests. A signed map can change
  an active computer's Mesh address without replacing its interface.
  Direct paths support IPv6 endpoints, prediction for regular NAT port
  increments and [IPv4 port mappings](mesh.md#router-mappings).
  Each Lighthouse has one active lane.
- Exit nodes enforce site rules using requested names, HTTP Host and TLS or
  QUIC SNI. Names discovered for IP destinations only affect admission.
  HTTP names come from complete HTTP/1 request heads of up to 8 KiB.
  ECH exposes the outer name. Unknown traffic follows the IP policy. Initial
  protocol inspection waits up to 200 ms. The BitTorrent switch blocks plain
  TCP handshakes and µTP SYN packets. DHT, trackers and encrypted handshakes
  can still pass.
- Each listener is reconciled independently. Unchanged profiles keep their
  sessions during a neighboring port change. A failed bind is retried and
  readiness is reported per entrance. The shared TCP port also supports
  domains alongside a Transit node. On that port the primary REALITY
  listener can serve more profiles: the first byte tells Vision from HTTP/2,
  and an HTTP/2 connection belongs to the profile of its first request that
  has one. Strangers reach the REALITY target before either is looked at.
  The local status socket shows lifetime usage.
  Unsent traffic deltas stay in memory and can be lost on process failure.
  An agent that is told to stop has two seconds to send them. Its last report
  has `stopping`, also without traffic or while a listener is retried.
- Hysteria 2 accepts NAT port changes on the same entrance. Direct clients
  can move between unlisted addresses. Each address of a Transit node has
  a separate QUIC endpoint, so switching entrances requires a fresh login.
- The choice of a Lighthouse uses PING, measured RTT, WireGuard activity and timeouts.
  On Linux the agent also checks `TCP_INFO` for outbound progress on a busy
  Lighthouse connection. It uses the ordinary probe timers on other systems and
  when the kernel counters are unavailable.
