# Exit node interoperability

## Stock clients

Use absolute paths to trusted local executables. Only the tests start clients.
Run the following commands at the root of the workspace.

```sh
export ABYSS_STOCK_XRAY=/path/to/xray
export ABYSS_STOCK_SINGBOX=/path/to/sing-box
export ABYSS_STOCK_OLD=/path/to/xray-25.3.6:/path/to/sing-box-1.13.21
cargo xtask interop
```

Only `ABYSS_STOCK_XRAY` is required. The current clients used in development
are Xray 26.12.31 and sing-box 1.14.13 with uTLS and QUIC. The tests send TCP
and UDP through VLESS with REALITY and Vision, gRPC, a WebSocket behind an
HTTPS server and Hysteria 2. They
check usage by entrance and close a live connection when access changes.
Without REALITY the client verifies a certificate hash in Xray or a public
key hash in sing-box. Xray also tests XHTTP modes and gRPC multiMode, each
on its own port and next to Vision on one.
Linux tests include TCP and UDP forwarding through a Transit node on separate loopback addresses.

The optional `ABYSS_STOCK_OLD` list exercises Vision on previous client
versions. Filenames containing `sing-box` use the sing-box configuration.
The remaining files use the Xray configuration.

## Hysteria 2 downloads with packet loss

Run this regression check on an idle Linux host with network namespace
permissions, Python 3.12 or newer, util-linux, ethtool and iproute2 with
support for a netem seed. Use a release build and the stock Xray above.

```sh
export ABYSS_NATIVE_AGENT="$PWD/dist/agent/abyssd-linux-amd64"
export ABYSS_STOCK_XRAY=/path/to/xray
unshare -n --fork --kill-child python3 xtask/tests/hysteria.py
```

The test starts a local origin, agent and client with disposable credentials.
It limits the agent's outgoing UDP to 120 Mbit/s with 60 ms delay and 0.5%
random loss. It checks the received bytes on one TCP stream for six seconds.
The transfer must reach 50 Mbit/s and the queue must report some drops below
10%. The observed drop ratio can vary because the kernel batches packets.

## Chromium, HTTP/3 and DNS

Use a disposable Linux environment with permission to create network and
mount namespaces. Install Python 3.12 with aioquic 1.2.0, iproute2,
util-linux and OpenSSL. Use the standalone Chromium distribution with its
shared files next to the `chrome` binary. The test has been run with Chromium
161. The script expects root in the test environment and starts Chromium
as uid 65534 with a fresh profile and only local test pages. Its headless
browser has sandboxing disabled inside the isolated lab.

```sh
export ABYSS_NATIVE_AGENT="$PWD/dist/agent/abyssd-linux-amd64"
export ABYSS_STOCK_XRAY=/path/to/xray
export ABYSS_CHROMIUM=/path/to/chrome-linux64/chrome
unshare -mn --propagation private --fork --kill-child python3 xtask/tests/browser.py
```

The namespace starts with loopback alone. The script places a test
`resolv.conf` in the private mount namespace and observes the system
resolver and the Exit node's configured resolver separately.

- Chromium sends HTTP over SOCKS5 to Xray. Allowed IPv4 and IPv6 names must
  reach the correct local origin. A denied name must reach neither the
  configured resolver nor the origin.
- A missing name has a positive answer only at the simulated system
  resolver. The Exit node must honor the negative answer from its own DNS.
- Chromium uses a separate Xray UDP entrance for HTTP/3. Two names share
  an address and a test certificate. The permitted request must complete.
  The denied name must fail before a QUIC connection reaches the origin.

The check fails if the system resolver sees any test domain. It covers
this browser profile and the specified proxy paths. Mesh computers keep
their own Internet routing and DNS.

## IPv4 and IPv6 on a server

Two additional Linux tests need an isolated network namespace. One checks
that DNS selects usable address families and tries a second resolver.
The other checks that domains and a Transit node can share one TCP port for
both address families. Build first so Cargo can run offline in the lab.

```sh
cargo test --locked -p abyss-proxy --test dns_routes --no-run
cargo test --locked -p abyssd --test manager_edge --no-run
unshare -n sh -ec '
  ip link set lo up
  cargo test --offline --locked -p abyss-proxy --test dns_routes -- --ignored
  cargo test --offline --locked -p abyssd --test manager_edge -- --ignored
'
```
