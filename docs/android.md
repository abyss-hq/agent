# Android personal agent

The [Android app](https://github.com/abyss-hq/app/tree/main/android) contains
`libabyss_jni.so`, built from [abyss-jni](../crates/abyss-jni/). The phone
needs no root access, shell command or separate daemon installation. The app
and daemon update together. The Android client has no server roles.

## Using the app

Open **Join a network**, enter the HTTPS address of the panel and choose
a device name. You can also scan the panel address. Request a code and
approve the device in a browser. The QR code on the approval screen opens
the same page on another device. Enter the code separately there.
The phone keeps polling while the browser is open. If Android closes the
activity, reopen the app. A pending code lives only in the agent process.
If Android has stopped that process too, or the code has expired or been
rejected, request another code.

To use an exit, open **Add a VPN**. Import an HTTPS subscription, a VLESS
link, or a list of links as lines or base64. A QR code can supply the
same input. The personal client supports VLESS with REALITY and Vision,
and VLESS over WebSocket with TLS. Import replaces the saved list and
retains a selected exit by name. To replace it with a list missing that
exit, first choose **Without an exit**. The client only fetches the
subscription at import time. Choose an exit by name or use **Automatic**
to fail over to another working exit.

Press **Connect**, accept Android's VPN prompt and optionally allow
notifications and local network access. The latter helps discover peers
on the same LAN. Android permits one VPN per user profile. Taking over
from another VPN requires Android's consent. The two functions of Abyss
share that one VPN.

| Selection | Android routes while connected |
| --- | --- |
| Mesh alone | `100.64.0.0/10` through the VPN. Other destinations and DNS follow the system network. |
| Mesh and exit | The private prefix stays on Mesh. The IPv4 and IPv6 default routes and DNS use the exit. |
| Exit alone | Both defaults and DNS use the exit. The private Mesh prefix is reserved and dropped. |

An exit carries TCP and UDP. The agent holds the default routes during
exit failure, network loss and automatic failover. While waiting for the
first signed map, the service uses a placeholder IPv4 address and discards
private traffic. A signed removal disables Mesh independently of a selected
exit. **Disconnect** leaves the profile and selection on the phone.
**Forget this device** deletes the local Mesh identity and cached map.
Remove the device in the panel too. **Delete exit list** separately removes
the links and selection.

## Android protection

In **Settings → Android VPN settings**, tap the gear next to Abyss.
**Always-on VPN** asks Android to start the service at boot.
**Block connections without VPN** lets Android enforce the block even while
the VPN process is absent. Enable both if internet traffic must never fall
back to the ordinary network. With this block and Mesh alone, Android also
blocks ordinary internet access. Select an exit to use the internet.
Android 10 and later expose the state of both switches to the active VPN.
To disconnect intentionally, turn off Always-on VPN first.

Android controls when to restart a killed process. If it has left the
service stopped, opening the app requests a restart for a configured
Always-on VPN on Android 10 or later. In particular, killing both processes
on an Android 17 emulator left traffic blocked until the app was reopened.
Revoking VPN consent tears down the interface and requires a new user
approval. Without the system block, the OS can route traffic directly
whenever the service is absent.

## Implementation

- `AbyssVpnService` runs in the app's `:vpn` process. Android controls
  consent and the foreground notification. The UI binds to the service
  through a same-UID Messenger. A single worker serializes commands and
  shutdown. The Rust runtime stays alive independently of the activity.
- The service selects an underlying non-VPN network. The process default
  alone can miss native sockets under ABI translation. Before a new
  infrastructure socket sends anything, `VpnService.protect` keeps it out
  of Abyss and `Network.bindSocket` binds it to the selected network.
  `Network.getAllByName` resolves server names. A failed binding aborts
  that connection. Only addresses from this network's LinkProperties are
  advertised to local peers. A network change reconnects the transports
  while the TUN routes stay in place.
- During VPN use, the panel and subscription clients get a Unix socket to
  a single fixed origin. `origin.rs` accepts connections from this process
  only and dials through the same socket and DNS callbacks. Reqwest still
  checks the original TLS hostname and certificate. Before connecting,
  enrollment and import follow the normal Android network policy. The UI,
  map downloads and other applications always follow that policy.
- `tun.rs` accepts one nonblocking descriptor from `VpnService.Builder`
  over a private Unix socket using SCM_RIGHTS. It checks the sender UID
  and PID. No packet goes through JNI. The Rust pump checks source and
  destination and delivers packets to `abyssd::packets::Port` bindings.
  A binding lives only for the lifetime of the device or exit tunnel.
- `computer::run_with_port` reuses enrollment, signed maps, expiry,
  peer policy, direct paths and relays. Android skips desktop firewall
  rules and router port mapping. `Exit::embedded` uses the daemon's
  userspace TCP/IP stack, DNS, client transports and health checks.
- Private files live in `noBackupFilesDir/agent`. They include the
  installation identity, key pair, bearer, signed map, display names,
  exit links and selection. Backups and device transfers are disabled.
  Treat the directory as secret. The status reply contains the desktop
  display fields and the public approval prompt. Errors are fixed codes.
  The panel and subscription client use HTTPS with Mozilla trust roots.
  Subscription redirects are refused. Only a literal loopback address
  may use HTTP for the panel in a local lab.

## Build

Check out the app and agent side by side. Install the [agent build
dependencies](development.md#build), JDK 21, the Android SDK and NDK
versions in the app's `android/README.md`, and the two Rust targets.

```sh
rustup target add aarch64-linux-android x86_64-linux-android
cd ../app/android
./gradlew :app:assembleDebug
```

Gradle runs Cargo with each repository's lockfile and packages both the
map and VPN libraries. Use `-PabyssAgentDir=/absolute/path/to/agent` for
a different checkout or `-PabyssAbi=arm64-v8a` for one architecture.

## Verify

`cargo xtask check` includes the Linux tests in
[abyss-jni/tests](../crates/abyss-jni/tests/). They exercise descriptor
ownership, routing, approval, rejection, cancellation, signed removal,
persistence, network changes and an encrypted relay round trip.

For a real Android TUN follow **VPN integration test** in the app's
`android/README.md`. The app's `test-vpn.sh` runs the ignored
`emulator_panel` test from this crate and
[`role_internet`](../crates/abyssd/tests/exit.rs) in an isolated Linux
network. Loopback ports 18680 and 18681 serve the test panel and relay
through adb. The emulator reaches the two VLESS exits on the host's
loopback ports 18682 and 18683 via its virtual router. Ports 18686 and
18687 check that panel and subscription TLS handshakes reach the
underlying network during an exit outage. The fixtures close before
authentication. Test profiles are disposable. No production panel or
external exit is required.

The second run, `./test-vpn.sh direct`, builds `emulator_direct_panel`
for the emulator ABI. It runs the panel, a second device and a relay on
Android loopback, since adb reverse only carries TCP. The first UDP
round trip activates discovery. After the peers establish a direct path
the relay stops and three more packets must still make the round trip.
This checks the actual Android TUN and encrypted UDP, without simulating
two NATs. See [Mesh tests](mesh.md#tests) for separate router scenarios.
