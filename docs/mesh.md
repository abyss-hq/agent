# Mesh

The device verifies signed Node API v1 maps, checks their identity, validity
interval and issue time, and keeps the original signed bytes in private state.
The previous issue time remains the lower bound after an expiry. Changes to
permissions take effect on the next packet. Removing a peer drops its tunnel.
A signed removal closes the device, releases its UDP mapping and returns
a distinct removal error to the daemon. An unavailable panel does not extend
an expired map. When the service stops, the agent tells the panel once, for
two seconds at most, and closes its tunnels in the meantime. With an exit
selected it does not wait for the answer, which the closed kill switch keeps
out. A removed computer says nothing.

The Mesh TUN has MTU 1280 and the connected IPv4 network `100.64.0.0/10`.
On Windows its driver is Wintun, and the installer lets this network through
the firewall, which closes unknown interfaces.
It leaves default routes unchanged, and the system DNS for all but the
[names](#names) of the Mesh. A selected [internet exit](exit.md) takes over both. Each peer has one AmneziaWG
tunnel across direct UDP and relay paths. A relay lane uses VLESS + REALITY
with Vision, or VLESS in a WebSocket at a relay with a `url`, then the
Noise registration. A relay transports sealed
datagrams. User-level traffic accounting for Exit nodes excludes relay bytes.

If a signed map moves this computer to another Mesh address, the daemon
updates the running TUN and discards the old address's flow permissions.
When a peer moves, only that peer's flows expire. An address change alone
preserves established AmneziaWG sessions, Direct paths and Lighthouse connections.
Applications bound to the previous IP need to bind again. If the OS rejects
the update the daemon reopens the tunnel with the new map.

## Names

Every device has a name, and the agent knows those of the signed map. Programs
use them in place of addresses, in full or without the suffix.

```sh
ssh nas.abyss.internal
ssh nas
```

The suffix is `abyss.internal`, unless the map has another one in `dns.suffix`.
`abyss status` shows it, and what keeps the names from working. A computer knows
only the devices that it may reach or that may reach it. A new name or address
counts with the next map.

The agent answers at 100.100.100.53 inside of the Mesh interface, for names
below the suffix and for the addresses of devices. The panel gives no device an
address near it. No port of the computer is taken, no other device can ask, and
no name below the suffix goes to another server, known or not. Devices have IPv4
addresses alone.

The system keeps its servers for everything else. It learns about the suffix in
its own way:

| | |
| --- | --- |
| Linux | systemd-resolved, on the Mesh interface alone. The settings go with the interface, also after a crash |
| macOS | files in `/etc/resolver`, which the agent removes when it stops or starts |
| Windows | a rule in the Name Resolution Policy Table and the search list of the interface, removed in the same way |

On Linux the service runs without the rights of root. Its unit lets it set these
names with polkit, so after an update from a version without names run the
installer again. A system without systemd-resolved or polkit has no names, and
neither have programs that bring a resolver of their own, as a browser with
"secure DNS" does. On Windows a group policy with such rules takes precedence.
On Android names work with an exit only. Inside of another VPN with a kill
switch they work on Linux, if the VPN has a mark as described below.

## Expose a program

A program that listens on `localhost` alone, such as a development server or a
database, can be opened to the Mesh without a change to it.

```sh
sudo abyss expose 3000                 # http://laptop.abyss.internal
sudo abyss expose 4000 --http 8080     # http://laptop.abyss.internal:8080
sudo abyss expose 3000 --https         # https://laptop.<network>.<domain>, see below
sudo abyss expose 5432 --tcp           # laptop.abyss.internal:5432, for any protocol over TCP
sudo abyss expose list
sudo abyss expose off 8080             # one port, or all of them without a number
```

On Windows run them in a terminal of an administrator, without `sudo`. The list
survives a restart. It is a file in the private state of this computer: only its
administrator can change it, neither the panel nor the desktop application can,
and the panel does not learn of it.

Two things decide who gets in. This computer exposes the port, and the access
rules of the panel allow it, for example `tcp:80`. `abyss expose list` names the
devices that the rules let in. A change of the rules counts for exposed ports
at once, as for any other.

Programs behind `--http`, which is the default, and `--https` can tell the
devices apart:

| Header | |
| --- | --- |
| `Abyss-Device` | The name of the device. Absent for requests of this computer |
| `X-Forwarded-For` | Its Mesh address |
| `X-Forwarded-Host`, `X-Forwarded-Proto` | As in any reverse proxy |

The agent removes headers with these names from what a device sends, also when
they are written with `_`. Whoever reaches the program around the agent can
still write anything into them, so let the program listen on `localhost` only.
Requests for other names than those of this device and its Mesh address get the
status 421. Otherwise a website could give its own name this address, and reach
the program through the browser of a device. WebSockets work.

The agent takes the connections from the Mesh before the
system sees them, so a port can be exposed that another program has on all
addresses, such as 443 of an Exit node. On the computer itself that program goes
on answering. Only ports of this computer can be exposed, no files and no
programs elsewhere. Android has no such command.

### HTTPS

The Mesh encrypts everything, but a browser does not know that. It shows
`http://` as not secure, and keeps features such as the camera or the clipboard
from the page. With `--https` the page has a certificate that every browser
knows. This needs a panel with a domain for the devices, and an administrator
who turns certificates on for the network. Its suffix is then below that domain
in place of `abyss.internal`, and the map says so in `dns.certificates`.

The agent orders the certificate from Let's Encrypt when the first such port is
exposed, which takes about a minute, and renews it while there is one. The key
never leaves this computer. The CA cannot reach a name of the Mesh, so the panel
puts its proof into the DNS, and only for the name of the device that asks. With
an [exit](exit.md) the agent talks to the CA through it.

Every CA publishes the names that it certifies. Anybody can then read the name
of this device and of its network, though not its address, and nobody gets in by
it. Choose another name for the device first if it tells too much.

Until there is a certificate the port answers nobody. `abyss expose list` says
what it waits for:

| | |
| --- | --- |
| This network has no certificates | An administrator has not turned them on, or turned them off |
| The panel could not change the DNS | See the log of the panel |
| The CA has given out too many | It limits the certificates per domain and week. The agent tries again every hour |
| The CA refused the name, or cannot be reached | The agent tries again after a minute, later every hour |

A certificate that is still good stays in use when a renewal fails.

## What the panel gets to know

When a device connects, it tells the panel what it is: a phone, a tablet, a laptop, a desktop, a server, a
virtual machine or a TV, with its model, system and architecture. The agent reads this from SMBIOS or the
device tree on Linux, from the system properties on Android, from `system_profiler` on macOS and from the
system on Windows. It leaves out serial numbers and accounts.

While there is traffic, a report follows at most once a minute, and the last one when the agent stops. It has
the number of bytes that went to each other device and came from it, and how many of them went through a
Lighthouse. It has no addresses, ports, programs or contents. `monitor = false` in the
[settings](install.md#settings-and-state) leaves the numbers out. The other device still counts its side.

A panel that is older answers 404 and is asked again after ten minutes.

## With another VPN

Mesh works while another VPN carries the traffic of the computer, on Linux,
macOS and Windows. It then goes through that VPN as well.

The agent looks at where the system would send packets for the internet, in
both of its halves, and for the public relay IPs in the signed map. If that is
the interface of a VPN, it automatically becomes the uplink for Mesh. An idle
tunnel or the Mesh subnet alone does not trigger this. A tunnel name does not
identify a VPN provider or prove that it protects traffic.

| | Interfaces that count as a VPN |
| --- | --- |
| Linux | TUN and TAP, WireGuard, AmneziaWG, OpenVPN DCO, XFRM and VTI, as the routes and policy rules apply to the user of the agent |
| macOS | `utun` on an unscoped default route or split default, or on the route to a relay |
| Windows | Wintun, WireGuard, OpenVPN DCO, tunnels of the system and `TAP-` adapters |

PPP does not count, because an ordinary connection to a provider can use it.
Neither does IPsec without an interface. Mesh then follows the routes, as it
does before Linux 5.7, where the service may not bind a socket to an interface.

The agent binds the IPv4 UDP socket and each Lighthouse TCP connection to that
interface. It stops router port mapping and omits LAN, physical IPv6
and mapped addresses from peer discovery. A peer may learn the public IPv4
endpoint a Lighthouse observed. Direct can still work through the VPN. If UDP
cannot get through, a common Lighthouse can carry the packets. Lookups of all
other names and the panel client continue to use the routes of the system and the external
VPN's firewall.

When the VPN goes away, Mesh takes the ordinary network within a few seconds,
and returns once the VPN is back. The peers then learn the real addresses of
the computer again. Who does not want that needs the kill switch of the VPN:
if it stays on without the tunnel, it also stops the agent, which keeps trying.
When the routes point to different tunnels at the same time, the agent pauses
Mesh and checks again.

### VPNs that block everything else

A kill switch also stops programs on the way into the Mesh interface. An
exception for it is safe: what enters that interface ends in the agent, which
encrypts it for a signed peer and sends it through the VPN. Mesh access rules
still apply, and port 53 stays with the rules of the VPN.

**Linux.** wg-quick, Mullvad and others let packets with their own mark pass.
The agent finds the mark in the policy rules and sets it on ICMP, TCP and UDP
between `100.64.0.0/10` and the Mesh interface, in the nftables table
`inet abyss_mesh`. Mullvad also gets
[its mark for connections](https://mullvad.net/en/help/split-tunneling-with-linux-advanced).
The agent changes no rule of the VPN and removes the table on shutdown, map
expiry or loss of the uplink. A kill switch without a mark needs a rule of its
own, such as `iptables -I OUTPUT -o abyss0 -j ACCEPT`.

**macOS.** Some VPNs use Packet Filter (PF) to block packets on every other
tunnel. When PF is active and a compatible VPN policy permits the selected uplink
and blocks other traffic, the system agent automatically installs its own
filter rules under `com.apple/io.abyssd.mesh`. This is a limited exception
to that block. It applies only on the agent's inner `utun519` between
this device and specific peers in the signed map. It covers ICMP echo,
TCP and UDP, except port 53. The agent
removes its rules on shutdown, map expiry or loss of the uplink. It leaves
the VPN's rules, external routes and existing PF states in place.
Other PF layouts and Network Extension filters can still block Mesh.

**Windows.** A program cannot make an exception to the block of another one
that stands first in the filtering platform, as those of WireGuard and Mullvad
do. Allow it in the VPN: clear "Block untunneled traffic" in WireGuard, or
exclude the program that uses the Mesh in Mullvad.

On Linux and Windows `abyss status` says when the VPN blocks connections to the
Mesh. In general, check both the path reported by the agents and a service on
the peer. For a local check on macOS, compare `route -n get default`,
`route -n get PEER_IP` and the interfaces in `nettop -n -p abyssd -l 1 -x`. On
Linux compare `ip route get PEER_IP` with `ss -uanp`, where the Mesh socket
names the interface. Check the source seen at the remote end separately.

## Port rules and connection tracking

Before accepting a packet from a peer, the filter checks that its source
matches the signed address of that peer and its destination is this device.
A rule can allow a new inbound connection. A reply to a locally initiated
connection can also pass. An ICMP error must quote a packet from the same
flow. A fragment without ports needs a rule covering every port of that
protocol.

The device tracks up to 32,768 flows initiated locally and another 32,768
initiated by peers, with at most 4,096 inbound flows from any one peer.
Idle entries expire after 10 minutes for TCP, two minutes for UDP and other
protocols, or 30 seconds for ICMP echo. Revoking an inbound grant also blocks
replies to that flow. Returning a grant requires a new permitted packet to
revive the flow. Replacing a peer key or moving its address discards both
directions of the previous peer's state.

## Direct paths

The device listens for IPv4 and IPv6 UDP on the same port. With IPv6
unavailable it keeps the IPv4 socket and the relay. The IP version here is
that of the outer datagrams. The addresses inside the TUN remain IPv4.

On Linux, UDP replies leave from the local address and interface that
received the probe. The kernel supplies them in `IP_PKTINFO` or
`IPV6_PKTINFO`. A Direct path saves that choice for subsequent traffic
only after the peer answers both challenges.

An idle peer rests on a Lighthouse, or on nothing if there is none. Data that passes the filter keeps discovery
and probes awake for 60 seconds. An eligible incoming CALL can wake a peer
for ten seconds before the first data packet. A peer may learn the device's
addresses if its access rules allow inbound traffic or a local program has
sent it traffic in the last minute.

The device uses the preferred Lighthouse of each peer for WATCH. It probes three
UDP ports immediately and retries unanswered ports at 100, 300 and 700 ms.
The Lighthouse returns each observation over the registered stream. The device
matches SEEN to the request, port and sequence. A measurement ends after
1.5 seconds or when all three ports have answered. Another measurement
within three seconds can use the same WATCH registration.

A Lighthouse behind a WebSocket has no UDP ports. The device prefers another one
for WATCH if the peer shares it. Otherwise it offers what it knows without
an observation: the addresses on its network cards, native global IPv6 and
a UDP mapping of its router with a public IPv4 address. Two computers behind
routers without such a mapping then stay on the Lighthouse.

Observations are fresh for 20 seconds from the first ping. Each port rests
for 65 seconds after its last ping, including through reconnects. At startup
a previous process can have left translations on the router. The device
can compare up to 15 observations across consecutive measurements to find
four ports following the same step. When the router
assigns consecutive ports with a fixed step, the device tries a bounded set
of predicted endpoints. The two sides use different strides if both routers
follow this pattern. Each sequential port observation serves one attempt.
A router with random allocation and a verified mapping listens before
sending packets through a new translation.

A fresh encrypted CALL can advertise an observed address, a temporary UDP mapping,
the device's own port and addresses on its network cards. A lease is shared
only when its IP matches the address the Lighthouse saw. A device can offer native
global IPv6 addresses even if none of the watch ports responds. The device
checks local candidates against the attached networks and rejects privileged
ports, Mesh destinations, multicast and IPv4-embedded transition addresses.

Each peer uses its best available Lighthouse for a CALL. An answer can return
through a different authenticated Lighthouse. If both peers call simultaneously,
the one with the lower public key waits up to 300 ms for an answer. The
device limits discovery to eight simultaneous attempts and reserves a packet
budget before starting each burst. The first unanswered call or failed
attempt with sequential allocation gets a retry after five seconds. Other
failures normally back off for 65 seconds, three minutes and ten minutes.

When an authenticated Lighthouse probe shows that a peer with a working Direct
path has restarted, replies move to the Lighthouse immediately. New inbound
CALLs still have to be five seconds apart. If that limit blocks the peer
after a second quick restart, the device can initiate discovery itself.
During the first five seconds after startup it sends an unanswered CALL
at 0, 500, 2000 and 3650 ms. The last copy gives the peer time to accept
the new process's request. Later attempts use 0, 500, 1000 and 2000 ms.
All four copies have the same attempt ID and share one four-second timeout.

The device collects authenticated replies for 100 ms and prefers IPv6 when
its RTT is within 10 ms of IPv4. Before sending user data, it requires the
chosen socket to answer a second, independent challenge. After three missed
confirmation requests it tries another candidate. Replaying a reply or
echoing the wrong send time cannot establish a direct path.

### Without a common Lighthouse

Two devices can also exchange their CALLs through the panel. It passes them
on and keeps none. The device holds one more long-poll open for them, and a
panel that is older answers 404 and is asked again after ten minutes.

A Lighthouse comes first. The panel gets a CALL only if no Lighthouse is connected or
the best one has answered PEER_GONE for that peer. An answer goes back the
way its CALL came. A device that has Lighthouses in its map waits three seconds
for one before it starts an attempt of its own without any, and a Lighthouse that
connects later gets a fresh attempt at once.

The panel cannot see where UDP comes from. Without a Lighthouse a device offers
its own addresses, native global IPv6 and a UDP mapping of its router with a
public IPv4 address, as it does with a Lighthouse behind a WebSocket. So one side
has to accept UDP from outside, or both are in the same network. A server
does only with the public address on its own card and the UDP port of the
agent open in the firewall. Clouds often have neither. Two routers
that forward nothing, or a network that blocks UDP, still need a Lighthouse. The
panel never carries packets.

While a direct path can still open, the device keeps up to 16 encrypted
packets for the peer for five seconds, and the last handshake initiation with
its preamble. They leave on that path as soon as it is confirmed. A new map
discards the packets.

A device with a valid map needs the panel for this again after every change
of network and after a minute without traffic. An open direct path works on
without it.

## Route selection and recovery

Each path tracks up to 32 outstanding probes. A reply must match the path,
sequence number and original monotonic send time. The RTT sample excludes
time the peer held the reply. A late PONG can update RTT for five seconds
after the probe was sent. It cannot undo a recorded loss or revive a path.
Two consecutive successes bring a path up. One suffices when all paths
have failed.

The RTT estimator gives a new sample one eighth of the weight. The routing
estimate caps an isolated spike at twice the previous estimate and accepts
a second consecutive spike in full. The score adds twice the RTT variation,
500 ms times the loss fraction over the last 20 probes and 20 ms for a Lighthouse.
Routing starts on a provisional path. The first normal comparison runs
after 1.5 seconds or as soon as a direct path is confirmed. The first ten
seconds allow immediate improvements. Later a better route must stay ahead
for five seconds and the current one must have been in use for ten seconds.
A move from a Lighthouse to direct needs any improvement. Other moves need a
gain of more than both 20 ms and 15 percent of the current score.

The active route gets a probe roughly once a second and healthy backups
every three seconds, with 10 percent jitter. The first missed active probe
accelerates checks to 250 ms. Three consecutive losses, three unanswered
probes with four seconds of silence, or a PEER_GONE mark the route down.
A backup with an old reply gets up to one second to confirm. Down paths
get probes every two seconds, or every second when all paths have failed.
On a network change the device drops learned endpoints and mappings and
repeats WATCH for active peers without closing healthy Lighthouse lanes or
restarting the TUN.

Authenticated probes also carry the age of the last AWG receive. A path
that passes small probes can still fail to deliver full-sized packets. The
agent temporarily excludes a path after two unanswered handshake initiations
spanning at least nine seconds from the first, or after repeated increases
in sent bytes and a fresh peer report of at least 25 seconds of silence.
A quiet tunnel alone never triggers exclusion. The first block lasts one
minute. Repeated blocks double the delay up to ten minutes.

If a route fails within a minute of selection, subsequent promotions require
10 seconds of stability, doubling on each recurrence up to five minutes.
The penalty halves after five minutes without another failure. Learned
direct paths are given two initial exceptions for changes of network.
An immediate failover can still use a recovering backup.

## Lighthouse connections

A Lighthouse is `relay` in the v1 agent configuration, a Transit node is
`forwarder`. A computer registers only with the Lighthouses in its signed
map. Each has a stable path number, its own identity and up to 64 extra
TCP entrances. An entrance of a Transit node can lead to a Lighthouse on
another server, an Exit node or their shared port. Registering with two
different Lighthouses does not establish a route between them.

For example, a laptop reaches A and B while a desktop reaches B alone.
The laptop may try A first. A PEER_GONE from that registration lets it
retry its most recent encrypted handshake initiation on B without waiting
for WireGuard's next retry. The same applies if the queue closes or cannot
accept the initiation. An alternate lane can become ready later. Each
eligible Lighthouse path gets at most one attempt for that initiation. The
device discards it after five seconds, when the handshake is answered
or when the relevant keys, paths or addresses change. Application data
stays in the WireGuard queue. A blocked path remains blocked.

Each signed Lighthouse path has one queue limited to 1,024 frames and 1 MiB of
encoded data. The writer batches complete frames into writes of up to 16 KiB
without waiting for another packet. A full queue drops the arriving frame.
A peer that still uses an old session can trigger a new handshake after 100 ms.
Before a route has been chosen, the device uses the Lighthouse that carried the hint.

The device first tries the Lighthouse's primary address and then its extra
entrances in map order. After writing to a silent
path it sends two PINGs. It waits at least one second for each answer, or
twice the slowest recent RTT. If both fail, it opens another stream to the
same Lighthouse using the next entrance. While registering that stream it holds
outbound traffic in the bounded queue and continues reading the old stream.
Only an authenticated WELCOME moves the queue. A CLOSE from the old stream
during the new handshake does not cancel the registration. The old stream
can deliver in-flight packets for two more seconds. Its late PONG and
PEER_GONE frames cannot change the status of the new registration.

If the current write stalls, a PING cannot pass it. The device keeps reading
and waits out the remaining probe intervals before trying another entrance.
An incoming frame clears that suspicion. A failed attempt lets the old write
resume at the same byte. After a successful change the agent leaves the
in-flight batch on the old stream and sends the remaining queue over the
new one. A transport such as TCP can retransmit a lost packet. With one
entrance the normal three-keepalive watchdog still applies.

On Linux the device obtains the socket cookie with `SO_COOKIE` and asks
`NETLINK_SOCK_DIAG` for that socket's `TCP_INFO`. While unsent bytes
remain and the acknowledged byte count advances, the device defers a switch.
When no live path remains, active peers can interrupt the retry delay once
every ten seconds. Idle peers leave the normal backoff in place.

Changing one Lighthouse leaves the others connected. A renamed Lighthouse or new WATCH
ports keep the existing connection. Changing its credentials or entrances
restarts that lane. Removing the Lighthouse cancels any pending dial.

The local Unix socket serves GET `/v1/status`. The device report includes
map source and validity, panel status, overlay addresses, selected routes,
RTT, router observations, tunnel byte counters and Lighthouse entrance indices.
Index zero denotes the primary address. Positive indices identify additional
entrances in signed map order. Only a connected lane has a confirmed entrance.
A registration by itself does not establish reachability of any peer.
The local `public_key` is the computer's WireGuard public key in padded
base64. Each peer's `public_key` is a fingerprint of its public key, the
first four SHA-256 bytes in hexadecimal. External endpoints, UUID credentials,
tokens and private keys are omitted.
The last 256 path events are retained in memory under `mesh.events`. Each
entry includes a sequence number, timestamp, peer, path and reason. A switch
can include the previous and new paths and the time since the last good
response. The report also includes per-peer retry state, probe and packet
counts, routing costs, temporary block reasons, accepted and dropped traffic
and the number of tracked flows.

## Router mappings

After the first authenticated Lighthouse registration, or once the panel carries its
CALLs, the computer asks its private,
directly connected IPv4 gateway to forward only the Mesh socket's UDP port.
Later registrations trigger a lease check in case the router has restarted.
New searches on the same network are at least a minute apart.
The computer tries PCP first, then NAT-PMP and then
UPnP using unicast SSDP. It requests a one-hour lease and renews after half
the granted time or 20 minutes, whichever comes first. A grant shorter than
a minute, a privileged external port or a non-public external address is
rejected. If another mapping or a service on the gateway holds the requested
port, the UPnP client asks for a different external port. It renews and
releases the port the gateway granted. Only a router
that explicitly returns UPnP error 725 gets a second request for an
indefinite mapping. The agent rechecks that mapping every 20 minutes.

An unreachable or incompatible router leaves relay traffic available.
The agent withdraws the endpoint after a failed renewal and attempts to
release its lease on shutdown or signed removal. After a network change
the agent avoids deleting a mapping on a different router that happens to
have the same address. A finite lease then expires. After a network change
or crash, an indefinite mapping can remain on the old router until its
owner removes it.

On macOS the daemon observes the primary network through SystemConfiguration.
It also checks the OS network snapshot every 20 seconds on both platforms.
The observer never writes system DNS, firewall settings or default routes.

## Tests

From the workspace root, the unprivileged tests use loopback UDP, memory
TUN queues, a real relay and the native REALITY client and server.

```sh
cargo test --locked -p abyss-wire -p abyss-mesh -p abyss-device
cargo test --locked -p abyss-relay
cargo test --locked -p abyssd --test computer
```

The tests in `crates/abyss-device/tests/discovery.rs` operate a local Noise
lane and real UDP sockets. They simulate a stepping router by returning
controlled watch observations. They verify IPv6 discovery when loopback
IPv6 is available, check stale replies and exercise rediscovery after a
network change. These tests do not require a router or a live VPN account.

The Linux discovery checks below also simulate a mapped random-port router,
check reply addresses on a host with multiple IPv4 and IPv6 addresses and
verify that the agent can use IPv6 when the IPv4 Lighthouse does not see UDP.
The isolated namespace has no physical uplink.

```sh
cargo test --locked -p abyss-device --test discovery --no-run
unshare -n sh -ec 'ip link set lo up
  ip link add dev meshwan0 type dummy
  ip link set meshwan0 up
  ip addr add 10.12.13.14/24 dev meshwan0
  ip addr add 10.12.13.15/32 dev lo
  ip route add default dev meshwan0 src 10.12.13.14
  ip -6 addr add 2001:db7::1/64 dev meshwan0 nodad preferred_lft 0
  ip -6 addr add 2001:db7::2/64 dev meshwan0 nodad preferred_lft 0
  ip -6 addr add 2001:db8::1/64 dev meshwan0 nodad
  ip -6 addr add 2001:db8::2/64 dev meshwan0 nodad
  ip -6 route add default dev meshwan0
  cargo test --locked --offline -p abyss-device --test discovery -- --include-ignored'
```

Two devices without any Lighthouse need two addresses that a router could have.
The test takes their CALLs from one to the other, as the panel does.

```sh
cargo test --locked -p abyss-device --test panel --no-run
unshare -n sh -ec 'ip link set lo up
  ip addr add 198.18.0.11/32 dev lo
  ip addr add 198.18.0.22/32 dev lo
  cargo test --locked --offline -p abyss-device --test panel -- --ignored'
```

On a Linux host with the TUN driver and permission to create a network
namespace, run the kernel TUN tests. One verifies UDP round trips and interface
removal. The other sends traffic through TUN, the native REALITY client and
a Lighthouse. A signed update makes the direct entrance unreachable. The same
application socket must still reach the peer through the native Transit node.
Another signed update moves the local Mesh IP. The test checks that the
kernel interface index and Lighthouse connection stay unchanged and the first
packet from the new address reaches the peer.
The test finally removes the peer while the Lighthouse stays connected.

```sh
cargo test --locked -p abyss-core -p abyssd --no-run
unshare -n sh -ec 'ip link set lo up
  cargo test --offline --locked -p abyss-core --test tcp -- --ignored
  cargo test --offline --locked -p abyssd --test tun kernel_udp_roundtrip -- --ignored
  cargo test --offline --locked -p abyssd --test computer kernel_tun_through_reality_and_relay -- --ignored
  cargo test --offline --locked -p abyssd --test computer an_expired_map -- --ignored
  cargo test --offline --locked -p abyssd --test computer a_busy_udp -- --ignored'
```

These two put another VPN next to the Mesh, each in a namespace of its own.
The first asks for the way of a packet by route, policy rule, mark and user.
The second runs the agent through a TUN behind the kill switches of wg-quick
and Mullvad, turns the VPN off and on again. On Windows
`another_vpn_carries_the_mesh_on_windows` does the same. It needs an
administrator, and the path of `wintun.dll` in `ABYSS_WINTUN`.

```sh
cargo test --locked -p abyssd --test mesh_vpn --test computer --no-run
unshare -n cargo test --offline --locked -p abyssd --test mesh_vpn -- --ignored
unshare -n cargo test --offline --locked -p abyssd --test computer another_vpn -- --ignored
```

When the agent is told to stop it says so to the panel. This test needs a
mount namespace as well: it replaces the name server with one that never
answers and checks that the process still ends in time.

```sh
unshare -n -m --propagation private sh -ec 'ip link set lo up
  cargo test --offline --locked -p abyssd --test cli a_silent_name_server -- --ignored'
```

### Names in a real system

A container with systemd-resolved and polkit shows what other programs find.
The agent runs there as the service does, without root. The test also plays the
server of the network, and fails if that one hears of a name of the Mesh.

```sh
cargo test --locked -p abyssd --test computer --no-run
crates/abyssd/tests/resolved/names.sh target/debug/deps/computer-<hash> target/debug/abyssd
```

On Windows run the same test as an administrator, with `wintun.dll` next to it.

```powershell
$env:ABYSS_TEST_RESOLVED = 1
computer-<hash>.exe --ignored --exact names_reach_other_programs --nocapture
```

### An exposed program

A second network namespace plays the peer. Its requests take the kernel, the
Mesh interface, AmneziaWG and a Relay before they reach the program. Another
program has the same port on all addresses, and gets it back in the end.

```sh
cargo test --locked -p abyssd --test computer --no-run
sudo unshare -n sh -c 'ip link set lo up
  target/debug/deps/computer-<hash> --ignored --exact exposed_programs_reach_a_peer --nocapture'
```

### Simulated routers on Linux

The isolated namespace below has a dummy LAN, a local gateway simulator and
no physical uplink. The last test also requires the TUN driver. It checks
that a signed device removal releases the lease for the actual Mesh socket.

```sh
cargo test --locked -p abyss-portmap -p abyssd --no-run
unshare -n sh -ec 'ip link set lo up
  ip link add lan type dummy
  ip link set lan up
  ip addr add 192.168.103.2/24 dev lan
  ip route add default via 192.168.103.1 dev lan
  ip addr add 192.168.103.1/32 dev lo
  cargo test --offline --locked -p abyss-portmap --test nat --test upnp -- --ignored
  cargo test --offline --locked -p abyssd --test computer signed_removal_releases -- --ignored'
```

### macOS

The first test compares the primary service to the IPv4 routing table.
Run the second on a dedicated test Mac with no routes or connections in
`100.64.0.0/10`. It temporarily creates a Mesh utun and its connected route,
changes the address, checks a UDP round trip and waits for the route to
disappear. Run only the test executable with elevated privileges.

```sh
cargo test --locked -p abyss-portmap --test network -- --include-ignored
cargo test --locked -p abyssd --test tun --no-run
# Substitute the executable path printed by the previous command.
sudo env ABYSS_TEST_UTUN=1 "$TUN_TEST_BINARY" --ignored --exact kernel_udp_roundtrip
```

## Recorded vectors

The normal suite includes a recorded HELLO, control messages and encrypted
probes in `crates/abyss-wire/tests/vectors`. The port rule and AWG
configuration vectors come from `protocol/v1/testdata`. All of them use
static, public test identities.
