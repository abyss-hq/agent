# Node API v1

Machines and mesh devices talk to the panel over HTTPS under `/api/node/v1`. The code and token endpoints accept
`application/x-www-form-urlencoded`. All other request bodies and all response bodies are JSON. The examples in
`testdata/` represent form fields as JSON objects before URL encoding.

[openapi.json](openapi.json) describes all paths, status codes and security. Keep the seven draft 2020-12
`*.schema.json` files beside it when importing it into a generator; the body schemas are relative references.
The types of the agent are generated from them (`crates/abyss-protocol/build.rs`). The [test vectors](testdata) are
for both sides; those in `testdata/invalid/` must be refused by the schemas. The name of a vector begins with the kind of
document it is; `map.signed.json` and `ports.json` are lists of cases, below. All wire times here are Unix **seconds**.

A TypeScript project takes the files as a package: `bun add -d github:abyss-hq/agent#<tag or commit>`, then
`@abyss-network/agent/protocol/v1/…`.

The machine has the bearer. Its node is assigned, changed and removed through the configuration. A machine without a
node is idle: it keeps polling and reporting.

### Names of the functions

The console names the functions in its own words, and v1 keeps its identifiers.
The table gives the values of `role` and the keys in `by_role`.

| Function | v1 role | Configuration |
| --- | --- | --- |
| Exit node | `exit_node` | `inbound` |
| Lighthouse | `relay` | `relay` |
| Transit node | `forwarder` | `forward` and optional `forwards` |
| Domains | `edge` | `edge` |

A node can have one function, several or none. Use the existing `roles`
array for a combination. A Transit node alone does not create a Mesh registration.
Keep the counters of the functions separate. The same connection can pass
through a Transit node and a destination.

### Joining with a code

The [RFC 8628](https://www.rfc-editor.org/rfc/rfc8628) endpoints accept forms of up to 4 KiB without Authorization.
Generate an `install_id` (UUID) and store it before the first request. Use the same ID in both forms.

1. Send `client_id=abyssd`, `install_id`, `hostname` and `version` to `POST /enroll/code`. The panel sends
   `{v, device_code, user_code, verification_uri, verification_uri_complete, expires_in, interval}`.
   Show the user `verification_uri_complete` and `user_code`. Never show or log `device_code`.
2. Poll `POST /enroll/token` with `client_id=abyssd`, `install_id`,
   `grant_type=urn:ietf:params:oauth:grant-type:device_code` and `device_code`. The first poll can be immediate.
   On HTTP 400 read the JSON field `error`. For `authorization_pending` wait `interval` seconds before trying again.
   An early poll returns `slow_down` even after approval. Increase the interval by five seconds for that and all
   subsequent polls. Stop on any other OAuth error or when `expires_in` seconds elapse.
3. Success returns `{v, machine_id, token_type, access_token}` with `token_type=Bearer` and consumes the code.
   If the response is lost, start again with a fresh code. Save the bearer privately before using it.

A new installation that can join either owner includes its WireGuard
`public_key` in `/enroll/code`. The panel then returns a plain verification
address in both URI fields. The user must type the code. Network approval
returns the machine response above. Personal approval returns the
`/devices/token` response below instead. Keep the corresponding private
key for a personal approval. Reject a response with both identities.
Re-enrollment uses the existing type. A legacy machine that omits the
public key can only join as a machine.

### Joining with a key

A join key is `abyss-mj1.` followed by unpadded base64url of `{"v":1,"url","key","secret"}`, up to 1024 characters.
`url` is the node API base URL and `key` identifies the account's join key. Several machines may use one key.

Send JSON `{v, token, install_id, hostname, version}` to `POST /enroll` without Authorization. Only a join key is valid
as `token`. Store the installation UUID before the first request so retries identify the same machine. The response
`{v, machine_id, bearer}` replaces the previous bearer. HTTP 403 means the key is unknown, expired, revoked or spent,
or this installation's machine was deleted after the key was made. Store the bearer privately before its first use.
Never log a key, bearer or snapshot.

### After joining

An agent that enforces local permissions sends `local_controls: true`
and an explicit `roles` list in its reports. An empty list denies all
functions. The absence of `local_controls` retains legacy capability
negotiation. The agent filters both cached and fresh configurations
before use. When local permission is withdrawn it stops the affected
service even if the panel is offline.

- `GET /config?after=…` waits up to 25 seconds; `204` means nothing new. `after` is the `revision` of the snapshot you
  have, sent back as it came; leave it out while you have none. Apply whatever snapshot comes: in another network, or after
  a database restore, its `generation` can be lower or equal.
  - `node: null`: nobody has given the node of the machine a role yet. `users` is empty and `generation` is 0. Serve nobody
    and go on polling. A deleted node looks the same.
  - Another `node.id`: the machine was moved. Close every connection, forget the users and the REALITY key of the old
    node, then serve the new one. Its `role` may differ.
  - A node has one role, in `role`, or several, in `roles` without `role`. Several are given only to an agent whose reports
    have `by_role`. Each role has the settings and the work it has alone. An exit node and a relay with REALITY on one
    node are one inbound: refuse a snapshot in which their port, names, short ids or target differ, in which the primary
    has the transport `ws`, or in which `forward.port` is the same port. The roles of a node may change while it stays the
    same node, with the same keys.
  - A forwarder alone gets `users: []`. Its `forward` names the TCP endpoint of an exit node or a relay. A null value
    stops that path. The optional `forwards` adds paths with their own `id`, `network` (`tcp` or `udp`), `port` and
    `upstream`. Allow up to 16 paths in all. A TCP path can carry VLESS to an exit node or a relay. A UDP path can
    carry Hysteria 2 to an exit node.
    TCP paths can share port 443, as some networks let nothing else through. A path with `server_names` takes the TLS
    connections to TCP port 443 that ask for one of them (SNI), next to its own `port`. REALITY encrypts everything else
    that could tell the destinations apart. All other connections on 443 go where they would go without the names.
    Refuse a snapshot in which a name has two paths, belongs to a UDP path, or is one of a listener of this node on 443.
    The names of `edge.hosts` go first. A change of `server_names` alone closes no connection.
  - A relay gets `users: []` and `relay`: the TCP `port` of its VLESS + REALITY inbound with one `uuid` for all, the `token`
    devices register with, the UDP ports `watch`, `s4`, which fixes the lengths of probes, and `devices`, the WireGuard keys
    that may use it. Another list of `devices` restarts nothing. What goes through it is in [docs/wire.md](../../docs/wire.md).
  - With `transport: "ws"` a relay has none of REALITY and `watch`. It listens for HTTP without TLS on `port` and takes VLESS
    with the `uuid` in a WebSocket at `/<uuid>`. Somebody else ends TLS in front of it.
    A Cloudflare Worker is one too and ignores `port`; with REALITY it reports `listening: false`.
  - An edge opens the links of its network at `https://<host>/s/…` for each of `edge.hosts`, on TCP port 443 beside whatever
    else the node has there: by the name in the ClientHello it tells its own connections, and leaves all others as they are.
    It has the certificates made itself (ACME, `tls-alpn-01`).
  - An exit node can add up to 15 VPN listeners in `inbound.profiles`. Each has its own `id`, `port` and `transport`.
    VLESS uses the REALITY settings of the primary, except for the transport `ws`: HTTP without TLS and a WebSocket
    at `path`, with somebody else in front, for the primary as well. Vision is of `tcp` alone. Hysteria 2 uses UDP with TLS and an independent `password` on
    each device (32 bytes in unpadded base64url). Without `transport.server_name` it shows a certificate that the
    agent has made itself and keeps while the machine is this node; `inbound.certificate` of the report has the
    hashes by which apps know it, `sha256` of the certificate and `key_sha256` of its public key. With a name the
    agent obtains a certificate for it on TCP port 443, even without the edge role. Only `edge.hosts` serve links.
    Set `inbound.paused` to stop the primary VPN listener while keeping any relay and profiles active.
    All VPN listeners share the same devices, access and outbound rules.
    A profile `with_primary` is served on the port of the primary listener as well, if both use REALITY and that is TCP
    port 443, as some networks let nothing else through. Its own `port` stays open, so links with that keep working.
    Inside REALITY the first bytes tell Vision (and a mesh lane) from HTTP/2, and the path of a request tells the profile:
    first `/<service_name>/Tun` and `/<service_name>/TunMulti` of each gRPC service, then XHTTP by its `path` and
    everything below it, which can be `/`. Refuse a snapshot in which the primary and the profiles `with_primary` overlap:
    two with Vision, two with the same service, two XHTTP paths of which one is the other or below it, an XHTTP path that
    is one of those methods. With another port or transport the field changes nothing. Pausing the primary and changing one
    profile leave the others and their connections alone.
  - Reserve `primary` for `inbound` and `forward` for the main forwarder path. Listener ids are unique per node.
    Port numbers can be used once per network protocol, including the relay's UDP watch range, except for the
    primary and relay sharing REALITY, a relay with `ws` and one VPN listener with `ws`, which the path and the
    credential tell apart, and the certificate service sharing TCP port 443.
  - An exit node's `inbound.entries` lists the forwarders in front of it (up to 64): `node_id`, the 1 to 8 IP `addresses` it
    connects from, and `blocked`, the users who must not be served through it. For a shared address count traffic
    against the first entry and enforce every block. Treat any other source as direct. Deny direct access to
    devices in `inbound.direct_blocked` even if there are no entries. Close open connections when access is revoked.
    The address is the one seen by the exit node. Senders behind the same NAT are indistinguishable, and so are all
    clients of a listener with `ws`: do not trust a header that names another address.
  - When `inbound.paused` is true or `inbound.direct_blocked` is nonempty, use `protected_users` for the whole
    device list and send `users: []`. Preserve this separation in the cached snapshot. An older agent that ignores
    these fields can serve no VPN users from that snapshot. Otherwise use `users` as before.
  - `inbound.outbound.site_rules` of an exit node say which sites a user reaches. The first rule that is for the device
    (`devices`, or everybody) and has the name decides, `to` `allow` or `refuse`: in `names` with everything below it, in
    `exact` alone, or in one of the block `lists`, whose addresses the agent loads itself. No rule: the site is open.
    `devices: []` is nobody. All rules together have at most 50 000 names and 8 different lists, which the schema cannot say.
    An older panel sends no rules, and an older agent ignores them. A change restarts nothing.
- `POST /report`, `204` also on replay. Retry a lost response with the **same** `(boot_id, seq)` and deltas; `seq` counts
  on across moves. `node_id` is the node the deltas, `online`, `generation` and `inbound` belong to, so usage from before a
  move goes out under the old id. While idle it is `null`, with no users, zero `traffic`, `online` and `generation`, and
  `inbound: {"listening": false}`. Only exit nodes report bytes per user and the REALITY public key. A user is one device
  of a member, who may have several; the node does not know which belong together. A user has one item in
  `users` per entrance (`via`, its `node_id`) and one without `via` for direct traffic; `(id, via)` is unique.
  More than 20 000 items go out in several reports, one right after the other. A forwarder reports its own `traffic` and
  connection count; its traffic is never charged to a member. A relay reports `inbound.public_key` (REALITY,
  absent with a WebSocket) and `inbound.link_key` (the key devices register with), the bytes it took from devices as `up` and those it delivered as
  `down`, and how many devices are connected as `online`.
  `roles` names the roles the agent can serve. A panel gives a machine no other; an agent that sends none knows
  `exit_node` and `forwarder`. `by_role` splits `online` and `traffic` by the roles of the node, `{}` without one. Send it
  at every report, or the panel gives the node one role at most.
  Send the optional `inbounds` array at every report, even empty, to announce support for profiles,
  `protected_users`, `direct_blocked` and UDP forwarding. Each item reports `id` and `ready` for one configured
  VPN or forwarding listener. The paused primary and listeners waiting for a certificate have `ready: false`.
  `shared: true` says that TCP port 443 leads to this listener as well, next to its own port: to a forwarding path for
  all of its `server_names`. A panel writes port 443 into a link only then: an older agent ignores what asks for it, and
  has no such field.
  Sum bytes across all exit listeners per device and entrance. Count each online device once across those listeners.
  `edge` says until when the certificate of each host holds, or why there is none. `block_lists` says of each list in the
  rules how many names it has, when it was loaded, and why the last attempt failed. Which names were asked for is never sent.
  `monitor` says how busy the machine is: processors, memory, the disk of `/` and the bytes on its interfaces. It covers the
  `seconds` since the last one. An agent leaves it out on a personal computer until its owner allows it.
  The last report of a process that is told to end has `stopping: true`: the panel shows the node as stopped at once and does
  not wait for it to fall silent. It is sent even if there is nothing else to say. A move to another node is no stop.
- `POST /links`, for an edge: `{v, host, path, method, client, headers}` → `{status, headers, body}`, which the
  client gets as it is, with a `body` of up to 8 MiB. Whoever has the `path` is served as that member: never log it, and keep nothing of the answer.
- `401`: the bearer is void; the machine may have joined again. `410`: the **machine** was deleted. That is terminal: stop
  serving, discard the cached snapshot, the key and the credentials. Only the last bearer of the machine gets it, any other
  secret of the same machine a `401`. An agent relies on that: it ends only after the same server has told the two apart,
  since a proxy or a wrong server may answer `410` to everybody. Honor `Retry-After` on `429`.

## Devices of a mesh

Mesh has a key and bearer of its own and receives signed maps. One device
can use both Mesh and a server configuration. Its two bearers have separate
scopes and the secondary one follows the primary enrollment.

- A network device with `local_controls` can receive its device ID in
  `mesh_device` in a configuration, including when `node` is null. Use the
  machine bearer with `POST /devices/mesh` and JSON `{public_key}` to
  obtain a `/devices/token` response for that ID. A 204 response defers Mesh.
- A personal device that permits a server function can use its Mesh bearer
  with `POST /devices/functions` and an empty body to obtain a machine
  enrollment `{v, machine_id, bearer}`. It starts with no assigned functions.
- Devices that have no relay in common exchange calls with
  `/devices/calls`. `POST` takes `{to, call}` for a peer in the map of the
  sender and answers 204. `GET` returns `{calls: [{from, call}]}`, or 204.
  Ask without `wait` first. That answer comes at once and says that the
  panel carries calls. Then keep asking with `wait=25`. A panel that does
  not know the path answers 404. Calls wait a few seconds at most and can
  come twice. They are sealed probes as in
  [wire.md](../../docs/wire.md#opening-a-direct-path), not traffic.
- A 409 response indicates conflicting enrollment. Do not change ownership
  or discard an existing key on that account. The same paths cannot be
  used to promote a secondary registration again.

Use the same form encoding, grant and polling rules as for machines.

- `POST /devices/code` takes the fields of `/enroll/code` plus `public_key`, the device's WireGuard key.
  The response has the same fields, with a distinct `abyss-dd1-` device code. `verification_uri_complete` equals
  `verification_uri` so the person has to type the code.
- `POST /devices/token` takes the fields of `/enroll/token`. Success consumes the code and returns
  `{v, device_id, token_type, access_token, network, signer, name, ipv4}`. Store the answer before its first use
  and keep the Ed25519 key `signer` to verify every map.
- `GET /devices/map?after=…&version=…` waits like `/config`. The answer is `{v, revision, map, signature}`. `map` is a
  **text** with JSON in it; the signature is over the bytes of `abyss-map-v1`, a line feed and that text. Check it before
  you read the text, and store the text as it came.
- `POST /devices/report` says what the device is (`host`: its kind, system and model) and how many bytes it exchanged with
  each of the others since the last report (`peers`). The body is at most 256 KiB, and the answer `204`. The bytes are
  deltas, so send a report whose answer was lost again as it was: `(boot_id, seq)` is taken once. The bearer says whose
  report it is. Both ends may count the same bytes, so never add up what two devices say of each other. An older panel
  has a `404` for it.
- `POST /devices/stopping`, without a body: the agent was told to end. It is sent once and never repeated, and any answer will do:
  an older panel has a `404` for it. The device counts as stopped until it asks for its map again.

A device takes a map only if

1. the signature is right;
2. `network.id`, `self.id` and `self.key` are its own;
3. `issued_at` is not before that of the map in force, and at most 10 minutes ahead of its clock;
4. `expires_at` is ahead, and at most 30 days after `issued_at`;
5. all outside of `relays` and `peers` fits the schema, and the settings in `awg` fit each other as it says. An optional
   setting that is `null` or empty is a missing one.

Otherwise it keeps the one it has. A relay or a peer is left out alone when

- it does not fit the schema;
- its key is no usable point, or has the top bit of its last byte set: X25519 ignores that bit, so one key would be two;
- its key is that of the device itself, or of a relay or a peer before it;
- it is a relay with the id, the name or the path of one before it. Two may share an address;
- it is a peer with the id, the name or the address of one before it, or of the device itself. It may have the name of a
  relay.

The rest of the map applies. Of more than 8 relays or 999 peers the device reads the first. At `expires_at` it drops all
relays and peers.

Devices have names for each other: the `name` of a device, a dot and the suffix in the optional `dns.suffix`, or
`abyss.internal` without it. Each agent answers for them itself, at 100.100.100.53 on its Mesh interface, so give no
device an address in 100.100.100.0/24. A name below the suffix is never looked up elsewhere. Choose a zone that holds
nothing else.

With `dns.certificates` the suffix is below a domain that the backend has in the public DNS, and a device can get a
certificate for its own name from a public CA. It orders the certificate itself and keeps the key. The CA asks for a TXT
record (DNS-01), which the device sends to `PUT /devices/challenge`: the backend takes the name of the record from the
bearer, never from the request, so no device can prove the name of another one. No address of a device goes into the public
DNS. The names do become public, as every CA publishes what it certifies, so let an administrator decide.

The optional `entrances` of a relay are TCP forwarders, up to 64 pairs of `address` (IP or DNS name) and `port`.
Try `reality.address` and `reality.port` first, then the entrances in order. A connection is ready only after the
relay accepts the device. After a loss, try the next address. Use the last working address to start subsequent retry
rounds. All entrances belong to the same relay, with its path number and keys. UDP probes always
go to `reality.address` on the `watch` ports. A missing reply does not affect the connection over the relay.
Devices that ignore `entrances` keep using the relay directly.

A relay has either `reality` with `watch`, or a `url`: `wss://`, a DNS name in lower case, a port unless it is 443, and
the `uuid` as the path. The certificate has to be valid for that name. Such a relay has no `entrances` and answers no
WATCH, so a device measures its public address at another one.

`{v, issued_at, network, self, gone: true}` in place of a map says that the device was removed. It is signed too, and 1 to 3
hold for it without the key. `401` says only that the bearer is not known: the map goes on until it ends.

`accepts` of a peer is what that peer may open on this device:

| Rule | Opens |
| --- | --- |
| `22`, `80-443` | these ports of TCP and UDP, and ping |
| `tcp:443`, `udp:5000-5010` | these ports of one of them |
| `tcp:*`, `udp:*` | all its ports |
| `icmp:*` | ping |
| `*` | every protocol |

Another text opens nothing, a rule that is there twice opens it once, and in both cases the peer stays.

`map.signed.json` has maps for all of this but what the schema says of a single value: `taken` tells what is left of a
map, `refused` why it is not taken. It names the time, the device with its private key, and the `issued_at` of the map in
force. `ports.json` has every form of a rule with the protocols (their IP numbers) and the ports it opens, and rules that
open nothing. Both, and `map.plain.json`, are fixed files made with public test keys.

The agent handles all of this: see the [Mesh guide](../../docs/mesh.md).
