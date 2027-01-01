# The mesh on the wire

- [What travels](#what-travels)
- [Frames](#frames)
- [Registration at a relay](#registration-at-a-relay)
- [Forwarding](#forwarding)
- [Control messages](#control-messages)
- [The direct path](#the-direct-path)
- [Probes](#probes)
- [Opening a direct path](#opening-a-direct-path)
- [Examples in bytes](#examples-in-bytes)

In this document a relay is the Mesh service of a Relay node. The traffic
forwarding service passes a connection to the configured destination without
joining this exchange. An entrance to a relay shares the destination's identity.

What a device has to know, its relays, the keys of the others and the settings of AmneziaWG, is in the map it gets from
the panel: see [Node API v1](../protocol/v1/README.md).

Numbers are big-endian unless something else is said. Keys are X25519, 32 bytes. `u8` … `u64` are unsigned, `i64` is
signed, `‖` puts bytes behind each other, `HKDF` is HKDF-SHA256 as `HKDF(secret, salt, info, length)`.

An **address** inside of a message has 19 bytes: `family u8 | ip [16] | port u16`. The family is 4 or 6. An IPv4 address
takes the first 4 bytes of `ip` and the other 12 are zero. Anything else is refused, and so is an IPv4 address written
as IPv6 (`::ffff:192.0.2.1`).

## What travels

Devices of a mesh speak AmneziaWG to each other: WireGuard with random bytes in front of its messages, other type
numbers and hidden headers. A packet goes one of two ways:

- **directly**, as a UDP datagram from device to device;
- **through a relay**, in a frame of a **lane**: a connection of VLESS from the device to the relay, over REALITY or over
  a WebSocket. A device may have several at a relay, each with a number from 1 to 255. The first has the `path` of the
  relay in the map.

The junk packets that AmneziaWG puts in front of a handshake go the direct way only.

A relay sees which key sends to which, and how much. It cannot read the packets, and it keeps no record of who talks to
whom.

## Frames

A lane is the stream inside of one VLESS connection. The destination in the VLESS request means nothing: every stream
leads to the relay.

- Over REALITY the connection has the flow `xtls-rprx-vision`.
- A relay with a `url` has a server in front that ends TLS: a hosting platform, a reverse proxy or a Cloudflare Worker.
  The device opens a WebSocket at the `url` with HTTP/1.1 and sends the VLESS request inside, without a flow. The `uuid`
  in the path is that of the request too. The stream is in the binary messages; where one of them ends means nothing.

The stream is a row of frames.

```
len u16 | type u8 | body
```

`len` counts the type and the body, from 1 to 2083.

| Type             | From   | Body                                                                        |
| ---------------- | ------ | --------------------------------------------------------------------------- |
| `0x01` HELLO     | device | [registration](#registration-at-a-relay), 128 to 768 bytes. The first frame |
| `0x02` WELCOME   | relay  | the answer to it, 64 to 768 bytes                                           |
| `0x03` SEND      | device | `flags u8 \| lane u8 \| receiver key \| payload`                            |
| `0x04` RECV      | relay  | `flags u8 (0) \| lane u8 \| sender key \| payload`                          |
| `0x05` PING      | both   | `token u64`, then anything                                                  |
| `0x06` PONG      | both   | the token of the PING, then anything                                        |
| `0x07` CLOSE     | both   | `code u8`                                                                   |
| `0x08` PAD       | both   | anything; the receiver drops it                                             |
| `0x09` PEER_GONE | relay  | `receiver key`: the last SEND to it found no lane                           |

A payload has 1 to 2048 bytes. The lane in a SEND is the one of the receiver that is to get the packet, 0 leaves the
choice to the relay; in a RECV it is the lane of the sender. Bit 0 of the flags of a SEND, PRIMARY, says "answer me on
this lane".

| CLOSE | Reason                             |
| ----- | ---------------------------------- |
| 0     | the sender is done                 |
| 2     | a new connection has this lane now |
| 3     | a frame that must not be           |
| 4     | the sender stops                   |
| 5     | too many lanes                     |
| 6     | nothing came for too long          |
| 7     | the device may no longer use it    |

After any of them a device connects again. If it was registered for 30 seconds it does so after a random moment of up
to half a second, for all devices of a relay lose it at once. Otherwise, and when an attempt fails, it waits from 0.5 up
to 10 seconds, longer each time.

Each side sends a PING when it has sent nothing for the keepalive of the WELCOME, 5 seconds, and gives the connection up
when nothing has come for three times that. Any frame counts as something. A PONG has the token of its PING.

A server in front takes what a relay writes, whether the device reads it or not. So on a WebSocket the relay also sends
a PING behind every 64 KiB, and stops while more than 1 MiB is without a PONG. What comes meanwhile waits in the queue
of the lane.

These end the connection, for a relay with CLOSE 3: a length of 0 or over 2083, a body shorter than its type wants, an
empty payload, a type the receiver does not know, one that only the other side sends, and a second HELLO or WELCOME.
Bytes behind the body of a CLOSE or a PEER_GONE are ignored.

## Registration at a relay

A relay has a key pair of its own for its lanes, and a token of 32 random bytes that its devices know. A device proves
that it has the private key of its WireGuard identity: nobody can take the packets of another device, not even another
device with the same token.

The handshake is `Noise_IKpsk1_25519_ChaChaPoly_BLAKE2s`. The initiator is the device with its WireGuard key, the
responder the relay with its lane key.

```
psk      = HKDF(token, relay key, "abyss/v1 psk", 32)
mask     = HKDF(token, relay key, "abyss/v1 mask", 32)
R        = 16 random bytes, new for every HELLO
prologue = "abyss-link/1" ‖ 0x00 ‖ transport u8 ‖ R          the transport of REALITY is 2, of a WebSocket 3
stream   = ChaCha20 with the key mask, the nonce R[0:12] and the counter 0, 64 bytes
```

An ephemeral key is a point on the curve and looks like one. Both are therefore covered with the stream: without the
token a HELLO and a WELCOME are random bytes of a random length.

```
HELLO     0  16   R
         16  32   ephemeral key of the device XOR stream[0:32]
         48  48   its static key, sealed by Noise
         96       payload, sealed by Noise:
                  time i64 | version u8 (1) | transport u8 | lane u8 | 0 u8 | 0 u32 | random padding

WELCOME   0  32   ephemeral key of the relay XOR stream[32:64]
         32       payload, sealed by Noise:
                  time i64 | version u8 (1) | keepalive u8, seconds | longest payload u16 | 0 u32 | random padding
```

Times are in milliseconds since 1970. A HELLO has 128 to 384 bytes on a lane, a WELCOME 64 to 320; up to 768 are taken.

The relay checks in this order:

1. the length;
2. the Noise message: the key of the relay, the token, the transport and R all have to be right;
3. the version, that the transport is the one the HELLO came on, and that the lane is not 0;
4. the time: at most 120 seconds away from its own;
5. that the time is not before its own start, so that nothing recorded before a restart works after it;
6. that it knows the device;
7. that it has not seen the ephemeral key in the last 240 seconds. When that memory is full, it lets nobody in.

Whoever fails gets no answer: the relay reads on for 2 to 10 seconds and closes. The same happens when the first frame
is no HELLO. When no frame comes for 15 seconds, the relay closes at once; a device waits as long for the WELCOME. A
device learns from the WELCOME how far its clock is from that of the relay and corrects the time of its next HELLO. It
never sends a HELLO twice.

The relay sets the keepalive, 1 to 255 seconds, and the longest payload it takes in a SEND. Zeros in a HELLO and a
WELCOME are for later: write zeros, and ignore what is there.

A new connection with the number of a lane that exists takes its place, and the old one gets CLOSE 2. A device may do so
at any time, to begin a new connection before the old one has carried too much. It may have 8 lanes at a relay; one more
gets its WELCOME, then CLOSE 5.

## Forwarding

A relay forwards by the key in a SEND and puts the key of the sender into the RECV: the one that the registration
proved, nothing a device says about itself.

- With a lane in the SEND, the packet goes to that lane or is dropped.
- Without one it goes to the lane that the receiver marked with PRIMARY, or else to the one heard from last.
- A lane that has been silent for three keepalives does not count.
- A receiver without a lane is reported with PEER_GONE, at most once a second for each sender's lane and receiver.
- A lane that cannot keep up loses packets. Nobody waits for it.
- A packet to the sender's own key is dropped.

PRIMARY is part of every SEND, probes included. A device sets it on one of its lanes at a relay; a SEND without it takes
the mark back from that lane.

## Control messages

A device talks to the relay itself with a SEND to the lane key of the relay; its flags and its lane mean nothing. The
relay answers with a RECV that has its own key as the sender and lane 0. The payload:

```
version u8 (1) | type u8 | request u32 | body | 0 to 31 random bytes
```

An answer has the request number of what it answers, and 0 is for what the relay says unasked. Each body knows its
length; ignore what is behind it. A message of another version, or with a body that is too short or wrong, is dropped,
and so is a type the receiver does not know. The types 1 to 7 are reserved.

| Type         | From   | Body                                                                                   |
| ------------ | ------ | -------------------------------------------------------------------------------------- |
| `0x08` WATCH | device | none: "I am about to ping your watch ports"                                            |
| `0x09` SEEN  | relay  | `port u8 \| address [19] \| sequence u32`: a ping came to this port, from this address |

A relay with REALITY has 3 to 64 **watch ports**, UDP, at the address of its lanes. One behind a WebSocket has none and
drops a WATCH. They tell a device how the internet sees its
socket: it sends a WATCH, then [pings](#probes) from the socket of its direct path to some of the ports, and the relay
says on the lane what it saw. `port` counts from the first watch port, the sequence is that of the ping, the request
that of the WATCH. Nothing ever leaves a watch port, whatever comes there. After a WATCH the relay listens for 5
seconds, so several looks can share one. It takes one a second from a device, and 3 at once.

A router keeps the port of a flow for a while and shows the old number to whoever asks a watch port again. So a device
leaves a port alone for 65 seconds after its last ping there. One that has just started does not know what was asked
before: it looks again, at other ports, when it seems that any port may come and some of the numbers are near each
other.

A device believes a SEEN only if it has just sent a ping with this sequence to this port, and only once: somebody who
recorded a ping could send it to the relay again from elsewhere.

## The direct path

A datagram is a message of AmneziaWG, one of the junk packets that go before a handshake, or a probe. With the settings
`S1` to `S4` of the network their lengths are:

| Message   | Length                                                               |
| --------- | -------------------------------------------------------------------- |
| handshake | `S1 + 148`, its answer `S2 + 92`, a cookie `S3 + 64`                 |
| data      | `S4 + 32 + n`, where n is a multiple of 16 or the MTU of the tunnel  |
| probe     | `S4 + 32 + 16k` with k from 3 to 9: that of a small packet with data |

Settings with which a length would fit two kinds of message are refused.

## Probes

Devices measure every path to each other with probes. A probe goes the way of the data and looks like it. On a direct
path it has the shape of a data message, on a lane it is the payload of a SEND.

Each pair of devices has four keys, two for each direction, so that a probe sent back to its sender is not taken:

```
dh   = X25519(own private key, public key of the other)
keys = HKDF(dh, "abyss-probe/v1", smaller public key ‖ larger public key, 128)

keys[0:32]   tag     from the smaller key to the larger
keys[32:64]  cipher  from the smaller key to the larger
keys[64:96]  tag     from the larger key to the smaller
keys[96:128] cipher  from the larger key to the smaller
```

```
 0        S4      random
S4         4      H, random
S4 + 4    12      N, random: the nonce
S4 + 16    8      T, the first 8 bytes of BLAKE2s-256 over N with the tag key
S4 + 24           ChaCha20-Poly1305 with the cipher key, the nonce N and H ‖ T as additional data:
                  the 40 bytes of the body, the tail if there is one, then zeros up to the length
```

A sender takes k at random, or as the message needs it; an answer never is longer than what it answers.

| Offset | Field                                                                                                      |
| ------ | ---------------------------------------------------------------------------------------------------------- |
| 0      | version `u8`, 1                                                                                            |
| 1      | type `u8`: 1 ping, 2 pong, 3 [call](#opening-a-direct-path)                                                |
| 2      | path `u8`: the number that the sender of the ping has for it                                               |
| 3      | flags `u8`: 1 PUNCH, 2 SEEN. They say what the tail is                                                     |
| 4      | sequence `u32`, for each path                                                                              |
| 8      | epoch `u64`: milliseconds since 1970 when the sender started, shifted left by 16, and 16 random bits       |
| 16     | counter `u64`: larger in every probe to the same device                                                    |
| 24     | time `i64`: nanoseconds on a clock of the sender that only it reads                                        |
| 32     | hold `u32`: microseconds between the ping and its pong                                                     |
| 36     | silence `u32`: milliseconds since the sender last got WireGuard data from the receiver, all ones for never |

| Probe           | Tail                                                                            |
| --------------- | ------------------------------------------------------------------------------- |
| ping with PUNCH | `attempt u64`, not 0. k is at least 5, so that the pong has room for an address |
| pong with SEEN  | the address that the ping came from, 19 bytes. k is at least 5                  |
| call            | [below](#opening-a-direct-path)                                                 |

A receiver ignores flags that the type does not have and everything behind the tail: that is where a later version will
put more. A pong to a ping with PUNCH has PUNCH as well, without a tail for it.

A packet of a fitting length whose T is wrong is not a probe and goes to WireGuard. With the right T it is one: if it
then does not open, has another version, an unknown type or a tail that is not as above, or has been seen, it is
dropped. The receiver keeps the epoch and the last 1024 counters of each device. A newer epoch starts anew; an older one
is refused, unless no probe has come from the device for 120 seconds.

A pong repeats the path, the sequence and the time of its ping, is never longer than it and goes back the way the ping
came, over a relay to the same lane. The round trip is the time on the clock of the one who asked, without the hold: the
clocks of two devices are never compared. A device answers 20 pings a second from each other device, and 40 at once.

A ping to a watch port is a ping like every other, with path 0 and no flags. The keys come from the lane key of the
relay in place of those of a device, and `S4` is that of the network, which the relay knows for this.

## Opening a direct path

Two devices behind routers can reach each other when both send at the same time: each router then takes the packets of
the other side for answers. For that each has to tell the other where it is and when it begins. It does so with a
**call**, a probe over the relay. The relay cannot tell it from data.

Devices without a relay in common send the same sealed call through the [panel](../protocol/v1/README.md#devices-of-a-mesh),
with path 0. The panel learns who calls whom and when, and nothing of what is in it. Nobody has looked at the address of the
sender then: router and round trip are 0, and there is no address of kind 1 or 5.

| Offset in the tail | Field                                                                                                  |
| ------------------ | ------------------------------------------------------------------------------------------------------ |
| 0                  | attempt `u64`, random, not 0: whoever brings it in a ping gets an answer from the sender               |
| 8                  | answers `u64`: the attempt of the call that this one answers, 0 for one of its own                     |
| 16                 | time `u32`: seconds since 1970. A call more than 120 seconds away from the receiver's clock is dropped |
| 20                 | round trip `u16` of the sender to the relay in milliseconds, 0 if it does not know                     |
| 22                 | router `u8`: 0 unknown, 1 none, 2 one port for all, 3 a step, 4 any port                               |
| 23                 | step `i8`: -4 to 4 and not 0 with router 3, else 0                                                     |
| 24                 | how many addresses follow, `u8`                                                                        |
| 25                 | 0, ignored                                                                                             |
| 26                 | the addresses, together at most 70 bytes: `kind u8 \| ip [4] or [16] \| port u16`                      |

Bit 7 of a kind says that the address is IPv6 and has 16 bytes. The rest:

| Kind | Address                                                          |
| ---- | ---------------------------------------------------------------- |
| 1    | what the relay saw, at the port that was asked last              |
| 2    | what the router promised to forward                              |
| 4    | of an interface of the device                                    |
| 5    | what the relay saw, but with the port of the device's own socket |

They stand in the order of their use, seen, mapped, own port, IPv6, interfaces, as far as there is room. A call with an
unknown kind, an IPv4 address written as IPv6, a router over 4, a step that does not fit the router, or more addresses
than bytes is dropped as a whole. The other fields of the body are 0 but for the epoch and the counter.

The router says how the ports in the SEENs went on from one watch port to the next: 2 is always the same, 3 each time
the step further, 4 anything else. A device that has the seen address on an interface has none.

1. A device that wants a direct path asks where it is, with WATCH and pings, and sends its call. It may repeat it with
   the same attempt.
2. The other one answers with a call of its own whose `answers` is the attempt of the first. Then it waits for half of
   the two round trips together: so long does its answer take over the relay.
3. The first one begins as soon as it has the answer. Now both send pings with PUNCH from the sockets of their direct
   paths to the addresses of the other, each with the attempt that the other side gave.
4. A ping with the right attempt is answered from wherever it comes, with SEEN and the address it came from. Without the
   attempt an unknown address gets nothing: a recorded ping must not find out who is there.
5. An address is good for sending once a ping to it was answered.

When both call at once, the call of the smaller public key counts, and the other side answers it. If no answer comes
within 300 milliseconds, the side with the smaller key answers the call of the other one instead.

### The pings

A router of kind 3 gives the next port to the next address that is written to. So each side has to know in which order
the other one writes to its addresses, and how many there are. One round is one ping to each of these, at most 24:

1. The address that the relay saw. If the router of the other side is of kind 3, this port is used up; instead there are
   16 guesses, the seen port plus `step·j` for j from 1 to 16. If the own router is of kind 3 as well, the side with the
   smaller public key takes `step·(2j − 1)`: when both went on by one, each ping would open a port just behind the one
   that the other side writes to.
2. The mapped address, then the seen address with the own port.
3. The IPv6 addresses, if this device has one, too.
4. The addresses of interfaces, if the relay saw both devices at the same IPv4 address and this one is in the same
   subnet.

An address that no device can have is left out, and so is a port below 1024: a call must not make a device write to
whomever its sender likes. A private address counts only as one of an interface, unless the relay saw this device at a
private one itself.

The rounds begin after 0, 100 and 200 milliseconds. After 400, 800, 1600 and 3200 milliseconds only 4 addresses get a
ping: first those from which one with the right attempt came, then those that are no guesses. After 3.7 seconds it has
failed.

A device whose own router is of kind 4 and has a mapped port lets the first three rounds pass and answers only: a ping
of its own would open another port to the same address, and its answers would leave there.

When both routers are of kind 3, the side with the larger key ends its first round with 12 pings more. They go to the
seen address of the other side, from 1000 ports above the seen port on, or from 1000 below it where there are not
enough. Nobody is there. They only take ports of the own router: the other side aims up to 31 ports ahead, and its
router would send a ping to one of them through an old flow, from an old port, when the next attempt began before that.
With them, the 16 guesses and the 3 ports of the look, the next attempt is always beyond.

One attempt sends at most 88 pings. The first address that answered is not taken at once: 100 milliseconds later the one
with the shortest round trip gets one more ping, and its answer opens the path. With one peer there are 4 attempts at
once and then one every 2 minutes, whoever begins them.

A call tells the other device where this one is. A device sends one, or answers one, only to somebody who may open
something on it, or to whom a program on it has just sent something.

## Examples in bytes

- [Probes](../crates/abyss-wire/tests/vectors/packets.json): two pairs of keys, and each form of a probe before and after
  it is sealed.
- [Control messages](../crates/abyss-wire/tests/vectors/messages.json).