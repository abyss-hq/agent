#!/usr/bin/env python3
"""Check Hysteria 2 downloads in a fresh Linux network namespace. See docs/clients.md."""

import base64
import hashlib
import json
import os
import secrets
import socket
import subprocess
import tempfile
import time
from contextlib import closing, contextmanager
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SERVER = "127.0.0.2"
PORT = 24443
SOCKS = 10808


def shape():
    if socket.if_nameindex() != [(1, "lo")] or os.readlink("/proc/1/ns/net") == os.readlink("/proc/self/ns/net"):
        raise SystemExit("Run in an isolated network namespace with only loopback")
    # Only packets from the agent's QUIC socket cross the bottleneck.
    for command in [
        "ip link set lo mtu 1500 up",
        "ethtool -K lo gro off gso off tso off tx-udp-segmentation off",
        "tc qdisc add dev lo root handle 1: prio bands 3 priomap" + " 0" * 16,
        f"tc filter add dev lo parent 1: protocol ip prio 1 u32 match ip protocol 17 0xff match ip src {SERVER}/32 flowid 1:3",
        "tc qdisc add dev lo parent 1:3 handle 30: netem limit 1100 delay 60ms loss random 0.5% seed 18427 rate 120mbit",
    ]:
        subprocess.run(command.split(), check=True)


@contextmanager
def running(*args):
    with subprocess.Popen(args, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) as process:
        try:
            yield process
        finally:
            process.terminate()
            try:
                process.wait(timeout=3)
            except subprocess.TimeoutExpired:
                process.kill()


def ready(process, protocol, port):
    deadline = time.monotonic() + 5
    table = Path("/proc/net") / protocol
    while process.poll() is None and time.monotonic() < deadline:
        if any(row.split()[1].endswith(f":{port:04X}") for row in table.read_text().splitlines()[1:]):
            return
        time.sleep(0.05)
    raise RuntimeError("Test peer failed to start")


def download(client):
    ready(client, "tcp", SOCKS)
    with (
        socket.create_connection(("127.0.0.1", SOCKS), timeout=5) as peer,
        peer.makefile("rb") as reader,
        socket.create_server(("127.0.0.1", 0)) as origin,
    ):
        origin.settimeout(5)
        peer.sendall(b"\x05\x01\x00")
        if reader.read(2) != b"\x05\x00":
            raise RuntimeError("SOCKS handshake failed")
        port = origin.getsockname()[1]
        peer.sendall(b"\x05\x01\x00\x01\x7f\x00\x00\x01" + port.to_bytes(2, "big"))
        reply = reader.read(10)
        if len(reply) != 10 or reply[:4] != b"\x05\x00\x00\x01":
            raise RuntimeError("SOCKS request failed")
        peer.sendall(b"start")
        with closing(origin.accept()[0]) as source, source.makefile("rb") as request:
            source.settimeout(5)
            if request.read(5) != b"start":
                raise RuntimeError("Missing request")
            payload = bytes(range(256)) * 256
            repeated = payload * 2
            # Keep the source writable while reading at the client.
            source.setblocking(False)
            received = sent = 0
            start = time.monotonic()
            while time.monotonic() - start < 6:
                while sent - received < 4 << 20:
                    try:
                        sent += source.send(payload[sent % len(payload):])
                    except BlockingIOError:
                        break
                block = reader.read1(len(payload))
                offset = received % len(payload)
                if not block or block != repeated[offset:offset + len(block)]:
                    raise RuntimeError("Short or corrupt download")
                received += len(block)
            return received * 8 / (time.monotonic() - start) / 1e6


def test(lab):
    snapshot = json.loads((ROOT / "protocol/v1/testdata/config.active.json").read_text())
    inbound = snapshot["node"]["inbound"]
    inbound["port"] = PORT
    inbound["profiles"] = [{"id": "quic", "port": PORT, "transport": {"type": "hysteria2"}}]
    auth = secrets.token_urlsafe(32)
    snapshot["users"] = [dict(snapshot["users"][0], expires_at=None, password=auth)]
    inbound["entries"] = []
    config = lab / "snapshot.json"
    config.write_text(json.dumps(snapshot))
    state = lab / "state"
    with running(os.environ["ABYSS_NATIVE_AGENT"], "--state-dir", state, "run", "--snapshot", config,
                 "--listen", SERVER, "--lab-private") as agent:
        ready(agent, "udp", PORT)
        cert = json.loads((state / "certificate.json").read_text())["certificate"]
        pin = hashlib.sha256(base64.b64decode(cert)).hexdigest()
        client = lab / "client.json"
        client.write_text(json.dumps({
            "inbounds": [{"listen": "127.0.0.1", "port": SOCKS, "protocol": "socks"}],
            "outbounds": [{
                "protocol": "hysteria",
                "settings": {"version": 2, "address": SERVER, "port": PORT},
                "streamSettings": {
                    "network": "hysteria", "security": "tls",
                    "hysteriaSettings": {"version": 2, "auth": auth},
                    "tlsSettings": {"alpn": ["h3"], "serverName": "localhost", "pinnedPeerCertSha256": pin},
                },
            }],
        }))
        with running(os.environ["ABYSS_STOCK_XRAY"], "run", "-c", client) as xray:
            rate = download(xray)
    stats = json.loads(subprocess.check_output("tc -s -j qdisc show dev lo".split()))
    link = next(q for q in stats if q["kind"] == "netem")
    loss = link["drops"] / max(1, link["packets"] + link["drops"])
    print(f"Hysteria 2 download {rate:.1f} Mbit/s, dropped {loss:.2%}")
    if rate < 50 or not 0 < loss < 0.1:
        raise SystemExit("Expected over 50 Mbit/s and packet loss below 10%")


if __name__ == "__main__":
    shape()
    with tempfile.TemporaryDirectory() as directory:
        test(Path(directory))
