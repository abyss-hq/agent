#!/usr/bin/env python3
"""Check Chromium through a stock Xray client and the native VLESS exit.

Run under unshare -mn --propagation private from the workspace root. There
must be no uplink. Chromium runs unprivileged with a fresh profile per URL.
The DNS and origins below are fixtures, never public services.
"""

import asyncio
import base64
import hashlib
import json
import os
import re
import shutil
import signal
import socket
import struct
import subprocess
import tempfile
from contextlib import AsyncExitStack, asynccontextmanager, contextmanager
from pathlib import Path

from aioquic.asyncio import QuicConnectionProtocol, serve
from aioquic.h3.connection import H3_ALPN, H3Connection
from aioquic.h3.events import HeadersReceived
from aioquic.quic.configuration import QuicConfiguration

ROOT = Path.cwd()
AGENT = Path(os.environ["ABYSS_NATIVE_AGENT"]).resolve()
XRAY = Path(os.environ["ABYSS_STOCK_XRAY"]).resolve()
CHROME = Path(os.environ["ABYSS_CHROMIUM"]).resolve()
HTTP_PORT = 18080
QUIC_PORT = 35443
SOCKS = 1080
IPV4 = "v4.abyss.test"
IPV6 = "v6.abyss.test"
H3 = "h3.abyss.test"
DENIED = "deny.abyss.test"
MISSING = "missing.abyss.test"
MARKER = "origin-through-abyss"
http_requests = []
h3_requests = []


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def output(*args, data=None):
    return subprocess.check_output(args, input=data, timeout=8)


@contextmanager
def bind(source, target):
    subprocess.run(["mount", "--bind", source, target], check=True)
    try:
        yield
    finally:
        subprocess.run(["umount", target], check=True)


@asynccontextmanager
async def running(*cmd):
    proc = await asyncio.create_subprocess_exec(*cmd, stdout=subprocess.DEVNULL)
    try:
        yield proc
    finally:
        if proc.returncode is None:
            proc.terminate()
            try:
                await asyncio.wait_for(proc.wait(), 4)
            except TimeoutError:
                proc.kill()
                await proc.wait()


class Dns(asyncio.DatagramProtocol):
    def __init__(self, system=False):
        self.queries = []
        self.system = system

    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data, peer):
        # One ordinary question, with no compression in the question itself.
        end = data.index(0, 12)
        query = data[12 : end + 5]
        name = b""
        pos = 12
        while pos < end:
            size = data[pos]
            name += data[pos + 1 : pos + 1 + size] + b"."
            pos += 1 + size
        name = name[:-1].decode().lower()
        kind = struct.unpack_from("!H", data, end + 1)[0]
        self.queries.append((name, kind))
        address = {(IPV4, 1): b"\x7f\0\0\1", (IPV6, 28): b"\0" * 15 + b"\1", (DENIED, 1): b"\x7f\0\0\1"}.get(
            (name, kind)
        )
        if self.system and (name, kind) == (MISSING, 1):
            # This site only works if the Exit node falls back to the OS.
            address = b"\x7f\0\0\1"
        answer = b""
        if address:
            answer = struct.pack("!HHHIH", 0xC00C, kind, 1, 1, len(address)) + address
        self.transport.sendto(
            data[:2] + struct.pack("!HHHHH", 0x8180, 1, bool(address), 0, 0) + query + answer, peer
        )


async def http(reader, writer):
    try:
        headers = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 4)
        host = next(line for line in headers.split(b"\r\n") if line.lower().startswith(b"host:"))
        host = host.split(b":")[1].strip().decode()
        family = writer.get_extra_info("socket").family
        http_requests.append((host, family))
        body = (MARKER + " " + host).encode()
        writer.write(
            b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nConnection: close\r\nContent-Length: "
            + str(len(body)).encode()
            + b"\r\n\r\n"
            + body
        )
        await writer.drain()
    except (TimeoutError, asyncio.IncompleteReadError):
        pass
    finally:
        writer.close()


class Http3(QuicConnectionProtocol):
    connections = 0

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.h3 = H3Connection(self._quic)
        Http3.connections += 1

    def quic_event_received(self, event):
        for request in self.h3.handle_event(event):
            if isinstance(request, HeadersReceived):
                host = dict(request.headers)[b":authority"].split(b":")[0].decode()
                h3_requests.append(host)
                body = f"{MARKER} {host}".encode()
                self.h3.send_headers(request.stream_id, [(b":status", b"200"), (b"content-type", b"text/html")])
                self.h3.send_data(request.stream_id, body, end_stream=True)
                self.transmit()


def certificate(lab):
    key, cert = lab / "key.pem", lab / "cert.pem"
    subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:P-256",
            "-nodes",
            "-days",
            "1",
            "-subj",
            "/CN=" + H3,
            "-keyout",
            key,
            "-out",
            cert,
            "-addext",
            f"subjectAltName=DNS:{H3},DNS:{DENIED}",
            "-addext",
            "basicConstraints=critical,CA:FALSE",
        ],
        check=True,
        capture_output=True,
        timeout=8,
    )
    pub = output("openssl", "x509", "-in", cert, "-pubkey", "-noout")
    der = output("openssl", "pkey", "-pubin", "-outform", "DER", data=pub)
    config = QuicConfiguration(is_client=False, alpn_protocols=H3_ALPN)
    config.load_cert_chain(str(cert), str(key))
    return config, base64.b64encode(hashlib.sha256(der).digest()).decode()


async def browse(lab, host, pin=None):
    profile = Path(tempfile.mkdtemp(dir=lab))
    os.chown(profile, 65534, 65534)
    if pin:
        options = [
            "--enable-quic",
            f"--origin-to-force-quic-on={host}:{QUIC_PORT}",
            "--ignore-certificate-errors-spki-list=" + pin,
            f"--host-resolver-rules=MAP {host} 127.0.0.2,MAP * ~NOTFOUND",
        ]
        url = f"https://{host}:{QUIC_PORT}/"
    else:
        options = [
            f"--proxy-server=socks5://127.0.0.1:{SOCKS}",
            "--host-resolver-rules=MAP * ~NOTFOUND,EXCLUDE 127.0.0.1",
        ]
        url = f"http://{host}:{HTTP_PORT}/"
    # No host profile, saved trust settings or external networking.
    proc = await asyncio.create_subprocess_exec(
        lab / "chrome" / CHROME.name,
        "--headless",
        "--no-sandbox",
        "--disable-gpu",
        "--disable-dev-shm-usage",
        "--disable-background-networking",
        "--no-first-run",
        "--disable-component-update",
        "--disable-breakpad",
        "--disable-sync",
        "--no-default-browser-check",
        f"--user-data-dir={profile}",
        *options,
        "--dump-dom",
        url,
        cwd=profile,
        user=65534,
        group=65534,
        extra_groups=[],
        start_new_session=True,
        env={"HOME": str(profile), "TMPDIR": str(profile), "PATH": "/usr/bin:/bin"},
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    try:
        dom, err = await asyncio.wait_for(proc.communicate(), 15)
    except TimeoutError:
        os.killpg(proc.pid, signal.SIGKILL)
        await proc.wait()
        if pin and host == DENIED:
            return
        raise
    require(proc.returncode == 0, "Chromium failed " + err.decode(errors="replace")[-400:])
    if host in (DENIED, MISSING):
        require(MARKER.encode() not in dom, "blocked site reached the origin")
    else:
        if (MARKER + " " + host).encode() not in dom:
            codes = re.findall(rb"ERR_[A-Z0-9_]+", dom)
            raise RuntimeError(f"Chromium did not reach {host}, errors {codes[:2]}")


def client_config(inbound, uuid, public_key, log):
    return {
        "log": {"loglevel": "warning", "access": str(log)},
        "inbounds": [
            {"protocol": "socks", "listen": "127.0.0.1", "port": SOCKS, "settings": {"udp": True}},
            {
                "protocol": "dokodemo-door",
                "listen": "127.0.0.2",
                "port": QUIC_PORT,
                "settings": {"address": "127.0.0.1", "port": QUIC_PORT, "network": "udp"},
            },
        ],
        "outbounds": [
            {
                "protocol": "vless",
                "settings": {
                    "vnext": [
                        {
                            "address": "127.0.0.1",
                            "port": inbound["port"],
                            "users": [{"id": uuid, "encryption": "none", "flow": "xtls-rprx-vision"}],
                        }
                    ]
                },
                "streamSettings": {
                    "network": "tcp",
                    "security": "reality",
                    "realitySettings": {
                        "serverName": inbound["server_names"][0],
                        "fingerprint": "chrome",
                        "publicKey": public_key,
                        "shortId": inbound["short_ids"][0],
                    },
                },
            }
        ],
    }


async def exercise(lab, stack):
    loop = asyncio.get_running_loop()
    for ip in ["127.0.0.1", "::1"]:
        await stack.enter_async_context(await asyncio.start_server(http, ip, HTTP_PORT))
    resolver, system = Dns(), Dns(system=True)
    for handler, ip in [(resolver, "127.0.0.53"), (system, "127.0.0.54")]:
        endpoint, _ = await loop.create_datagram_endpoint(lambda handler=handler: handler, local_addr=(ip, 53))
        stack.callback(endpoint.close)
    config, pin = certificate(lab)
    origin = await serve("127.0.0.1", QUIC_PORT, configuration=config, create_protocol=Http3)
    stack.callback(origin.close)
    snapshot = json.loads((ROOT / "protocol/v1/testdata/config.site-rules.json").read_text())
    inbound = snapshot["node"]["inbound"]
    inbound["port"] = 24443
    inbound["outbound"]["dns"] = ["127.0.0.53"]
    inbound["outbound"]["site_rules"] = [{"to": "refuse", "names": [DENIED]}]
    snapshot_file = lab / "node.json"
    snapshot_file.write_text(json.dumps(snapshot))
    cmd = [AGENT, "--state-dir", lab / "state"]
    agent = await stack.enter_async_context(running(*cmd, "run", "--snapshot", snapshot_file, "--lab-private"))
    async with asyncio.timeout(6):
        while True:
            require(agent.returncode is None, "Exit node stopped")
            status = json.loads(output(*cmd, "status", "--json"))
            if status.get("listening"):
                break
            await asyncio.sleep(0.1)
    access = lab / "access"
    conf = lab / "client.json"
    conf.write_text(json.dumps(client_config(inbound, snapshot["users"][0]["uuid"], status["public_key"], access)))
    client = await stack.enter_async_context(running(XRAY, "run", "-c", conf))
    async with asyncio.timeout(6):
        while True:
            require(client.returncode is None, "Xray stopped")
            try:
                _, writer = await asyncio.open_connection("127.0.0.1", SOCKS)
                writer.close()
                break
            except OSError:
                await asyncio.sleep(0.05)
    for host, family, kind in [(IPV4, socket.AF_INET, 1), (IPV6, socket.AF_INET6, 28)]:
        await browse(lab, host)
        require((host, family) in http_requests, "unexpected IP family")
        require((host, kind) in resolver.queries, "missing Exit DNS lookup")
        print("Chromium via VLESS Vision", host, "ok")
    await browse(lab, DENIED)
    require(DENIED in access.read_text(), "missing denied SOCKS request")
    require(not any(host == DENIED for host, _ in http_requests + resolver.queries), "blocked name leaked")
    print("Denied domain stopped before DNS and HTTP")
    await browse(lab, MISSING)
    require((MISSING, 1) in resolver.queries, "missing negative DNS query")
    require(not any(host == MISSING for host, _ in http_requests), "unexpected DNS fallback")
    print("Negative DNS response stayed on the configured resolver")
    # Chromium does not send HTTP/3 through its SOCKS proxy. Use a separate
    # UDP entrance in the same VLESS client, mapping both names to one IP.
    await browse(lab, H3, pin)
    require(H3 in h3_requests, "missing HTTP/3 request")
    print("Chromium via VLESS UDP and HTTP/3 ok")
    connections = Http3.connections
    udp = f"udp:127.0.0.1:{QUIC_PORT}"
    forwarded = access.read_text().count(udp)
    require(forwarded, "no UDP sessions in the Xray log")
    await browse(lab, DENIED, pin)
    require(access.read_text().count(udp) > forwarded, "Chromium never attempted denied QUIC")
    require(connections == Http3.connections and DENIED not in h3_requests, "blocked QUIC reached origin")
    require(not any(name.endswith(".abyss.test") for name, _ in system.queries), "system DNS leak")
    require(client.returncode is None and agent.returncode is None, "client or agent exited")
    print("QUIC SNI denied on the same address, no test names on system DNS")


async def main():
    for kind in ["net", "mnt"]:
        require(os.readlink("/proc/self/ns/" + kind) != os.readlink("/proc/1/ns/" + kind), "use unshare -mn")
    require(socket.if_nameindex() == [(1, "lo")], "requires loopback only")
    require(os.geteuid() == 0, "requires a disposable privileged Linux namespace")
    require(
        CHROME.is_file() and CHROME.name == "chrome" and (CHROME.parent / "icudtl.dat").is_file(),
        "set ABYSS_CHROMIUM to the standalone chrome binary",
    )
    output("ip", "link", "set", "lo", "up")
    for var in [
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "ALL_PROXY",
        "http_proxy",
        "https_proxy",
        "all_proxy",
        "ABYSS_JOIN_TOKEN",
    ]:
        os.environ.pop(var, None)
    with tempfile.TemporaryDirectory(prefix="abyss-browser-") as path:
        lab = Path(path)
        lab.chmod(0o711)
        os.umask(0o077)
        # The input can live in a private home not traversable by uid 65534.
        shutil.copytree(CHROME.parent, lab / "chrome")
        resolv = lab / "resolv"
        resolv.write_text("nameserver 127.0.0.54\noptions attempts:1 timeout:1\n")
        resolv.chmod(0o644)
        with bind(resolv, "/etc/resolv.conf"):
            async with AsyncExitStack() as stack:
                await exercise(lab, stack)


if __name__ == "__main__":
    asyncio.run(main())
