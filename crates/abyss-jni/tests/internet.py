"""Expose the isolated abyssd exit fixture to one Android emulator on Linux.

Run via app/android/test-vpn.sh in a private user namespace. The only
sockets in the original network namespace listen on the host loopback.
"""

import asyncio
import os
from pathlib import Path
import signal
import socket
import subprocess
import sys


EXITS = (("5.5.5.1", "one.exit.test", 18682), ("5.5.5.2", "5.5.5.2", 18683))
ORIGINS = ("93.184.216.34", "2606:2800:220:1::1", "192.168.1.1")
RESOLVERS = ("1.1.1.1", "9.9.9.9", "2606:4700:4700::1111")
CONTROL = {"panel": 18686, "subscription": 18687}


def listen(port):
    server = socket.create_server(("127.0.0.1", port))
    server.setblocking(False)
    return server


def isolate():
    os.unshare(os.CLONE_NEWNET)
    subprocess.run(["ip", "link", "set", "lo", "up"], check=True)
    for host in (*ORIGINS, *RESOLVERS, *(ip for ip, _, _ in EXITS)):
        address = host + ("/128" if ":" in host else "/32")
        options = ["nodad"] if ":" in host else []
        subprocess.run(["ip", "addr", "add", address, "dev", "lo", *options], check=True)


async def copy(reader, writer):
    try:
        while chunk := await reader.read(32 * 1024):
            writer.write(chunk)
            await writer.drain()
    except OSError:
        pass
    finally:
        writer.close()


async def forward(reader, writer, host):
    try:
        remote, out = await asyncio.open_connection(host, 443)
        await asyncio.gather(copy(reader, out), copy(remote, writer))
    except OSError:
        writer.close()


async def tls_attempt(reader, writer, marker):
    # Only the underlying network can reach this loopback listener. Observe
    # the TLS record type, then close without accepting any credentials.
    try:
        if await asyncio.wait_for(reader.readexactly(2), 5) == b"\x16\x03":
            marker.touch()
    except (OSError, EOFError, TimeoutError):
        pass
    finally:
        writer.close()


async def serve(root, binary, sockets, control):
    process = await asyncio.create_subprocess_exec(
        binary, "--ignored", "--exact", "role_internet",
        env={**os.environ, "ABYSS_EXIT_INTERNET": str(root)},
    )
    try:
        links = root / "links"
        for _ in range(200):
            if process.returncode is not None:
                raise RuntimeError("Exit fixture stopped during startup")
            if links.exists() and links.read_text().count("vless://") == len(EXITS):
                break
            await asyncio.sleep(0.1)
        else:
            raise TimeoutError("Exit fixture did not start")

        # The emulator reaches host loopback as 10.0.2.2. Keep both exits
        # on a real underlying network, including during VPN establishment.
        text = links.read_text()
        servers = []
        for sock, (ip, host, port) in zip(sockets, EXITS, strict=True):
            if text.count(f"@{host}:443") != 1:
                raise RuntimeError("Unexpected test exit")
            text = text.replace(f"@{host}:443", f"@10.0.2.2:{port}")
            servers.append(await asyncio.start_server(
                lambda r, w, addr=ip: forward(r, w, addr), sock=sock,
            ))
        for name, sock in control.items():
            servers.append(await asyncio.start_server(
                lambda r, w, path=root / name: tls_attempt(r, w, path), sock=sock,
            ))
        (root / "exits.tmp").write_text(text)
        (root / "exits.tmp").rename(root / "exits")
        await process.wait()
        raise RuntimeError("Exit fixture stopped")
    finally:
        if process.returncode is None:
            process.terminate()
            await process.wait()


async def main():
    task = asyncio.current_task()
    asyncio.get_running_loop().add_signal_handler(signal.SIGTERM, task.cancel)
    try:
        await serve(Path(sys.argv[1]), sys.argv[2], listeners, controls)
    except asyncio.CancelledError:
        pass


if __name__ == "__main__":
    os.umask(0o077)
    listeners = [listen(port) for _, _, port in EXITS]
    controls = {name: listen(port) for name, port in CONTROL.items()}
    isolate()
    asyncio.run(main())
