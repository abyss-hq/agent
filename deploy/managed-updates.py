"""One check for an explicitly selected release. Run by the managed Linux timer."""
import contextlib
import fcntl
import hashlib
import http.client
import json
import os
from pathlib import Path
import platform
import pwd
import re
import signal
import stat
import subprocess
import sys
import tempfile
import time
from urllib.parse import urlsplit
from uuid import UUID

AGENT = Path("/usr/local/bin/abyssd")
UNIT = Path("/etc/systemd/system/abyssd.service")
STATE = Path("/var/lib/abyssd")
BINDING = Path("/etc/abyssd-updates.json")
LOCK = Path("/run/abyssd-install.lock")
RELEASES = "https://github.com/abyss-hq/agent/releases/download"
ASSET_HOSTS = {"release-assets.githubusercontent.com", "objects.githubusercontent.com"}
PART = r"(?:0|[1-9][0-9]{0,8})"
VERSION = re.compile(rf"{PART}\.{PART}\.{PART}")
# A new agent has to run for a minute in one process before the old one goes.
CHECKS, INTERVAL = 20, 3


class Refused(Exception):
    """No response bodies, headers, URLs or credentials in the journal."""


def require(condition):
    if not condition:
        raise Refused()


def number(version):
    require(isinstance(version, str) and VERSION.fullmatch(version))
    return tuple(map(int, version.split(".")))


def version_of(binary):
    mode = binary.lstat()
    require(stat.S_ISREG(mode.st_mode) and mode.st_uid == 0 and not mode.st_mode & 0o022)
    out = subprocess.check_output([binary, "--version"], stderr=subprocess.DEVNULL, timeout=10)
    name, version = out.decode("ascii").split()
    require(name == "abyssd")
    number(version)
    return version


def https(url):
    address = urlsplit(url)
    require(address.scheme == "https" and address.hostname and address.username is None
            and not address.fragment and not any(c.isspace() for c in url))
    return address


@contextlib.contextmanager
def credentials(panel, machine=None, lock=False):
    """The service user can replace this file. Never follow links or take the server URL from it."""
    uid = pwd.getpwnam("abyssd").pw_uid
    directory = os.open(STATE, os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        require(os.fstat(directory).st_uid == uid)
        if lock:
            # Shares the join command's StateDir lock, only for the local commit.
            fcntl.flock(directory, fcntl.LOCK_EX | fcntl.LOCK_NB)
        fd = os.open("credentials.json", os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
        with os.fdopen(fd, "rb") as source:
            meta = os.fstat(fd)
            require(stat.S_ISREG(meta.st_mode) and meta.st_uid == uid and meta.st_size <= 16384)
            data = json.loads(source.read(16385))
        require("device_id" not in data and data["url"].rstrip("/") == panel)
        identity, bearer = data["machine_id"], data["bearer"]
        require(str(UUID(identity)) == identity and machine in (None, identity))
        require(re.fullmatch("abyss-mk1-" + identity + r"-[a-zA-Z0-9_-]{43}", bearer))
        yield identity, bearer
    finally:
        os.close(directory)


def ask(panel, bearer, action, version, **fields):
    address = https(panel)
    require(not address.query and "\\" not in panel)
    body = json.dumps(dict(action=action, version=version, **fields))
    # No redirects or proxies. The bearer goes only to the panel pinned at setup.
    with contextlib.closing(http.client.HTTPSConnection(address.hostname, address.port, timeout=15)) as conn:
        conn.request("POST", address.path + "/api/node/v1/upgrade", body,
                     {"Authorization": "Bearer " + bearer, "Content-Type": "application/json"})
        with conn.getresponse() as response:
            if response.status == 204:
                return None
            require(response.status == 200 and action in ("check", "apply"))
            offer = json.loads(response.read(4096))
            require(set(offer) == {"id", "version"} and str(UUID(offer["id"])) == offer["id"])
            require(number(offer["version"]) > number(version))
            return offer


def enable(panel):
    panel = panel.rstrip("/")
    https(panel)
    with credentials(panel) as (machine, bearer):
        ask(panel, bearer, "probe", version_of(AGENT))
    # Keep only the administrator-approved destination and identity in a root-owned file.
    with tempfile.TemporaryDirectory(dir=BINDING.parent) as temp:
        config = Path(temp) / "binding"
        config.write_text(json.dumps({"panel": panel, "machine": machine}), encoding="ascii")
        os.replace(config, BINDING)


def download(url, output, limit):
    for attempt in range(3):
        address = https(url)
        require(address.netloc in (ASSET_HOSTS if attempt else {"github.com"}))
        with contextlib.closing(http.client.HTTPSConnection(address.hostname, timeout=30)) as conn:
            path = address.path + ("?" + address.query if address.query else "")
            conn.request("GET", path, headers={"User-Agent": "abyssd-updates"})
            with conn.getresponse() as response:
                if response.status in (301, 302, 303, 307, 308):
                    url = response.getheader("Location")
                    continue
                require(response.status == 200)
                digest = hashlib.sha256()
                with output.open("xb") as target:
                    while chunk := response.read(65536):
                        limit -= len(chunk)
                        require(limit >= 0)
                        digest.update(chunk)
                        target.write(chunk)
                    target.flush()
                    os.fsync(target.fileno())
                return digest.hexdigest()
    raise Refused()


def candidate(directory, version):
    number(version)
    arch = {"x86_64": "amd64", "aarch64": "arm64", "arm64": "arm64", "amd64": "amd64"}[platform.machine()]
    name = "abyssd-linux-" + arch
    base = RELEASES + "/v" + version + "/"
    sums, binary = directory / "SHA256SUMS", directory / "abyssd"
    download(base + "SHA256SUMS", sums, 65536)
    actual = download(base + name, binary, 128 << 20)
    lines = sums.read_text(encoding="ascii").splitlines()
    expected = [line[:64] for line in lines if re.fullmatch(r"[a-f0-9]{64} [ *]" + name, line)]
    require(expected == [actual])
    binary.chmod(0o755)
    require(version_of(binary) == version)
    return binary


def unit_of(binary):
    """A release may need other permissions than the one before, so it brings its unit along."""
    text = subprocess.check_output([binary, "unit"], stderr=subprocess.DEVNULL, timeout=10).decode("ascii")
    require(text.startswith("[Unit]\n") and f"\nExecStart={AGENT}\n" in text and len(text) <= 16384)
    return text


def systemctl(*args):
    return subprocess.run(["/usr/bin/systemctl", *args], timeout=35,
                          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode == 0


def service(action):
    return systemctl(action, "abyssd.service")


def process():
    """The running process. None while the service is stopped or waits for its next start."""
    shown = subprocess.check_output(["/usr/bin/systemctl", "show", "--property=ActiveState,MainPID", "abyssd.service"],
                                    stderr=subprocess.DEVNULL, timeout=10).decode("ascii")
    state = dict(line.split("=", 1) for line in shown.splitlines())
    return state["MainPID"] if state["ActiveState"] == "active" and state["MainPID"] != "0" else None


def lasts():
    """systemd starts a broken agent again and again, and it is active for a moment each time."""
    first = process()
    for _ in range(CHECKS):
        if first is None or process() != first:
            return False
        time.sleep(INTERVAL)
    return process() == first


def install_unit(text):
    fresh = UNIT.with_name("." + UNIT.name + ".new")
    try:
        fresh.write_text(text, encoding="ascii")
        fresh.chmod(0o644)
        os.replace(fresh, UNIT)
    finally:
        fresh.unlink(missing_ok=True)
    require(systemctl("daemon-reload"))


def restore(previous, unit):
    os.replace(previous, AGENT)
    try:
        if UNIT.read_text(encoding="ascii") != unit:
            install_unit(unit)
    finally:
        # An administrator may have stopped the service meanwhile. Leave it stopped then.
        service("start" if service("is-failed") else "try-restart")


def update(panel, machine):
    with credentials(panel, machine) as (_, bearer):
        current = version_of(AGENT)
    if not service("is-active"):
        return
    offer = ask(panel, bearer, "check", current)
    if not offer:
        return
    reason = "download"
    try:
        with tempfile.TemporaryDirectory(dir=AGENT.parent) as temp:
            directory = Path(temp)
            try:
                replacement = candidate(directory, offer["version"])
                unit = unit_of(replacement)
            except (Refused, ValueError, subprocess.SubprocessError):
                reason = "verification"
                raise
            reason = "interrupted"
            previous = directory / "previous"
            require(service("is-active"))
            with credentials(panel, machine) as (_, latest):
                require(latest == bearer and version_of(AGENT) == current)
                os.link(AGENT, previous)
            if ask(panel, bearer, "apply", current, id=offer["id"]) != offer:
                return
            # A local install or join may have happened during either network round trip.
            with credentials(panel, machine, lock=True) as (_, latest):
                require(latest == bearer and version_of(AGENT) == current and previous.samefile(AGENT))
                require(number(offer["version"]) > number(current))
                before = UNIT.read_text(encoding="ascii")
                os.replace(replacement, AGENT)
            reason = "restart"
            try:
                if unit != before:
                    install_unit(unit)
                require(service("try-restart") and lasts())
            except Exception:
                # A release that does not run must leave the working installation in place.
                restore(previous, before)
                raise
    except Exception:
        ask(panel, bearer, "failed", current, id=offer["id"], error=reason)
        raise


def stopped(*_):
    """Put the old agent back also when systemd ends this helper."""
    raise Refused()


def main(args):
    signal.signal(signal.SIGTERM, stopped)
    if len(args) == 2 and args[0] == "--enable":
        enable(args[1])
    else:
        require(not args)
        with LOCK.open("a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            binding = json.loads(BINDING.read_bytes())
            update(binding["panel"], binding["machine"])


if __name__ == "__main__":
    try:
        main(sys.argv[1:])
    except Exception:
        sys.exit("Managed agent update refused or unavailable.")
