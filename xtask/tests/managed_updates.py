"""Offline systemd/updater contract. No machine, root, release or network required."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import MagicMock, patch
from uuid import uuid4

SOURCE = Path(__file__).resolve().parents[2] / "deploy" / "managed-updates.py"
spec = importlib.util.spec_from_file_location("updates", SOURCE)
updater = importlib.util.module_from_spec(spec)
spec.loader.exec_module(updater)
unit_of = updater.unit_of


class ManagedUpdates(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        home = Path(temp.name)
        self.agent = home / "abyssd"
        self.agent.write_bytes(b"0.9.9")
        self.machine = str(uuid4())
        self.panel = "https://panel.example.test"
        self.credentials = home / "credentials.json"
        self.identity = dict(url=self.panel, machine_id=self.machine,
                             bearer="abyss-mk1-" + self.machine + "-" + "a" * 43)
        self.credentials.write_text(json.dumps(self.identity))
        self.offer = dict(id=str(uuid4()), version="0.10.0")
        self.calls = []
        self.requests = []
        self.confirm = self.offer
        self.payload = b"0.10.0"
        self.sha = hashlib.sha256(self.payload).hexdigest()
        self.services = []
        self.unit = home / "abyssd.service"
        self.unit.write_text("old unit")
        self.reloads = 0
        # The process after every check. The last one stays.
        self.processes = ["7"]
        self.mock(updater, "AGENT", self.agent)
        self.mock(updater, "UNIT", self.unit)
        self.mock(updater, "STATE", home)
        self.mock(updater, "BINDING", home / "binding")
        self.mock(updater, "LOCK", home / "lock")
        self.mock(updater.platform, "machine", lambda: "x86_64")
        self.mock(updater.pwd, "getpwnam", lambda _: MagicMock(pw_uid=os.getuid()))
        self.mock(updater.time, "sleep", lambda _: None)
        self.mock(updater, "service", self.service)
        self.mock(updater, "systemctl", self.systemctl)
        self.mock(updater, "process", self.process)
        self.mock(updater, "unit_of", lambda binary: "unit of " + binary.read_text())
        self.mock(updater, "version_of", lambda binary: binary.read_text())
        self.mock(updater, "download", self.download)
        self.mock(updater.http.client, "HTTPSConnection", self.connect)
        self.mock(updater.subprocess, "run", MagicMock(side_effect=AssertionError))

    def mock(self, module, name, value):
        p = patch.object(module, name, value)
        self.addCleanup(p.stop)
        p.start()

    def service(self, action):
        self.services.append(action)
        return action != "is-failed"

    def systemctl(self, *args):
        self.assertEqual(args, ("daemon-reload",))
        self.reloads += 1
        return True

    def process(self):
        return self.processes.pop(0) if len(self.processes) > 1 else self.processes[0]

    def connect(self, host, port, timeout):
        self.assertEqual((host, port), ("panel.example.test", None))
        conn = MagicMock()
        response = conn.getresponse.return_value.__enter__.return_value

        def request(method, path, body, headers):
            self.assertEqual((method, path), ("POST", "/api/node/v1/upgrade"))
            self.assertEqual(headers["Authorization"], "Bearer " + self.identity["bearer"])
            data = json.loads(body)
            self.calls.append(data)
            result = {"check": self.offer, "apply": self.confirm}.get(data["action"])
            response.status = 200 if result else 204
            response.read.return_value = json.dumps(result).encode()

        conn.request.side_effect = request
        return conn

    def download(self, url, output, limit):
        self.requests.append(url)
        content = (self.sha + "  abyssd-linux-amd64\n").encode() if output.name == "SHA256SUMS" else self.payload
        output.write_bytes(content)
        return hashlib.sha256(content).hexdigest()

    def run_check(self):
        updater.update(self.panel, self.machine)

    def test_enable_and_apply_only_the_explicit_release(self):
        updater.main(["--enable", self.panel])
        self.assertEqual(self.calls, [{"action": "probe", "version": "0.9.9"}])
        self.assertEqual(json.loads(updater.BINDING.read_bytes()), {"machine": self.machine, "panel": self.panel})
        self.assertEqual(self.agent.read_bytes(), b"0.9.9")
        updater.main([])
        self.assertEqual([x["action"] for x in self.calls], ["probe", "check", "apply"])
        self.assertEqual(self.calls[-1]["id"], self.offer["id"])
        self.assertEqual(self.requests, [updater.RELEASES + "/v0.10.0/" + name
                                         for name in ("SHA256SUMS", "abyssd-linux-amd64")])
        self.assertEqual(self.agent.read_bytes(), self.payload)
        self.assertEqual(self.services.count("try-restart"), 1)
        self.assertEqual(self.unit.read_text(), "unit of 0.10.0")
        self.assertEqual(self.unit.stat().st_mode & 0o777, 0o644)
        self.assertEqual(self.reloads, 1)

    def test_no_downgrade_and_no_arbitrary_release_path(self):
        for version in ("0.9.9", "0.9.8", "0.9.0", "0.10.0-rc", "0.11.0/../../oops", "0.11.0\n"):
            self.offer["version"] = version
            with self.assertRaises(updater.Refused):
                self.run_check()
        self.assertFalse(self.requests)

    def test_bad_checksum_or_version_leaves_the_previous_file(self):
        self.payload = b"0.9.8"
        for sha in [self.sha, hashlib.sha256(self.payload).hexdigest()]:
            self.sha = sha
            with self.assertRaises(updater.Refused):
                self.run_check()
            self.assertEqual(self.calls[-1]["error"], "verification")
            self.assertEqual(self.agent.read_bytes(), b"0.9.9")
            self.assertNotIn("try-restart", self.services)

    def test_cancelled_or_different_confirmation_never_installs(self):
        for offer in [None, dict(self.offer, id=str(uuid4())), dict(self.offer, version="1.0.0")]:
            self.confirm = offer
            self.run_check()
            self.assertEqual(self.agent.read_bytes(), b"0.9.9")
        self.assertNotIn("try-restart", self.services)

    def test_no_credentials_to_a_different_host_or_from_a_personal_device(self):
        for data in [dict(self.identity, device_id=self.machine), dict(self.identity, url="https://other.invalid"),
                     dict(self.identity, machine_id=str(uuid4())), dict(self.identity, bearer="wrong")]:
            self.credentials.write_text(json.dumps(data))
            with self.assertRaises(updater.Refused):
                self.run_check()
        self.credentials.unlink()
        self.credentials.symlink_to(self.agent)
        with self.assertRaises(OSError):
            self.run_check()
        self.assertFalse(self.calls)

    def test_changed_credentials_while_downloading_cancel_the_installation(self):
        def changed(url, output, limit):
            self.credentials.write_text(json.dumps(dict(self.identity, url="https://other.invalid")))
            return self.download(url, output, limit)
        self.mock(updater, "download", changed)
        with self.assertRaises(updater.Refused):
            self.run_check()
        self.assertEqual(self.agent.read_bytes(), b"0.9.9")
        self.assertEqual([x["action"] for x in self.calls], ["check", "failed"])

    def test_stopped_service_and_no_order(self):
        self.offer = None
        self.run_check()
        self.assertEqual(len(self.calls), 1)
        self.mock(updater, "service", lambda _: False)
        self.run_check()
        self.assertEqual(len(self.calls), 1)
        self.assertFalse(self.requests)

    def restored(self):
        with self.assertRaises(updater.Refused):
            self.run_check()
        self.assertEqual(self.agent.read_bytes(), b"0.9.9")
        self.assertEqual(self.unit.read_text(), "old unit")
        self.assertEqual(self.reloads, 2)
        self.assertEqual(self.calls[-1]["error"], "restart")

    def test_failed_restart_restores_working_binary_and_unit(self):
        starts = []

        def service(action):
            starts.append(action)
            return action != "try-restart"

        self.mock(updater, "service", service)
        self.restored()
        self.assertEqual(starts[-1], "start")

    def test_a_release_that_dies_after_a_while_is_taken_back(self):
        # systemd has started it again, or is about to.
        for later in ("8", None):
            self.processes = ["7"] * 12 + [later]
            self.services.clear()
            self.reloads = 0
            self.restored()
            self.assertEqual(self.services[-2:], ["is-failed", "try-restart"])
            self.agent.write_bytes(b"0.9.9")

    def test_the_end_of_the_helper_itself_takes_the_release_back(self):
        self.mock(updater.time, "sleep", lambda _: updater.stopped())
        self.restored()

    def test_an_unchanged_unit_needs_no_reload(self):
        self.unit.write_text("unit of 0.10.0")
        self.run_check()
        self.assertEqual(self.agent.read_bytes(), self.payload)
        self.assertEqual(self.reloads, 0)

    def test_a_release_without_a_usable_unit_changes_nothing(self):
        for text in ("", "[Unit]\nExecStart=/tmp/other\n"):
            with self.assertRaises(updater.Refused):
                with patch.object(updater.subprocess, "check_output", return_value=text.encode()):
                    unit_of(self.agent)

        def refused(_):
            raise updater.Refused()
        self.mock(updater, "unit_of", refused)
        with self.assertRaises(updater.Refused):
            self.run_check()
        self.assertEqual(self.calls[-1]["error"], "verification")
        self.assertEqual(self.agent.read_bytes(), b"0.9.9")
        self.assertFalse(self.reloads)


if __name__ == "__main__":
    unittest.main()
