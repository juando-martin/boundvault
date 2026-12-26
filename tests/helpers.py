# SPDX-License-Identifier: GPL-3.0-or-later
"""A throwaway world: keys, source folder, plain folders as drives, a fake lsblk."""
import contextlib
import io
import json
import os
import pathlib
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent / "src"))

from boundvault import cli, drive, state  # noqa: E402

# No test may reach the real session: neither its bus, agent, windows and runtime
# folder, nor the programs that talk to it, which are stand-ins (World.setUp).
SESSION_PROGRAMS = ("busctl", "loginctl", "notify-send", "secret-tool", "ssh-askpass", "systemctl",
                    "systemd-run", "udevmon")
NOWHERE = "/nonexistent/boundvault-tests"
# The real one, only to put the worlds in memory; run.py hands it on to its processes.
_RUNTIME = os.environ.setdefault("BV_WORLDS", os.environ.get("XDG_RUNTIME_DIR", ""))
# Where the worlds cannot be in memory, their file system counts as such (launcher.py too).
os.environ.setdefault("BV_MEMORY", " ".join([*state.MEMORY, *(
    [] if _RUNTIME and os.access(_RUNTIME, os.W_OK) else [state.file_system(tempfile.gettempdir())])]))
state.MEMORY = tuple(os.environ["BV_MEMORY"].split())
for _name in ("SSH_AUTH_SOCK", "SSH_ASKPASS", "SSH_ASKPASS_REQUIRE", "DISPLAY", "WAYLAND_DISPLAY",
              "XAUTHORITY", "NOTIFY_SOCKET"):
    os.environ.pop(_name, None)
os.environ.update(DBUS_SESSION_BUS_ADDRESS=f"unix:path={NOWHERE}/bus",
                  DBUS_SYSTEM_BUS_ADDRESS=f"unix:path={NOWHERE}/system-bus",
                  XDG_RUNTIME_DIR=f"{NOWHERE}/run")

SECRET = "s3cret-TOKEN-0xDEADBEEF"
DRIVE = drive.Identity("SER123", "AB12-CD34")


def fields(data):
    """Every key anywhere in a JSON value."""
    if isinstance(data, dict):
        return set(data).union(*map(fields, data.values()))
    return set().union(*map(fields, data)) if isinstance(data, list) else set()


def documented(output):
    """The JSON that a command printed. Every field of it must be in the manual."""
    data = json.loads(output)
    page = pathlib.Path(__file__).resolve().parent.parent / "docs" / "commands.rst"
    missing = fields(data) - set(re.findall(r"``([a-z_]+)``", page.read_text()))
    assert not missing, f"not in docs/commands.rst: {missing}"
    return data


def sh(*argv, data=None):
    return subprocess.run(argv, input=data, check=True, capture_output=True).stdout


class World(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix="bvtest.", dir=_RUNTIME if _RUNTIME and
                                           os.access(_RUNTIME, os.W_OK) else None)
        self.addCleanup(temp.cleanup)
        self.top = pathlib.Path(temp.name)
        self.mount = self.top / "drive"
        self.mount.mkdir()
        self.root = self.top / "source"
        self.log = self.top / "argv.log"
        self.bin = self.top / "bin"
        self.bin.mkdir()
        for name in SESSION_PROGRAMS:           # a test that needs one puts its own
            self.script(name, f'echo "$0 $*" >>{self.top}/not-the-real-one; exit 1')
        self.script("lsblk", f"cat {self.top}/lsblk.json")
        for name in ("age", "ssh-keygen"):      # record every argument and variable
            real = shutil.which(name)
            self.script(name, f'printf "%s\\n" "$0 $*" >>{self.log}; env >>{self.log}\n'
                              f'exec {real} "$@"')
        home = self.top / "home"
        runtime = self.top / "runtime"
        runtime.mkdir(mode=0o700)
        environment = {"PATH": f"{self.bin}:{os.environ['PATH']}", "HOME": str(home),
                       "XDG_RUNTIME_DIR": str(runtime),
                       "XDG_CONFIG_HOME": str(home / "config"),
                       "XDG_STATE_HOME": str(home / "state")}
        saved = dict(os.environ)
        self.addCleanup(lambda: (os.environ.clear(), os.environ.update(saved)))
        os.environ.update(environment)
        self.config = home / "config" / "boundvault"
        self.config.mkdir(parents=True)
        self.state = home / "state" / "boundvault"
        self.set_drives((self.mount, DRIVE))

        self.key = self.ssh_key("signing")
        self.recipient = self.age_key("host")
        self.trust(self.key)
        self.write(self.config / "config.toml", f"""
[host]
recipients = ["{self.recipient}"]
identity = ["file"]
wait = 0
[source.file]
type = "file"
path = "{self.top}/host.key"
[seal]
source = "{self.root}"
key = "{self.key}"
""")
        for folder in ("hosts", "drives", "bundles/cloud"):
            (self.root / folder).mkdir(parents=True)
        self.root.chmod(0o700)
        self.host("laptop", ["cloud"])
        self.drive(["cloud"])
        self.payload = f"[remote]\ntoken = {SECRET}\n".encode()
        self.bundle("cloud", """
[[item]]
type = "file"
source = "rclone.conf"
dest = "rclone.conf"
env = "RCLONE_CONFIG"
""", {"rclone.conf": self.payload})

    # -- building ------------------------------------------------------------
    def script(self, name, body):
        new = self.top / f"{name}.script"       # the old one may be running now
        new.write_text(f"#!/bin/sh\n{body}\n")
        new.chmod(0o755)
        new.replace(self.bin / name)

    def write(self, path, data):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data.encode() if isinstance(data, str) else data)
        path.chmod(0o600)

    def set_drives(self, *drives):
        """lsblk's answer: the serial on the disk, the rest on its partition."""
        self.write(self.top / "lsblk.json", json.dumps({"blockdevices": [
            {"serial": i.serial or None, "uuid": None, "mountpoints": [None], "children": [
                {"serial": None, "uuid": i.fs_uuid, "label": "KEYS", "mountpoints": [os.path.realpath(m)],
                 "hotplug": True}]}
            for m, i in drives]}))

    def ssh_key(self, name, passphrase=""):
        path = self.top / name
        sh("ssh-keygen", "-q", "-t", "ed25519", "-N", passphrase, "-C", "test", "-f", str(path))
        return path

    def age_key(self, name):
        path = self.top / f"{name}.key"
        sh("age-keygen", "-o", str(path))
        path.chmod(0o600)
        return sh("age-keygen", "-y", str(path)).decode().strip()

    def trust(self, *keys, names="owner"):
        self.write(self.config / "allowed_signers", "".join(
            f'{names} namespaces="boundvault" {" ".join(self.public(k))}\n' for k in keys))

    @staticmethod
    def public(key):
        return pathlib.Path(f"{key}.pub").read_text().split()[:2]

    def host(self, name, bundles, recipients=None):
        self.write(self.root / "hosts" / f"{name}.toml",
                   f"recipients = {json.dumps(recipients or [self.recipient])}\n"
                   f"bundles = {json.dumps(bundles)}\n")

    def drive(self, bundles, name="daily", identity=DRIVE, actions=()):
        self.write(self.root / "drives" / f"{name}.toml",
                   f"bundles = {json.dumps(bundles)}\nactions = {json.dumps(list(actions))}\n"
                   f"[drive]\n"
                   f"serial = \"{identity.serial}\"\nfs_uuid = \"{identity.fs_uuid}\"\n")

    def bundle(self, name, manifest, payloads):
        folder = self.root / "bundles" / name
        shutil.rmtree(folder, ignore_errors=True)
        self.write(folder / "bundle.toml", manifest)
        for file, data in payloads.items():
            self.write(folder / file, data)

    # -- running -------------------------------------------------------------
    def run_cli(self, *argv):
        """(exit status, stdout + stderr) of the command."""
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            status = cli.main([str(a) for a in argv])
        self.assertNotIn(SECRET, out.getvalue())
        return status, out.getvalue()

    def seal(self, *argv):
        status, out = self.run_cli("seal", *argv, self.mount)
        self.assertEqual(status, 0, out)
        return out

    def inspect_ok(self):
        status, out = self.run_cli("inspect", self.mount)
        self.assertEqual(status, 0, out)
        return out

    def refused(self, command, text, *argv):
        status, out = self.run_cli(command, *argv, self.mount)
        self.assertIn(status, (1, 3, 4, 6, 7, 8, 9), out)
        self.assertIn(text, out)
        return out

    # -- the drive -----------------------------------------------------------
    @property
    def folder(self):
        return self.mount / "boundvault"

    @property
    def header(self):
        return self.folder / "header"

    def bundle_file(self, name="cloud"):
        [path] = self.folder.glob(f"{name}-????????.age")
        return path

    def resign(self, text, key=None, namespace="boundvault"):
        """Replace the header by `text`, properly signed."""
        text = text if isinstance(text, bytes) else text.encode()
        signature = sh("ssh-keygen", "-q", "-Y", "sign", "-n", namespace, "-f",
                       str(key or self.key), data=text)
        self.header.write_bytes(text + signature)

    def header_text(self):
        return self.header.read_bytes().split(b"-----BEGIN")[0].decode()

    @staticmethod
    def is_private(path):
        return not path.stat().st_mode & (stat.S_IRWXG | stat.S_IRWXO)
