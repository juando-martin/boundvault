# SPDX-License-Identifier: GPL-3.0-or-later
"""What must hold when something else goes wrong: no memory left, a slow or damaged neighbour,
a terminal that closes, a drive that does not keep what it is given."""
import errno
import json
import os
import re
import signal
import subprocess
import sys
import time
from unittest import mock

from helpers import DRIVE, SECRET, World
from test_publish import LAUNCHER, SECOND, Published

from boundvault import bundle, drive, files, publishing, sealing, state


class Full:
    """Stands for `os.fdopen` in state.py while there is no memory for another file."""

    def __init__(self, descriptor, *_):
        self.descriptor = descriptor

    def __enter__(self):
        return self

    def __exit__(self, *_):
        os.close(self.descriptor)

    def write(self, _data):
        raise OSError(errno.ENOSPC, "No space left on device")


class NoMemory(World):
    def test_variables_are_withdrawn_without_room(self):
        runtime, key = state.Runtime(str(self.state)), "a" * 16
        with runtime.shared() as shared:
            shared.state["places"]["env:OTHER"] = "b" * 16      # another drive's
            shared.save()
            publishing.Publisher(runtime, "b" * 16)._set_variable("OTHER", "theirs")
        one = publishing.Publisher(runtime, key)
        items = [bundle.Item("env", n, variable=n) for n in ("TOKEN", "SECOND")]
        one.publish({"b": bundle.Bundle(tuple(items), {"TOKEN": SECRET.encode(), "SECOND": SECRET.encode()})})
        with mock.patch.object(state.os, "fdopen", Full):
            self.assertFalse(one.withdraw("unmounted"))         # what is left is only its record
        env = self.top / "runtime/boundvault/env"
        self.assertEqual(env.read_text(), 'OTHER="theirs"\n')
        self.assertFalse((env.parent / "state/new").exists())
        self.assertTrue(publishing.Publisher(runtime, key).withdraw("unmounted"))
        self.assertEqual(env.read_text(), 'OTHER="theirs"\n')


class Neighbours(Published):
    def two(self, slow):
        """Two drives in use; the `withdrawing` program of the drive `slow` waits for a file."""
        mount = self.second("other/file")
        self.hooks("echo arrived-$1 >>$HOOKLOG", f"echo withdrawing-$1 >>$HOOKLOG; [ $1 != {slow} ] || "
                   f"while [ ! -e {self.top}/go ]; do sleep 0.05; done")
        return self.up(), self.up("two", mount)

    def call(self, code):
        """Run Python in the drive's computer, with `serving` and `settings`."""
        done = subprocess.run([sys.executable, "-c", "import sys\n"
                               f"sys.path.insert(0, {str(LAUNCHER.parent.parent / 'src')!r})\n"
                               "from boundvault import config, serving\nsettings = config.folders()\n" + code],
                              env=self.box.env, capture_output=True, text=True, timeout=30)
        self.assertEqual(done.returncode, 0, done.stderr)
        return done

    def test_cleanup_with_one_slow_drive(self):
        slow, other = sorted((DRIVE, SECOND), key=state.drive_key)
        services = dict(zip((DRIVE, SECOND), self.two(slow)))
        done = self.call("print(serving.cleanup(settings, wait=3))")
        self.assertIn("a service does not stop", done.stderr)
        self.assertEqual(done.stdout, "False\n")
        self.box.end(services[other])
        self.assertIn(f"withdrawing-{other}", self.box.hook_log())
        (self.top / "go").touch()
        self.box.end(services[slow])
        self.box.assert_empty()

    def test_cleanup_waits_for_all(self):
        services = self.two("none")
        self.assertIn("nothing is published", self.box.command("cleanup"))
        for service in services:
            self.box.end(service)
        self.box.assert_empty()

    def test_a_look_at_the_lock_is_no_service(self):
        """`status` and others take a drive's lock for a moment."""
        service = self.up()
        service.kill()
        service.wait()
        self.box.set_mounts(one=None)
        key = state.drive_key(DRIVE)
        done = self.call("import fcntl, os, threading\n"
                         f"lock = os.open({str(self.box.vault / 'locks' / key)!r}, os.O_RDWR)\n"
                         "fcntl.flock(lock, fcntl.LOCK_EX)\n"
                         "threading.Timer(0.3, os.close, (lock,)).start()\n"
                         f"print(serving.cleanup_drive(settings, {key!r}))")
        self.assertEqual(done.stdout, "True\n")
        self.box.assert_empty()

    def test_the_record_is_salvaged_while_a_program_runs(self):
        self.script("arrived", "echo arrived-$1 >>$HOOKLOG; "
                    f"while [ ! -e {self.top}/go ]; do sleep 0.05; done")
        service = self.up()
        (self.box.vault / "state/shared.json").write_text("{")
        self.box.command("cleanup", "--drive", state.drive_key(SECOND), status=1)
        self.assertEqual(self.box.files(), [])
        (self.top / "go").touch()
        self.box.wait(lambda: self.box.hook_log().count(f"arrived-{DRIVE}") == 2)
        self.box.wait(lambda: "sync/rclone.conf" in self.box.files())
        self.box.set_mounts(one=None)
        self.assertNotIn("Traceback", self.box.end(service))
        self.box.assert_empty()


class Service(Published):
    def test_waking_up_with_a_broken_configuration(self):
        service, path = self.up(), self.config / "config.toml"
        good = path.read_text()
        path.write_text(good + "\n[hst")
        self.box.disk_sequence("39")
        time.sleep(3)                           # longer than launcher.py's SETTLE
        self.assertIsNone(service.poll())
        self.assertIn("sync/rclone.conf", self.box.files())
        path.write_text(good)
        self.box.set_mounts(one=None)
        self.assertIn("the earlier configuration stays in use", self.box.end(service))
        self.box.assert_empty()

    def test_start_tries_again_what_failed(self):
        """Here there was no SSH agent at first."""
        self.script("systemctl", "echo LANG=C")
        self.box.set_mounts(one=self.mount)
        service = self.box.serve(self.mount, SSH_AUTH_SOCK="")

        def bundles():
            [found] = json.loads(self.box.command("status", "--json"))["drives"] or [{"ready": False}]
            return found["ready"] and [(b["state"], b["problem"]) for b in found["bundles"]]
        self.box.wait(bundles)
        self.assertEqual(bundles()[0][0], "partly")
        self.script("systemctl", f"echo SSH_AUTH_SOCK={self.box.env['SSH_AUTH_SOCK']}")
        # systemd-run starts the second service, which only asks the first one
        self.script("systemd-run", f'exec {sys.executable} {LAUNCHER} serve {self.mount}')
        answer = json.loads(self.box.command("start", "--wait", "--json", str(self.mount)))
        self.assertEqual((answer["result"], [b["state"] for b in answer["bundles"]]), ("ok", ["ok"]))
        self.assertEqual(self.box.keys(), [self.public_blob])
        self.assertEqual(self.box.hook_log(), [f"arrived-{DRIVE}"])
        self.box.set_mounts(one=None)
        self.box.end(service)                   # with status 0: in the end nothing failed
        self.box.assert_empty()

    def test_the_terminal_is_closed(self):
        # Under `nohup` the service would ignore it, as it is to. A signal that is handled here,
        # not ignored, has its default in the programs started from here.
        self.addCleanup(signal.signal, signal.SIGHUP, signal.signal(signal.SIGHUP, lambda *_: None))
        service = self.up()
        service.send_signal(signal.SIGHUP)
        self.box.end(service)
        self.assertEqual(self.box.hook_log()[-1], f"withdrawing-{DRIVE}")
        self.box.assert_empty()

    def test_nobody_reads_the_messages(self):
        """The service waits for the next login all the same."""
        session = self.top / "session"
        session.write_text("tty")
        self.box.env["BV_SESSION"] = str(session)
        service = self.up()
        service.stderr.close()
        service.stderr = None
        for text in ("", "tty"):
            new = self.top / "session.new"
            new.write_text(text)
            new.replace(session)
            self.box.wait(lambda: bool(text) == ("sync/rclone.conf" in self.box.files()))
        self.assertIsNone(service.poll())
        self.box.set_mounts(one=None)
        self.assertEqual(service.wait(20), 0)
        self.box.assert_empty()


class Writing(World):
    def setUp(self):
        super().setUp()
        self.seal()
        self.before = self.contents()

    def contents(self):
        return {p.name: p.read_bytes() for p in self.folder.iterdir()}

    def test_no_room_on_the_drive(self):
        """Each try would leave less room for the next."""
        real = sealing._create

        def create(folder, name, data):
            if name != drive.HEADER_NEW:
                return real(folder, name, data)
            with mock.patch.object(sealing.os, "fsync", side_effect=OSError(errno.ENOSPC, "No space left")):
                return real(folder, name, data)
        with mock.patch.object(sealing, "_create", create):
            for _ in range(2):
                self.refused("seal", "No space left")
                self.assertEqual(self.contents(), self.before)
        self.inspect_ok()
        self.seal()

    def test_a_file_that_was_there_is_not_deleted(self):
        with mock.patch.object(sealing, "_names_in_use", return_value=set()), \
                mock.patch.object(sealing.header, "file_for", return_value=self.bundle_file().name):
            self.refused("seal", "File exists")
        self.assertEqual(self.contents(), self.before)

    def test_a_drive_that_does_not_keep_what_it_is_given(self):
        """Seen before the old seal is given up."""
        asked = []

        def forget(descriptor):                 # and only now the drive itself is read
            asked.append(descriptor)
            path = os.readlink(f"/proc/self/fd/{descriptor}")
            with open(path, "r+b") as file:
                file.seek(100)
                file.write(b"rubbish")
        with mock.patch.object(files, "forget", forget):
            self.refused("seal", "does not give back what was written")
        self.assertTrue(asked)
        self.assertEqual(self.contents(), self.before)
        self.inspect_ok()


class Disk(Published):
    def test_nothing_is_published_on_a_disk(self):
        self.box.env["BV_MEMORY"] = "ramfs"
        self.box.set_mounts(one=self.mount)
        self.assertIn("is not in memory", self.box.end(self.box.serve(self.mount), status=1))
        self.assertEqual((self.box.files(), self.box.hook_log()), ([], []))
        self.box.command("start", str(self.mount), status=1)
        self.assertFalse((self.top / "not-the-real-one").exists() and "systemd-run" in
                         (self.top / "not-the-real-one").read_text())

    def test_file_systems(self):
        self.assertEqual(state.file_system("/proc"), "proc")
        self.assertEqual(state.file_system("/nonexistent"), "unknown")

    def test_the_record_of_ssh_keys_is_private(self):
        self.box.set_mounts(one=self.mount)
        service = self.up()
        self.assertEqual((self.box.top / "state/boundvault/keys.json").stat().st_mode & 0o777, 0o600)
        self.box.set_mounts(one=None)
        self.box.end(service)


class Messages(World):
    def test_a_secret_key_is_not_quoted(self):
        secret = next(line for line in (self.top / "host.key").read_text().splitlines()
                      if line.startswith("AGE-SECRET-KEY-"))
        path = self.config / "config.toml"
        for value in (secret, secret.lower(), "x" + secret[15:]):
            self.write(path, path.read_text().replace(self.recipient, value))
            status, out = self.run_cli("inspect", self.mount)
            self.assertEqual(status, 1)
            self.assertIn("age1...", out)
            for start in range(15, 60, 5):
                self.assertNotIn(secret[start:start + 12].lower(), out.lower())
            self.write(path, path.read_text().replace(value, self.recipient))

    def test_secret_in_the_wrong_place_is_not_quoted(self):
        path = self.config / "config.toml"
        text = path.read_text()
        for wrong in (re.sub("(?m)^identity = .*", f'identity = ["{SECRET}"]', text),
                      re.sub('(?m)^type = "file"', f'type = "{SECRET}"', text),
                      text + f'[locked."{SECRET}!"]\nkey = "x"\n',
                      text + f'[actions."{SECRET}!"]\narrived = ["/x"]\n'):
            with self.subTest(wrong[-60:]):
                self.assertNotEqual(wrong, text)
                path.write_text(wrong)
                for command in ("inspect", "seal", "status"):
                    self.assertNotIn(SECRET, self.run_cli(command, *([] if command == "status" else [self.mount]))[1])

    def test_secret_as_a_name_in_the_source_folder(self):
        secret = "hunter2secret"
        for text in (f'recipients = ["{self.recipient}"]\nbundles = ["{secret}!"]\n',
                     f'recipients = ["{self.recipient}"]\nbundles = []\n{secret} = "x"\n'):
            with self.subTest(text):
                self.write(self.root / "hosts/laptop.toml", text)
                out = self.run_cli("seal", self.mount)[1]
                self.assertIn("laptop.toml", out)
                self.assertNotIn(secret, out)

    def test_a_number_that_is_too_long(self):
        self.seal()
        self.resign(self.header_text().replace("sequence = 1", "sequence = 1" + "0" * 5000))
        self.refused("inspect", "is not valid TOML")
