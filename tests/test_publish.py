# SPDX-License-Identifier: GPL-3.0-or-later
"""Publishing and withdrawing, with real processes and a real ssh-agent."""
import concurrent.futures
import contextlib
import io
import json
import os
import pathlib
import shutil
import signal
import subprocess
import sys
import threading
import time
import unittest
from unittest import mock

from helpers import DRIVE, SECRET, World, documented, sh

from boundvault import (Refused, bundle, child, cli, config, drive, idle, publishing, reporting,
                        state, watching)

LAUNCHER = pathlib.Path(__file__).with_name("launcher.py")
SECOND = drive.Identity("SER456", "BEEF-0001")


def below(folder):
    """Everything in it. Unlike rglob, it does not mind that a service removes a
    folder meanwhile (seen as an error on Python 3.10)."""
    for top, folders, names in os.walk(folder):
        yield from (pathlib.Path(top, name) for name in folders + names)


class Host:
    """A host of its own: runtime folder, state, agent, mount table."""

    def __init__(self, test, name="host"):
        self.test = test
        self.top = test.top / name
        self.run_dir = self.top / "run"
        self.run_dir.mkdir(parents=True, mode=0o700)
        self.vault = self.run_dir / "boundvault"
        self.mounts = {}
        self.hooks = self.top / "hooks.log"
        self.hooks.touch()
        socket = self.top / "agent"
        self.agent = subprocess.Popen(["ssh-agent", "-D", "-a", socket],
                                      stdout=subprocess.DEVNULL)
        test.addCleanup(self.stop_agent)
        self.env = {**os.environ, "XDG_RUNTIME_DIR": str(self.run_dir),
                    "XDG_STATE_HOME": str(self.top / "state"), "SSH_AUTH_SOCK": str(socket),
                    "BV_MOUNTINFO": str(self.top / "mountinfo"),
                    "BV_DISKSEQ": str(self.top / "diskseq"), "HOOKLOG": str(self.hooks)}
        self.wait(socket.exists)
        self.set_mounts()
        self.disk_sequence("38")
        self.services = []
        test.addCleanup(self.kill_services)

    def stop_agent(self):
        self.agent.kill()
        self.agent.wait()

    def kill_services(self):
        for service in self.services:
            if service.poll() is None:
                service.kill()
            service.communicate()

    def set_mounts(self, **changes):
        """name=path mounts, name=None unmounts; every mount gets a new id."""
        for name, path in changes.items():
            self.mounts.pop(name, None)
            if path:
                self.count = getattr(self, "count", 100) + 1
                self.mounts[name] = f"{self.count} 1 98:{self.count} / {path} rw - vfat x rw\n"
        temporary = self.top / "mountinfo.new"
        temporary.write_text("1 0 98:0 / / rw - ext4 x rw\n" + "".join(self.mounts.values()))
        temporary.replace(self.top / "mountinfo")

    def disk_sequence(self, text):
        """The kernel raises it when a computer wakes up; "" is a disk that has gone."""
        temporary = self.top / "diskseq.new"
        temporary.write_text(text)
        temporary.replace(self.top / "diskseq")

    def wait(self, condition, seconds=15):
        end = time.monotonic() + seconds
        while not condition():
            if time.monotonic() > end:
                self.test.fail(f"waited in vain; hooks: {self.hook_log()}, "
                               f"vault: {self.files()}")
            time.sleep(0.02)

    def serve(self, mount, *options, **env):
        service = subprocess.Popen([sys.executable, LAUNCHER, "serve", *options, mount], text=True,
                                   env={**self.env, **env}, stderr=subprocess.PIPE)
        self.services.append(service)
        return service

    def end(self, service, status=0):
        _, err = service.communicate(timeout=20)
        self.test.assertEqual(service.returncode, status, err)
        self.test.assertNotIn(SECRET, err)
        return err

    def command(self, *argv, status=0):
        done = subprocess.run([sys.executable, LAUNCHER, *argv], env=self.env, text=True,
                              capture_output=True, timeout=30)
        self.test.assertEqual(done.returncode, status, done.stdout + done.stderr)
        self.test.assertNotIn(SECRET, done.stdout + done.stderr)
        if "--json" in argv and "--watch" not in argv:
            documented(done.stdout)
        return done.stdout

    def hook_log(self):
        return self.hooks.read_text().split()

    def files(self):
        """Everything below the runtime folder that is not bookkeeping."""
        return sorted(str(p.relative_to(self.vault)) for p in below(self.vault)
                      if p.relative_to(self.vault).parts[0] not in ("state", "locks"))

    def variables(self):
        """The env file as a shell sees it."""
        path = self.vault / "env"
        if not path.exists():
            return {}
        out = sh("sh", "-c", 'env -i sh -c "set -a; . $0; env"', str(path)).decode()
        return {k: v for k, _, v in (line.partition("=") for line in out.splitlines())
                if k not in ("PWD", "SHLVL", "_", "OLDPWD")}

    def keys(self):
        done = subprocess.run(["ssh-add", "-L"], env=self.env, capture_output=True, text=True)
        return sorted(line.split()[1] for line in done.stdout.splitlines()
                      if line.startswith("ssh-"))

    def assert_empty(self, keys=()):
        self.test.assertEqual((self.files(), self.keys()), ([], sorted(keys)))
        for path in below(self.run_dir):
            with contextlib.suppress(FileNotFoundError):    # a service just moved it
                if path.is_file():
                    self.test.assertNotIn(SECRET, path.read_text(errors="replace"), path)
        self.test.assertIn("nothing is published", self.command("status"))


class Published(World):
    """A sealed drive with one item of each type, and a host."""

    def setUp(self):
        super().setUp()
        self.script("systemctl", 'echo "SSH_AUTH_SOCK=$SSH_AUTH_SOCK"')
        self.backup = self.ssh_key("backup")
        self.hooks('echo arrived-$1 >>$HOOKLOG', 'echo withdrawing-$1 >>$HOOKLOG')
        self.bundle("cloud", """
[[item]]
type = "file"
source = "rclone.conf"
dest = "sync/rclone.conf"
env = "RCLONE_CONFIG"
[[item]]
type = "env"
name = "TOKEN"
source = "token"
[[item]]
type = "ssh-agent"
source = "key"
""", {"rclone.conf": self.payload, "token": f'{SECRET} "$x` \\', "key": self.backup.read_bytes()})
        self.seal()
        self.box = Host(self)

    def hooks(self, arrived, withdrawing, extra=""):
        self.script("arrived", arrived)
        self.script("withdrawing", withdrawing)
        config = self.config / "config.toml"
        text = config.read_text().split("[[hook]]")[0]
        for when in ("arrived", "withdrawing"):
            text += (f'[[hook]]\nwhen = "{when}"\n{extra}\n'
                     f'run = ["{self.bin}/{when}", "{{drive_id}}"]\n')
        config.write_text(text)

    def second(self, dest="sync/rclone.conf", data=b"second"):
        """Another sealed drive; returns where it is mounted."""
        mount = self.top / "drive2"
        mount.mkdir()
        self.set_drives((self.mount, DRIVE), (mount, SECOND))
        self.bundle("two", f"""
[[item]]
type = "file"
source = "f"
dest = "{dest}"
[[item]]
type = "ssh-agent"
source = "key"
""", {"f": data, "key": self.backup.read_bytes()})
        self.host("laptop", ["cloud", "two"])
        self.drive(["two"], "other", SECOND)
        status, out = self.run_cli("seal", mount)
        self.assertEqual(status, 0, out)
        return mount

    def up(self, name="one", mount=None, arrivals=1):
        self.box.set_mounts(**{name: mount or self.mount})
        service = self.box.serve(mount or self.mount)
        identity = SECOND if mount else DRIVE
        self.box.wait(lambda: self.box.hook_log().count(f"arrived-{identity}") == arrivals)
        return service

    public_blob = property(lambda self: self.public(self.backup)[1])

    def lock_agent(self, option):
        """Lock (-x) or unlock (-X) the SSH agent with a passphrase."""
        self.script("says-word", "echo word")
        subprocess.run(["ssh-add", option], check=True, capture_output=True, start_new_session=True,
                       env={**os.environ, "SSH_AUTH_SOCK": self.box.env["SSH_AUTH_SOCK"], "DISPLAY": ":none",
                            "SSH_ASKPASS": f"{self.bin}/says-word", "SSH_ASKPASS_REQUIRE": "force"})


class Publishing(Published):
    # -- one drive -------------------------------------------------------------
    def test_arrival_and_departure(self):
        service = self.up()
        self.assertEqual(self.box.files(), ["env", "sync", "sync/rclone.conf"])
        path = self.box.vault / "sync/rclone.conf"
        self.assertEqual(path.read_bytes(), self.payload)
        self.assertTrue(self.is_private(path) and self.is_private(path.parent)
                        and self.is_private(self.box.vault / "env"))
        self.assertEqual(self.box.variables(), {"RCLONE_CONFIG": str(path),
                                                "TOKEN": f'{SECRET} "$x` \\'})
        self.assertEqual(self.box.keys(), [self.public_blob])
        out = self.box.command("status")
        for text in (str(DRIVE), "file sync/rclone.conf", "variable TOKEN", "SSH key"):
            self.assertIn(text, out)
        path.write_text("rewritten by its user")
        self.box.set_mounts(one=None)
        self.box.end(service)
        self.assertEqual(self.box.hook_log(), [f"arrived-{DRIVE}", f"withdrawing-{DRIVE}"])
        self.box.assert_empty()

    def odd_stick(self):
        """Somebody else's stick is in too, with an old DOS umlaut in its label."""
        path = self.top / "lsblk.json"
        listed = json.loads(path.read_text())
        listed["blockdevices"].append({"serial": "X", "uuid": "1111-2222", "label": "K@CHE",
                                       "hotplug": True, "mountpoints": [str(self.top / "odd")]})
        self.write(path, json.dumps(listed).encode().replace(b"@", b"\x9a"))

    def test_a_label_that_is_not_utf_8(self):
        """It must not keep any other drive from being used, sealed or recognised."""
        (self.top / "odd").mkdir()
        self.odd_stick()
        self.inspect_ok()
        self.seal()
        service = self.up()
        self.box.set_mounts(odd=self.top / "odd")
        found = json.loads(self.box.command("status", "--json"))
        self.assertEqual([d["id"] for d in found["drives"]], [str(DRIVE)])
        self.assertEqual([d["state"] for d in found["others"]], ["not-sealed"])
        self.box.command("status")
        self.box.set_mounts(one=None)
        self.box.end(service)

    def test_waking_up_beside_a_label_that_is_not_utf_8(self):
        service = self.up()
        self.odd_stick()
        self.box.disk_sequence("39")
        time.sleep(3)                           # longer than launcher.py's SETTLE
        self.assertIsNone(service.poll())
        self.assertIn("sync/rclone.conf", self.box.files())
        self.box.set_mounts(one=None)
        self.box.end(service)

    def stop(self, *argv, status=0):
        return json.loads(self.box.command("stop", "--json", *argv, str(self.mount),
                                           status=status))

    def test_stop_one_drive(self):
        mount = self.second("other/file")
        first, second = self.up(), self.up("two", mount)
        (self.config / "config.toml").write_text("nonsense")
        self.assertEqual(self.stop("--expect", str(SECOND), status=1)["result"], "other-drive")
        self.assertIsNone(first.poll())
        self.assertEqual(self.stop("--expect", str(DRIVE)), {
            "result": "ok", "error": "", "drives": [{"id": str(DRIVE), "left": None}]})
        self.box.end(first)
        self.assertEqual(self.box.files(), ["other", "other/file"])
        self.assertEqual(self.box.hook_log()[-1], f"withdrawing-{DRIVE}")
        self.assertIsNone(second.poll())
        self.assertEqual(self.stop()["result"], "ok")           # it was not in use any more
        self.assertIn("not in use", self.box.command("stop", str(self.mount)))
        self.box.set_mounts(two=None)
        self.box.end(second)
        self.set_drives()
        self.assertEqual(self.stop(status=1)["result"], "failed")   # no drive is there

    def test_stop_says_what_is_left(self):
        service = self.up()
        folder = self.box.vault / "sync"
        folder.chmod(0o500)
        answer = self.stop(status=1)
        self.assertEqual((answer["result"], answer["drives"][0]["left"]["files"]),
                         ("incomplete", ["sync/rclone.conf"]))
        self.assertIn("cannot withdraw", self.box.end(service, status=1))
        folder.chmod(0o700)
        self.assertEqual(self.stop()["result"], "ok")
        self.box.assert_empty()

    def test_stop_after_a_crash(self):
        service = self.up()
        service.kill()
        service.wait()
        self.box.set_mounts(one=None)
        self.set_drives()                       # the drive has gone too
        self.assertEqual(self.stop()["drives"], [{"id": str(DRIVE), "left": None}])
        self.assertEqual(self.box.hook_log()[-1], f"withdrawing-{DRIVE}")
        self.box.assert_empty()

    def test_credentials_are_still_there_for_the_withdrawing_hook(self):
        self.hooks("echo arrived-$1 >>$HOOKLOG",
                   "cat $XDG_RUNTIME_DIR/boundvault/sync/rclone.conf >/dev/null && "
                   "ssh-add -l >/dev/null && echo seen >>$HOOKLOG")
        service = self.up()
        service.send_signal(signal.SIGTERM)
        self.box.end(service)
        self.assertEqual(self.box.hook_log()[-1], "seen")
        self.box.assert_empty()

    def test_failing_and_slow_hooks_do_not_keep_secrets(self):
        self.hooks("echo arrived-$1 >>$HOOKLOG; exit 3", "sleep 60", "timeout = 1")
        service = self.up()
        self.box.set_mounts(one=None)
        err = self.box.end(service)
        self.assertIn("failed with status 3", err)
        self.assertIn("did not finish", err)
        self.box.assert_empty()

    def test_drive_goes_while_its_key_is_awaited(self):
        real = shutil.which("age")
        self.script("age", f'touch {self.top}/asked; sleep 30; exec {real} "$@"')
        self.box.set_mounts(one=self.mount)
        service = self.box.serve(self.mount)
        self.box.wait((self.top / "asked").exists)
        start = time.monotonic()
        self.box.set_mounts(one=None)
        self.box.end(service)
        self.assertLess(time.monotonic() - start, 5)
        self.assertEqual(self.box.hook_log(), [])
        self.box.assert_empty()

    def test_users_own_key_is_left_alone(self):
        sh_env = {**self.box.env}
        subprocess.run(["ssh-add", "-q", self.backup], env=sh_env, check=True)
        service = self.up()
        self.box.set_mounts(one=None)
        self.assertIn("left alone", self.box.end(service))
        self.box.assert_empty(keys=[self.public_blob])

    def test_agent_that_was_replaced_is_left_alone(self):
        service = self.up()
        socket = pathlib.Path(self.box.env["SSH_AUTH_SOCK"])
        self.box.stop_agent()
        socket.unlink(missing_ok=True)
        self.box.agent = subprocess.Popen(["ssh-agent", "-D", "-a", socket],
                                          stdout=subprocess.DEVNULL)
        self.box.wait(socket.exists)
        subprocess.run(["ssh-add", "-q", self.backup], env=self.box.env, check=True)
        self.box.set_mounts(one=None)
        self.box.end(service)
        self.box.assert_empty(keys=[self.public_blob])

    def test_no_agent_is_reported_and_the_rest_is_published(self):
        self.box.stop_agent()
        service = self.up()
        self.assertEqual(len(self.box.variables()), 2)
        self.box.set_mounts(one=None)
        self.assertIn("there is no SSH agent", self.box.end(service, status=1))
        self.assertEqual(self.box.files(), [])

    def test_damaged_bundle_still_arrives(self):
        self.bundle_file().write_bytes(b"x")
        service = self.up()
        self.assertEqual(self.box.files(), [])
        self.box.set_mounts(one=None)
        self.assertIn("damaged", self.box.end(service))

    def test_untrusted_drive_runs_nothing(self):
        self.header.write_bytes(self.header.read_bytes() + b"x")
        self.box.set_mounts(one=self.mount)
        self.assertIn("not at its end", self.box.end(self.box.serve(self.mount), status=1))
        self.assertEqual(self.box.hook_log(), [])
        self.box.assert_empty()

    def test_other_drives_are_ignored_silently(self):
        shutil.rmtree(self.folder)
        self.box.set_mounts(one=self.mount)
        self.assertEqual(self.box.end(self.box.serve(self.mount)), "")

    def test_nothing_is_published_once_the_drive_has_gone(self):
        os.environ.update(XDG_RUNTIME_DIR=self.box.env["XDG_RUNTIME_DIR"],
                          SSH_AUTH_SOCK=self.box.env["SSH_AUTH_SOCK"])
        runtime = state.Runtime(str(self.state))
        items = [{"type": "file", "source": "f", "dest": "f"},
                 {"type": "env", "source": "f", "name": "F"}]
        content = bundle.check(items, {"f": b"x"})

        def gone():
            raise watching.Departed("gone", "unmounted")
        self.addCleanup(setattr, child, "check", None)
        child.check = gone
        with self.assertRaises(watching.Departed):
            publishing.Publisher(runtime, "0" * 16).publish({"b": content})
        self.assertEqual(self.box.files(), [])
        with runtime.shared() as shared:
            self.assertEqual(shared.drives(), set())

    def test_new_contents_replace_what_could_not_be_withdrawn(self):
        os.environ["XDG_RUNTIME_DIR"] = self.box.env["XDG_RUNTIME_DIR"]
        runtime = state.Runtime(str(self.state))
        items = [{"type": "file", "source": "f", "dest": "d/f"}]
        first, second = (publishing.Publisher(runtime, "0" * 16) for _ in range(2))
        first.publish({"b": bundle.check(items, {"f": b"old"})})
        (self.box.vault / "d").chmod(0o500)
        self.assertFalse(first.withdraw())
        (self.box.vault / "d").chmod(0o700)
        second.publish({"b": bundle.check(items, {"f": b"new"})})
        self.assertEqual((self.box.vault / "d/f").read_bytes(), b"new")
        self.assertTrue(second.withdraw())
        self.assertEqual(self.box.files(), [])

    # -- the same drive again ----------------------------------------------------
    def test_second_service_for_the_same_mount_leaves(self):
        service = self.up()
        self.assertEqual(self.box.end(self.box.serve(self.mount)), "")
        time.sleep(0.3)
        self.assertEqual(len(self.box.hook_log()), 1)
        self.box.set_mounts(one=None)
        self.box.end(service)

    def test_sealed_again_while_mounted(self):
        service = self.up()
        self.write(self.root / "bundles/cloud/rclone.conf", b"new contents")
        self.seal()
        self.box.end(self.box.serve(self.mount))        # what a remount triggers
        self.box.wait(lambda: len(self.box.hook_log()) == 3)
        self.assertEqual([h.split("-")[0] for h in self.box.hook_log()],
                         ["arrived", "withdrawing", "arrived"])
        self.assertEqual((self.box.vault / "sync/rclone.conf").read_bytes(), b"new contents")
        self.box.set_mounts(one=None)
        self.box.end(service)
        self.box.assert_empty()

    def test_replug_waits_for_the_slow_withdrawal(self):
        self.hooks("echo arrived-$1 >>$HOOKLOG", "sleep 1; echo withdrawing-$1 >>$HOOKLOG")
        first = self.up()
        self.box.set_mounts(one=None)
        time.sleep(0.2)
        second = self.up(arrivals=2)
        self.box.end(first)
        self.assertEqual([h.split("-")[0] for h in self.box.hook_log()],
                         ["arrived", "withdrawing", "arrived"])
        self.assertEqual(len(self.box.variables()), 2)
        self.box.set_mounts(one=None)
        self.box.end(second)
        self.box.assert_empty()

    # -- the signer, and a new seal while it is in use ----------------------------------
    def shown(self):
        [found] = json.loads(self.box.command("status", "--json"))["drives"]
        return found

    def test_older_seal(self):
        """Put back by somebody: used, but told."""
        old = self.top / "old"
        shutil.copytree(self.mount / "boundvault", old)

        def put_back():
            shutil.rmtree(self.mount / "boundvault")
            shutil.copytree(old, self.mount / "boundvault")
        self.box.command("seal", str(self.mount))
        put_back()
        self.assertEqual(json.loads(self.box.command("inspect", "--json", str(self.mount)))["older_than"], 2)
        (self.box.top / "state/boundvault/seen.json").unlink()         # as on a computer that did not seal it
        self.assertIsNone(json.loads(self.box.command("inspect", "--json", str(self.mount)))["older_than"])
        self.box.command("seal", str(self.mount))
        (self.box.top / "state/boundvault/seen.json").unlink()
        service = self.up()
        self.assertIsNone(self.shown()["older_than"])
        self.box.set_mounts(one=None)
        self.assertNotIn("OLDER", self.box.end(service))
        put_back()
        service = self.up(arrivals=2)
        found = self.shown()
        self.assertEqual((found["sequence"], found["older_than"]), (1, 3))
        self.assertIn("OLDER SEAL", self.box.command("status"))
        self.assertIn("sync/rclone.conf", self.box.files())
        self.box.set_mounts(one=None)
        self.assertIn("OLDER SEAL", self.box.end(service))

    def test_seal_after_an_older_seal_puts_it_right(self):
        """Also on a computer that took over and began at 1, but had seen the drive before."""
        path = self.state / "seen.json"
        path.write_text(json.dumps({str(DRIVE): 40}))
        (self.state / "sequences.json").unlink()
        shutil.rmtree(self.mount / "boundvault")
        self.seal()
        self.assertEqual(json.loads(path.read_text()), {str(DRIVE): 41})
        self.assertNotIn("OLDER", self.run_cli("inspect", self.mount)[1])
        path.write_text(json.dumps({str(DRIVE): 2 ** 53}))      # from a leaked signing key
        self.seal()
        self.assertIn("seen.json", self.run_cli("inspect", self.mount)[1])

    def test_numbers_that_cannot_be_kept(self):
        """A drive is used whatever becomes of them."""
        (self.box.top / "state/boundvault/seen.json").unlink(missing_ok=True)
        (self.box.top / "state/boundvault/seen.json").mkdir(parents=True)
        service = self.up()
        self.assertIsNone(self.shown()["older_than"])
        self.box.set_mounts(one=None)
        self.box.end(service)

    def test_signer_taken_out(self):
        """Without any command, as JOINING-AND-RECOVERY.md promises."""
        self.script("withdrawing", 'cat "$XDG_RUNTIME_DIR/boundvault/sync/rclone.conf" >/dev/null '
                                   '&& echo still-there >>$HOOKLOG')
        service = self.up()
        self.trust(self.ssh_key("other"))
        self.assertIn("a key this computer does not trust", self.box.end(service, 1))
        self.assertIn("still-there", self.box.hook_log())
        self.box.assert_empty()

    def test_signers_that_are_gone_or_wrong(self):
        for change in (lambda path: path.unlink(), lambda path: path.chmod(0o666)):
            with self.subTest():
                service = self.up(arrivals=self.box.hook_log().count(f"arrived-{DRIVE}") + 1)
                change(self.config / "allowed_signers")
                self.box.end(service, 1)
                self.box.assert_empty()
                self.trust(self.key)
                self.box.set_mounts(one=None)

    def test_signer_taken_out_is_seen_at_once_when_asked(self):
        self.box.env["BV_DOUBT"] = "600"
        service = self.up()
        self.trust(self.ssh_key("other"))
        time.sleep(0.5)
        self.assertIsNone(service.poll())
        self.box.end(self.box.serve(self.mount))
        self.box.end(service, 1)
        self.box.assert_empty()

    def test_signers_being_written(self):
        """An editor may empty the file first. Another name or key is no reason to start over."""
        self.box.env["BV_DOUBT"] = "2"
        service = self.up()
        path = self.config / "allowed_signers"
        good = path.read_text()
        path.write_text("")
        time.sleep(0.5)
        path.write_text(good.replace("owner", "renamed") + "# more\n")
        self.box.wait(lambda: self.shown()["signer"] == "renamed")
        time.sleep(2.2)
        self.assertIsNone(service.poll())
        self.assertEqual(self.box.hook_log(), [f"arrived-{DRIVE}"])
        self.assertIn("sync/rclone.conf", self.box.files())
        self.box.set_mounts(one=None)
        self.box.end(service)

    def test_seal_says_that_the_drive_is_in_use(self):
        self.assertFalse(json.loads(self.box.command("seal", "--json", str(self.mount)))["in_use"])
        service = self.up()
        self.box.wait(lambda: self.shown()["ready"])
        found = self.shown()
        self.assertEqual((found["signer"], found["sequence"], found["sealed_again"]),
                         ("owner", 2, False))
        out = self.box.command("seal", str(self.mount))
        self.assertIn(f"boundvault {self.mount}", out.splitlines()[-1])
        self.assertTrue(json.loads(self.box.command("seal", "--json", str(self.mount)))["in_use"])
        self.assertFalse(json.loads(self.box.command("seal", "--json", "--dry-run",
                                                     str(self.mount)))["in_use"])
        time.sleep(0.5)
        found = self.shown()                    # sealing alone changes nothing here
        self.assertEqual((found["sequence"], found["sealed_again"]), (2, True))
        self.assertEqual(self.box.hook_log(), [f"arrived-{DRIVE}"])
        out = self.box.command("status")
        self.assertIn("signed by owner, sequence 2", out)
        self.assertIn("SEALED AGAIN", out)
        self.box.end(self.box.serve(self.mount))
        self.box.wait(lambda: self.shown()["sequence"] == 4)
        self.assertFalse(self.shown()["sealed_again"])
        self.box.set_mounts(one=None)
        self.box.end(service)

    def test_emptied_while_in_use(self):
        """Not a new seal, and what it brought stays until it is stopped."""
        service = self.up()
        self.box.wait(lambda: self.shown()["ready"])
        self.assertIs(self.shown()["seal_gone"], False)
        shutil.rmtree(self.header.parent)
        found = self.shown()
        self.assertEqual((found["sealed_again"], found["seal_gone"]), (False, True))
        self.assertIn("sync/rclone.conf", self.box.files())
        out = self.box.command("status")
        self.assertIn("NOTHING IS SEALED ON IT", out)
        self.assertIn(f"boundvault stop {self.mount}", out)
        self.assertNotIn("SEALED AGAIN", out)
        self.box.command("stop", str(self.mount))
        self.box.end(service)
        self.box.assert_empty()

    def others(self):
        answer = json.loads(self.box.command("status", "--json"))
        self.assertEqual(answer["drives"], [])
        text = self.box.command("status")
        for one in answer["others"]:
            self.assertIn(one["problem"], text)
            self.assertIn(one["advice"], text)
        return [(o["id"], o["mountpoint"], o["state"]) for o in answer["others"]]

    def test_why_a_drive_gives_nothing(self):
        place = os.path.realpath(self.mount)
        self.assertEqual(self.others(), [])                     # it is not in
        self.box.set_mounts(one=self.mount)
        self.assertEqual(self.others(), [(str(DRIVE), place, "not-started")])
        good = self.header.read_bytes()
        self.trust(self.ssh_key("other"))
        self.assertEqual(self.others()[0][2], "not-trusted")
        self.assertIn("allowed_signers", self.box.command("status"))
        (self.config / "allowed_signers").unlink()
        self.assertEqual(self.others()[0][2], "not-trusted")
        self.trust(self.key)
        self.header.write_bytes(good.replace(b"SER123", b"SER124"))
        self.assertEqual(self.others()[0][2], "not-trusted")
        self.header.unlink()
        self.assertEqual(self.others()[0][2], "failed")
        self.assertIn("interrupted", self.box.command("status"))
        shutil.rmtree(self.folder)
        self.assertEqual(self.others(), [(str(DRIVE), place, "not-sealed")])
        # A disk of the computer itself is no news.
        lsblk = self.top / "lsblk.json"
        lsblk.write_text(lsblk.read_text().replace("true", "false"))
        self.assertEqual(self.others(), [])
        lsblk.write_text("nonsense")
        self.assertIsNone(json.loads(self.box.command("status", "--json"))["others"])
        self.assertIn("is not known", self.box.command("status"))

    def test_a_drive_that_does_not_answer(self):
        """What waits for it is left behind, and does not keep our output open."""
        self.box.set_mounts(one=self.mount)
        fifo = self.top / "never"
        os.mkfifo(fifo)
        ours, kept = os.pipe()
        out = subprocess.run([sys.executable, "-c", (
            f"import sys; sys.path.insert(0, {str(LAUNCHER.parent.parent / 'src')!r})\n"
            "from boundvault import child\n"
            "print(child.bounded(lambda: ['x' * 200000, 1], None)[1])\n"
            "print(child.bounded(lambda: 1 / 0, 'broken'))\n"
            f"print(child.bounded(lambda: open({str(fifo)!r}).read(), 'silent', 0.5))")],
            env=self.box.env, capture_output=True, text=True, timeout=10, pass_fds=(kept,))
        os.close(kept)
        self.assertEqual(os.read(ours, 1), b"")     # what is left behind does not hold it
        os.close(ours)
        self.assertEqual(out.stdout.split(), ["1", "broken", "silent"], out.stderr)
        self.assertEqual(out.stderr, "")
        with mock.patch.object(child, "bounded", lambda _, default: default), \
                mock.patch.dict(os.environ, self.box.env), \
                mock.patch.object(watching, "MOUNTINFO", self.box.env["BV_MOUNTINFO"]):
            [found] = idle.drives(config.load(), set(), drive.mounted())
        self.assertEqual((found["state"], found["problem"]),
                         ("failed", "the drive does not answer"))

    def test_names_cannot_speak_to_the_terminal(self):
        self.assertEqual(reporting.plain("a\x1b[2Jb\r\x9bc\udc80\nd é"), "a?[2Jb??c?\nd é")

    def test_signer_taken_out_while_a_program_runs(self):
        self.box.env["BV_DOUBT"] = "0.5"
        self.script("arrived", 'echo arrived >>$HOOKLOG; sleep 30; echo finished >>$HOOKLOG')
        self.box.set_mounts(one=self.mount)
        service = self.box.serve(self.mount)
        self.box.wait(lambda: "arrived" in self.box.hook_log())
        self.trust(self.ssh_key("other"))
        began = time.monotonic()
        self.assertIn("a key this computer does not trust", self.box.end(service, 1))
        self.assertLess(time.monotonic() - began, 15)
        self.assertNotIn("finished", self.box.hook_log())
        self.box.assert_empty()

    def test_signers_that_cannot_be_reached_for_a_moment(self):
        """The same version of the file ends the doubt too."""
        self.box.env["BV_DOUBT"] = "600"
        key, away = self.top / "host.key", self.top / "away"
        key.rename(away)
        service = self.up()
        self.box.wait(lambda: self.shown()["ready"])
        self.config.chmod(0)
        time.sleep(1)
        self.config.chmod(0o700)
        away.rename(key)
        self.box.wait(lambda: "sync/rclone.conf" in self.shown()["files"])
        self.box.set_mounts(one=None)
        self.box.end(service)

    def test_key_appears_while_the_signers_are_written(self):
        """What is looked for meanwhile waits until the signer is known again."""
        self.box.env["BV_DOUBT"] = "600"
        key, away = self.top / "host.key", self.top / "away"
        key.rename(away)
        service = self.up()
        self.box.wait(lambda: self.shown()["ready"])
        (self.config / "allowed_signers").rename(self.top / "signers")     # the very same file
        away.rename(key)                                                    # comes back
        time.sleep(2)
        self.assertIsNone(service.poll())
        self.assertEqual(self.shown()["files"], [])
        (self.top / "signers").rename(self.config / "allowed_signers")
        self.box.wait(lambda: "sync/rclone.conf" in self.shown()["files"])
        self.box.set_mounts(one=None)
        self.box.end(service)

    def test_a_drive_that_cannot_be_read(self):
        for wrong in "read_header", "open_folder":
            with mock.patch.object(drive, wrong, side_effect=OSError(5, "Input/output error")):
                self.assertEqual(idle._look(str(self.mount), DRIVE, "")[:2],
                                 ("failed", "it cannot be read: Input/output error"))

    def test_seal_succeeds_whatever_the_runtime_folder_is(self):
        self.box.vault.mkdir()
        self.box.vault.chmod(0o755)
        self.assertIsNone(json.loads(self.box.command("seal", "--json", str(self.mount)))["in_use"])
        self.box.vault.chmod(0o500)
        self.assertIsNone(json.loads(self.box.command("seal", "--json", str(self.mount)))["in_use"])
        self.assertIn("is not known", self.box.command("seal", str(self.mount)))
        self.box.vault.chmod(0o700)

    def test_status_names_drives_and_the_key(self):
        def answer():
            return json.loads(self.box.command("status", "--json"))
        self.box.set_mounts(one=self.mount)
        self.script("udevmon", 'echo \'[{"name": "boundvault", "enabled": true}]\'')
        found = answer()
        [other] = found["others"]
        self.assertEqual((other["name"], other["label"], other["signer_key"]),
                         ("daily", "KEYS", None))
        self.assertEqual((found["key"], found["automatic"]), ("open", True))
        self.assertIn(f"drive daily, {DRIVE}", self.box.command("status"))
        self.trust(self.ssh_key("other"))
        [other] = answer()["others"]
        printed = sh("ssh-keygen", "-lf", f"{self.key}.pub").decode().split()[1]
        self.assertEqual((other["state"], other["signer_key"]), ("not-trusted", printed))
        self.trust(self.key)
        self.script("arrived", "exit 3")
        service = self.box.serve(self.mount)
        self.box.wait(lambda: any(d["ready"] for d in answer()["drives"]))
        shown = self.shown()
        self.assertEqual((shown["name"], shown["label"]), ("daily", "KEYS"))
        self.assertEqual([h["status"] for h in shown["hooks"]], [3])
        self.assertIn("hook: ", self.box.command("status"))
        (self.top / "host.key").rename(self.top / "away")
        self.script("udevmon", "echo '[]'")
        shutil.rmtree(self.root)                    # a computer without a source folder
        found = answer()
        self.assertEqual((found["key"], found["automatic"], found["drives"][0]["name"]),
                         ("missing", False, None))
        (self.config / "config.toml").write_text("")
        self.script("udevmon", "exit 1")
        found = answer()
        self.assertEqual((found["key"], found["automatic"]), ("none", None))
        (self.config / "config.toml").write_text("nonsense")
        self.assertIsNone(answer()["key"])
        self.box.set_mounts(one=None)
        self.box.end(service)

    def test_status_watch(self):
        watcher = subprocess.Popen([sys.executable, LAUNCHER, "status", "--watch"], text=True,
                                   env=self.box.env, stdout=subprocess.PIPE)
        lines = []
        reader = threading.Thread(target=lambda: lines.extend(iter(watcher.stdout.readline, "")))
        reader.start()

        def told(word):
            self.box.wait(lambda: any(word in json.loads(line)["changed"] for line in lines))
            time.sleep(0.5)
            lines.clear()
        try:
            told("start")
            self.box.set_mounts(one=self.mount)
            told("mounts")
            self.box.command("status", "--json")
            self.box.command("source", "show", "--json")
            time.sleep(0.5)
            self.assertEqual(lines, [])             # looking changes nothing
            self.write(self.root / "bundles/cloud/token", SECRET + "2")
            told("source")
            self.write(self.root / "bundles/more/bundle.toml", "")
            told("source")
            shutil.rmtree(self.root / "bundles/more")
            self.box.command("seal", "--json", str(self.mount))
            told("state")
            self.trust(self.ssh_key("other"))
            told("configuration")
            (self.config / "config.toml").write_text("nonsense")
            told("configuration")
            self.assertIsNone(watcher.poll())
        finally:
            watcher.terminate()
            watcher.wait()
            reader.join()
            watcher.stdout.close()

    def test_status_watch_ends_with_its_reader(self):
        with subprocess.Popen([sys.executable, LAUNCHER, "status", "--watch"], text=True,
                              env={**self.box.env, "BV_INTERVAL": "60"}, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE) as watcher:
            self.assertIn("start", watcher.stdout.readline())
            watcher.stdout.close()
            self.assertEqual((watcher.wait(5), watcher.stderr.read()), (0, ""))

    def test_which_drives_can_be_unplugged(self):
        """As lsblk shows them. A USB port of unknown kind has HOTPLUG off."""
        def disk(*inside, **values):
            return {"serial": "S", "uuid": None, "label": None, "hotplug": False, "rm": False,
                    "tran": None, "mountpoints": [None], **values, "children": list(inside)}

        def at(*places, **values):
            return disk(uuid="U", mountpoints=list(places), **values)
        port = {"rm": True, "tran": "usb"}
        for devices, removable in (
                ([disk(at("/m/a"), **port)], {"/m/a": True}),
                ([at("/m/a", **port)], {"/m/a": True}),                 # without partitions
                ([disk(at("/m/a", rm=True), rm=True)], {"/m/a": True}),
                ([disk(at("/m/a"), tran="usb")], {"/m/a": True}),       # a USB hard disk
                ([disk(at("/m/a", hotplug=True), hotplug=True)], {"/m/a": True}),
                ([disk(disk(at("/m/a")), **port)], {"/m/a": True}),     # encrypted
                ([disk(at("/m/a"), tran="sata"), disk(at("/m/b"), **port)],
                 {"/m/a": False, "/m/b": True}),
                ([disk(at("/m/a"), tran="nvme")], {"/m/a": False}),
                ([disk(at("/boot"), disk(at("/"), at("/m/a")), **port)],    # the running system
                 {"/boot": False, "/": False, "/m/a": False})):
            self.write(self.top / "lsblk.json", json.dumps({"blockdevices": devices}))
            self.assertEqual({one.place: one.removable for one in drive.mounted()}, removable)

    def test_an_empty_stick_in_a_port_of_unknown_kind(self):
        stick = self.top / "empty"
        stick.mkdir()
        self.box.set_mounts(two=stick)
        self.write(self.top / "lsblk.json", json.dumps({"blockdevices": [
            {"serial": "SER456", "hotplug": False, "rm": True, "tran": "usb",
             "mountpoints": [None], "children": [
                 {"uuid": "BEEF-0001", "hotplug": False, "rm": True, "tran": None,
                  "mountpoints": [str(stick)]}]}]}))
        [found] = json.loads(self.box.command("status", "--json"))["others"]
        self.assertEqual((found["id"], found["state"]), (str(SECOND), "not-sealed"))

    def test_status_names_a_wrong_configuration(self):
        self.assertEqual(json.loads(self.box.command("status", "--json"))["configuration"], "")
        (self.config / "config.toml").write_text("nonsense")
        self.assertIn("nothing is published", self.box.command("status"))
        self.assertIn("cannot be used", self.box.command("status"))
        self.assertTrue(json.loads(self.box.command("status", "--json"))["configuration"])

    def test_status_tells_why_the_key_is_missing(self):
        key = self.top / "host.key"
        key.rename(self.top / "away")
        service = self.up()
        self.box.wait(lambda: self.shown()["ready"])
        self.assertIn("host.key", self.shown()["problem"])
        self.assertIn("looked for again", self.box.command("status"))
        (self.top / "away").rename(key)
        self.box.wait(lambda: self.shown()["problem"] == "")
        self.assertIn("sync/rclone.conf", self.shown()["files"])
        self.box.set_mounts(one=None)
        self.box.end(service)

    # -- two drives ----------------------------------------------------------------
    def test_takeover_and_shared_key(self):
        mount = self.second()
        first, second = self.up(), self.up("two", mount)
        path = self.box.vault / "sync/rclone.conf"
        self.assertEqual(path.read_bytes(), self.payload)
        self.box.set_mounts(one=None)
        self.box.end(first)
        self.box.wait(lambda: path.exists() and path.read_bytes() == b"second")
        self.assertEqual(self.box.keys(), [self.public_blob])
        self.assertEqual(self.box.variables(), {})
        self.box.set_mounts(two=None)
        self.assertIn("with other contents", self.box.end(second))
        self.assertEqual(self.box.hook_log().count(f"arrived-{SECOND}"), 1)
        self.box.assert_empty()

    def quiet(self):
        """Nothing is saved while nothing happens (a save wakes every service)."""
        path = self.box.vault / "state/shared.json"
        time.sleep(0.5)
        before = json.loads(path.read_text())["counter"]
        time.sleep(1.5)
        self.assertEqual(json.loads(path.read_text())["counter"], before)

    def test_takeover_waits_quietly_for_the_key(self):
        mount = self.second()
        one = self.up()
        two = self.up("two", mount)
        self.quiet()
        key = self.top / "host.key"
        key.rename(self.top / "away")
        self.box.set_mounts(one=None)
        self.box.end(one)
        self.quiet()
        self.assertEqual(self.box.files(), [])
        (self.top / "away").rename(key)
        self.box.wait(lambda: self.box.files() == ["sync", "sync/rclone.conf"])
        self.quiet()
        self.box.set_mounts(two=None)
        self.box.end(two)
        self.box.assert_empty()

    def test_takeover_of_a_damaged_bundle_is_quiet(self):
        mount = self.second()
        one = self.up()
        two = self.up("two", mount)
        for path in (mount / "boundvault").glob("*.age"):
            path.write_bytes(b"x")
        self.box.set_mounts(one=None)
        self.box.end(one)
        self.quiet()
        self.box.set_mounts(two=None)
        self.assertEqual(self.box.end(two).count("damaged"), 1)
        self.box.assert_empty()

    def test_two_drives_with_files_in_the_same_folder(self):
        mount = self.second(dest="sync/other.conf")
        first, second = self.up(), self.up("two", mount)
        self.assertEqual(self.box.files(), ["env", "sync", "sync/other.conf", "sync/rclone.conf"])
        first.kill()                                    # what it left is undone alone
        first.wait()
        self.box.set_mounts(one=None)
        self.box.command("cleanup", "--drive", state.drive_key(DRIVE))
        self.assertEqual(self.box.files(), ["sync", "sync/other.conf"])
        self.assertEqual((self.box.vault / "sync/other.conf").read_bytes(), b"second")
        self.box.set_mounts(two=None)
        self.box.end(second)
        self.box.assert_empty()

    def drives(self):
        """status --json, by drive."""
        return {d["id"]: d for d in json.loads(self.box.command("status", "--json"))["drives"]}

    def wait_kept(self, *expected, identity=SECOND):
        """Wait until these (name, differs) are kept from the drive."""
        def kept():
            return [(k["name"], k["differs"]) for k in
                    self.drives().get(str(identity), {}).get("kept", ())]
        try:
            self.box.wait(lambda: kept() == list(expected))
        except AssertionError:
            self.fail(f"{kept()} is not {list(expected)}")

    def test_kept_until_the_other_drive_goes(self):
        mount = self.second()
        first, second = self.up(), self.up("two", mount)
        name, path = "sync/rclone.conf", self.box.vault / "sync/rclone.conf"
        self.wait_kept((name, True))
        found = self.drives()
        self.assertEqual(found[str(SECOND)]["kept"], [
            {"type": "file", "name": name, "differs": True, "drive": str(DRIVE)}])
        self.assertEqual((found[str(SECOND)]["files"], found[str(DRIVE)]["kept"]), ([], []))
        self.assertIn(f"file {name}: not from here, drive {DRIVE} has it already, with OTHER",
                      self.box.command("status"))
        self.quiet()
        path.write_bytes(b"second")                     # looked at again, not only once
        self.wait_kept((name, False))
        self.assertNotIn("OTHER", self.box.command("status"))
        path.unlink()
        self.wait_kept((name, None))
        self.box.set_mounts(one=None)
        self.box.end(first)
        self.wait_kept()
        self.assertEqual(self.drives()[str(SECOND)]["files"], [name])
        self.box.set_mounts(two=None)
        self.box.end(second)
        self.box.assert_empty()

    def test_kept_variables(self):
        for name, value in (("same", f'{SECRET} "$x` \\'), ("changed", "other")):
            with self.subTest(name):
                self.bundle("two", '[[item]]\ntype = "env"\nname = "TOKEN"\nsource = "t"\n',
                            {"t": value})
                self.host("laptop", ["cloud", "two"])
                self.drive(["two"], "other", SECOND)
                mount = self.top / name
                mount.mkdir()
                self.set_drives((self.mount, DRIVE), (mount, SECOND))
                self.assertEqual(self.run_cli("seal", mount)[0], 0)
                count = self.box.hook_log().count(f"arrived-{DRIVE}") + 1
                first, second = self.up(arrivals=count), self.up("two", mount, count)
                self.wait_kept(("TOKEN", name == "changed"))
                self.assertEqual(self.drives()[str(SECOND)]["kept"][0]["type"], "env")
                self.box.set_mounts(one=None)
                self.box.end(first)
                self.wait_kept()
                self.assertEqual(self.drives()[str(SECOND)]["variables"], ["TOKEN"])
                self.box.set_mounts(two=None)
                self.box.end(second)
                self.box.assert_empty()

    def test_file_against_folder(self):
        mount = self.second(dest="sync")
        first, second = self.up(), self.up("two", mount)
        self.wait_kept(("sync", None))
        self.box.set_mounts(one=None)
        self.box.end(first)
        self.box.wait((self.box.vault / "sync").is_file)
        self.box.set_mounts(two=None)
        self.box.end(second)
        self.box.assert_empty()

    def test_slow_hook_does_not_hold_up_another_drive(self):
        self.hooks('echo arrived-$1 >>$HOOKLOG; case $1 in SER123*)'
                   f' while [ ! -e {self.top}/release ]; do sleep 0.1; done;; esac',
                   'echo withdrawing-$1 >>$HOOKLOG')
        mount = self.second(dest="other")
        first = self.up()
        start = time.monotonic()
        second = self.up("two", mount)
        self.assertLess(time.monotonic() - start, 5)
        self.assertEqual(len(self.box.hook_log()), 2)
        (self.top / "release").touch()
        self.box.set_mounts(one=None, two=None)
        self.box.end(first)
        self.box.end(second)
        self.box.assert_empty()

    # -- crashes ---------------------------------------------------------------------
    def test_cleanup_stops_services_and_undoes_a_crash(self):
        service = self.up()
        self.assertIn("nothing is published", self.box.command("cleanup"))
        self.box.end(service)
        self.box.assert_empty()
        service = self.up(arrivals=2)
        service.kill()
        service.wait()
        self.assertIn("LEFT BEHIND", self.box.command("status"))
        [left] = json.loads(self.box.command("status", "--json"))["drives"]
        self.assertEqual((left["id"], left["running"]), (str(DRIVE), False))
        self.box.command("cleanup")
        self.box.command("cleanup")
        self.assertEqual(self.box.hook_log().count(f"withdrawing-{DRIVE}"), 2)
        self.box.assert_empty()

    def test_failed_undo_is_kept_and_retried(self):
        service = self.up()
        folder = self.box.vault / "sync"
        folder.chmod(0o500)
        self.box.set_mounts(one=None)
        self.assertIn("cannot withdraw sync/rclone.conf", self.box.end(service, status=1))
        self.assertEqual(self.box.files(), ["sync", "sync/rclone.conf"])
        self.box.command("cleanup", status=1)
        folder.chmod(0o700)
        self.box.command("cleanup")
        self.box.assert_empty()

    def kill_at(self, steps):
        """Kill the service before each of these steps, clean up, look."""
        user = self.ssh_key("user")

        def attempt(step):
            box = Host(self, f"kill{step}")
            subprocess.run(["ssh-add", "-q", user], env=box.env, check=True)
            box.set_mounts(one=self.mount)
            service = box.serve(self.mount, BV_KILL=str(step))
            box.wait(lambda: service.poll() is not None or box.hook_log())
            box.set_mounts(one=None)
            service.communicate(timeout=20)
            box.command("cleanup")
            box.assert_empty(keys=[self.public(user)[1]])
            kinds = [h.split("-")[0] for h in box.hook_log()]
            if "arrived" in kinds:
                self.assertIn("withdrawing", kinds[1:], f"step {step}")
            box.stop_agent()
            return service.returncode == -signal.SIGKILL

        with concurrent.futures.ThreadPoolExecutor(3) as pool:
            return list(pool.map(attempt, steps))

    # In parts, so that tests/run.py can run them side by side.
    def test_kill_at_every_step_1(self):
        self.assertTrue(all(self.kill_at(range(1, 17))))

    def test_kill_at_every_step_2(self):
        self.assertTrue(all(self.kill_at(range(17, 33))))

    def test_kill_at_every_step_3(self):
        self.assertTrue(self.kill_at(range(33, 47))[0])

    def test_kill_at_every_step_4(self):
        killed = self.kill_at(range(47, 61))
        self.assertFalse(killed[-1], "there are more steps than were tried")

    def test_key_is_not_added_after_the_service_died(self):
        real = shutil.which("ssh-add")
        self.script("ssh-add", f'case "$*" in *"-q -") touch {self.top}/adding; '
                    f'while [ ! -e {self.top}/go ]; do sleep 0.05; done;; esac\nexec {real} "$@"')
        self.box.set_mounts(one=self.mount)
        service = self.box.serve(self.mount)
        self.box.wait((self.top / "adding").exists)
        service.kill()
        self.box.command("cleanup")
        (self.top / "go").touch()
        time.sleep(0.5)
        self.box.assert_empty()

    def test_unreachable_agent_keeps_the_record(self):
        service = self.up()
        socket = pathlib.Path(self.box.env["SSH_AUTH_SOCK"])
        socket.rename(socket.with_name("hidden"))
        self.box.set_mounts(one=None)
        self.assertIn("cannot be reached", self.box.end(service, status=1))
        self.box.command("cleanup", status=1)
        socket.with_name("hidden").rename(socket)
        self.box.command("cleanup")
        self.box.assert_empty()

    def test_locked_agent_keeps_the_record(self):
        """It shows no key and removes none, but has them all once it is unlocked."""
        service = self.up()
        self.lock_agent("-x")
        self.box.set_mounts(one=None)
        self.assertIn("agent is locked", self.box.end(service, status=1))
        self.box.command("cleanup", status=1)
        self.lock_agent("-X")
        self.assertIn(self.public_blob, self.box.keys())
        self.box.command("cleanup")
        self.box.assert_empty()

    def test_key_that_a_locked_agent_did_not_take(self):
        """It may be there as the user's own: it stays, and nothing is recorded of it."""
        env = {**os.environ, "SSH_AUTH_SOCK": self.box.env["SSH_AUTH_SOCK"]}
        subprocess.run(["ssh-add", "-q", self.top / "backup"], check=True, capture_output=True, env=env)
        self.lock_agent("-x")
        service = self.up()
        self.box.set_mounts(one=None)
        out = self.box.end(service, status=1)               # the key could not be published
        self.assertIn("did not take the key", out)
        self.assertNotIn("cannot withdraw", out)
        self.box.command("cleanup")
        self.lock_agent("-X")
        self.box.command("cleanup")
        self.assertIn(self.public_blob, self.box.keys())

    def test_key_that_the_user_removed(self):
        """An empty agent that is not locked: nothing is left to do, and nothing of ours stays."""
        service = self.up()
        subprocess.run(["ssh-add", "-q", "-D"], check=True, capture_output=True,
                       env={**os.environ, "SSH_AUTH_SOCK": self.box.env["SSH_AUTH_SOCK"]})
        self.box.set_mounts(one=None)
        self.box.end(service)
        self.box.assert_empty()

    def full_memory(self):
        return mock.patch.object(state.Runtime, "write", side_effect=OSError(28, "No space left on device"))

    def left_behind(self):
        """A published file whose service has gone, in this process."""
        runtime = state.Runtime(str(self.state))
        publisher = publishing.Publisher(runtime, state.drive_key(DRIVE))
        publisher._place("file:left/secret", b"S", lambda: publisher._write_file("left/secret", b"S"))
        return runtime, pathlib.Path(runtime.folder)

    def test_note_of_a_crash_does_not_hold_up_a_cleanup(self):
        runtime, folder = self.left_behind()
        with runtime.shared() as shared:
            shared.state["crashed"] = {"0" * 16: ["1", "2", "3"]}
            shared.save()
        with self.full_memory():
            self.run_cli("cleanup")
        self.assertFalse((folder / "left").exists())

    def test_crash_that_cannot_be_noted(self):
        runtime, folder = self.left_behind()
        key = state.drive_key(DRIVE)
        with runtime.shared() as shared:
            shared.state["drives"][key] = {"identity": str(DRIVE), "mountpoint": str(self.mount), "hooks": [],
                                           "mount": watching.mount(str(self.mount)), "pid": 0, "started": ""}
            shared.save()
        with self.full_memory():
            self.run_cli("cleanup", "--drive", key)
        self.assertFalse((folder / "left").exists())

    def test_killed_while_a_variable_is_removed_in_place(self):
        """With a full memory. Nothing of it may stay: no name matches the end of a line."""
        runtime, folder = self.left_behind()
        publisher = publishing.Publisher(runtime, state.drive_key(DRIVE))
        publisher._place("env:A", b"", lambda: publisher._set_variable("A", SECRET))
        with open(folder / "env", "a", encoding="utf-8") as file:
            file.write("MINE=1\n")                  # the user's own

        def killed(*args, **options):
            file = open(*args, **options)
            if args[1:] != ("r+b",):
                return file
            stand_in = mock.MagicMock(wraps=file)
            stand_in.__enter__.return_value = stand_in
            stand_in.__exit__.side_effect = lambda *_: file.close()
            stand_in.truncate.side_effect = KeyboardInterrupt
            return stand_in
        with self.full_memory(), mock.patch.object(publishing, "open", killed, create=True), \
                self.assertRaises(KeyboardInterrupt):
            publisher._set_variable("A", None)
        self.assertEqual((folder / "env").read_text().split(), ["MINE=1"])
        publisher._set_variable("B", "two")
        self.assertEqual((folder / "env").read_text(), 'MINE=1\nB="two"\n')

    def test_links_in_the_runtime_folder_are_not_followed(self):
        outside = self.top / "outside"
        outside.mkdir()
        (outside / "rclone.conf").write_text("the user's")
        self.box.vault.mkdir(mode=0o700)
        (self.box.vault / "sync").symlink_to(outside)
        service = self.up()
        self.box.set_mounts(one=None)
        self.assertIn("is a link", self.box.end(service, status=1))
        self.assertEqual((outside / "rclone.conf").read_text(), "the user's")

    def test_unwritable_state_does_not_keep_secrets(self):
        service = self.up()
        folder = self.box.vault / "state"
        folder.chmod(0o500)
        self.addCleanup(folder.chmod, 0o700)
        self.box.set_mounts(one=None)
        self.box.end(service, status=1)
        self.assertNotIn("sync/rclone.conf", self.box.files())
        self.assertEqual(self.box.keys(), [])
        folder.chmod(0o700)
        self.box.command("cleanup")
        self.box.assert_empty()

    def test_half_written_file_that_stays_does_not_keep_secrets(self):
        """A write failed, and the folder is read-only by now, so its file cannot be removed."""
        service = self.up()
        folder = self.box.vault / "state"
        (folder / "new").write_text("half")
        folder.chmod(0o500)
        self.addCleanup(folder.chmod, 0o700)
        self.box.set_mounts(one=None)
        self.box.end(service, status=1)
        self.assertNotIn("sync/rclone.conf", self.box.files())
        self.assertEqual(self.box.keys(), [])
        folder.chmod(0o700)
        self.box.command("cleanup")
        self.assertFalse((folder / "new").exists())
        self.box.assert_empty()

    def test_leftover_hook_does_not_delay_our_departure(self):
        self.hooks('echo arrived-$1 >>$HOOKLOG', 'echo withdrawing-$1 >>$HOOKLOG; '
                   f'case $1 in SER123*) while [ ! -e {self.top}/go ]; do sleep 0.05; done;; esac')
        mount = self.second(dest="other")
        first = self.up()
        first.kill()
        first.wait()
        second = self.up("two", mount)
        self.box.wait(lambda: f"withdrawing-{DRIVE}" in self.box.hook_log())
        start = time.monotonic()
        self.box.set_mounts(two=None)
        self.box.wait(lambda: "other" not in self.box.files(), 25)
        self.box.end(second)
        self.assertLess(time.monotonic() - start, 5)
        (self.top / "go").touch()
        self.box.command("cleanup")
        self.box.assert_empty()

    def test_arrival_while_a_cleanup_holds_the_drive(self):
        self.hooks('echo arrived-$1 >>$HOOKLOG', 'echo withdrawing-$1 >>$HOOKLOG; '
                   f'while [ ! -e {self.top}/go ]; do sleep 0.05; done')
        first = self.up()
        first.kill()
        first.wait()
        cleaning = subprocess.Popen([sys.executable, LAUNCHER, "cleanup"], env=self.box.env,
                                    stdout=subprocess.PIPE, text=True)
        self.box.wait(lambda: len(self.box.hook_log()) == 2)
        service = self.box.serve(self.mount)
        time.sleep(0.6)
        self.assertIsNone(service.poll())
        (self.top / "go").touch()
        self.assertNotIn("some things", cleaning.communicate(timeout=10)[0])
        self.assertEqual(cleaning.returncode, 0)
        self.box.wait(lambda: len(self.box.hook_log()) == 3)
        self.box.set_mounts(one=None)
        self.box.end(service)
        self.box.assert_empty()

    def test_drive_that_comes_back_is_not_waited_for(self):
        self.hooks('echo arrived-$1 >>$HOOKLOG', 'echo withdrawing-$1 >>$HOOKLOG; sleep 1')
        first = self.up()
        cleaning = subprocess.Popen([sys.executable, LAUNCHER, "cleanup"], env=self.box.env,
                                    stdout=subprocess.PIPE, text=True)
        self.box.wait(lambda: len(self.box.hook_log()) == 2)
        second = self.box.serve(self.mount)
        self.assertNotIn("some things", cleaning.communicate(timeout=15)[0])    # either may be first
        self.assertEqual(cleaning.returncode, 0)
        self.box.end(first)
        self.box.wait(lambda: len(self.box.hook_log()) == 3)
        self.box.set_mounts(one=None)
        self.box.end(second)
        self.box.assert_empty()

    def test_cleanup_says_that_a_drive_came_in_meanwhile(self):
        out = io.StringIO()
        with mock.patch.dict(os.environ, self.box.env), contextlib.redirect_stdout(out), \
                mock.patch.object(state.Runtime, "locked_drives", side_effect=[set(), {"x"}]):
            self.assertEqual(cli.main(["cleanup"]), 0)
        self.assertIn("came in meanwhile", out.getvalue())

    def test_no_further_arrived_hook_after_the_departure(self):
        config = self.config / "config.toml"
        self.hooks(f"echo arrived-$1 >>$HOOKLOG; while [ ! -e {self.top}/go ]; do sleep 0.01; done",
                   "true")
        config.write_text(config.read_text() + '[[hook]]\nwhen = "arrived"\n'
                          'run = ["sh", "-c", "echo late >>$HOOKLOG"]\n')
        service = self.up()
        self.box.set_mounts(one=None)
        (self.top / "go").touch()
        self.box.end(service)
        self.assertNotIn("late", self.box.hook_log())

    def test_service_leaves_the_drives_folder(self):
        self.box.set_mounts(one=self.mount)
        service = subprocess.Popen([sys.executable, LAUNCHER, "serve", "."], cwd=self.mount,
                                   env=self.box.env, stderr=subprocess.PIPE, text=True)
        self.box.services.append(service)
        self.box.wait(self.box.hook_log)
        self.assertEqual(os.readlink(f"/proc/{service.pid}/cwd"), "/")
        self.box.set_mounts(one=None)
        self.box.end(service)

    # -- sleeping and waking up: the same mount, but its disk is numbered anew --------
    def mounts_known(self):
        data = json.loads((self.box.vault / "state/shared.json").read_text())
        return [d["mount"][2] for d in data["drives"].values()]

    def test_sleep_with_the_drive(self):
        service = self.up()
        before, log = self.box.files(), self.box.hook_log()
        for number in ("39", "40"):
            self.box.disk_sequence(number)
            self.box.wait(lambda n=number: service.poll() is not None
                          or self.mounts_known() == [n])
            self.assertIsNone(service.poll())
        self.assertEqual((self.box.files(), self.box.hook_log()), (before, log))
        second = self.box.serve(self.mount)             # finds that it is served already
        self.box.end(second)
        self.assertEqual(self.box.hook_log(), log)
        self.box.set_mounts(one=None)
        self.box.end(service)
        self.box.assert_empty()

    def test_drive_swapped_or_not_recognised_after_sleep(self):
        for other in (SECOND, drive.Identity("SER123", "BEEF-0001"), drive.Identity("SER123", "")):
            with self.subTest(other=other):
                service = self.up()
                self.set_drives((self.mount, other))
                self.box.disk_sequence("39")
                self.box.end(service)
                self.box.assert_empty()
                self.set_drives((self.mount, DRIVE))
                self.box.disk_sequence("38")
                self.box.hooks.write_text("")

    def test_drive_pulled_during_sleep(self):
        service = self.up()
        self.box.disk_sequence("")
        start = time.monotonic()
        self.box.end(service)
        self.assertLess(time.monotonic() - start, 1)    # no time to settle
        self.box.assert_empty()

    def test_drive_not_recognised_at_once_after_sleep(self):
        service = self.up()
        log = self.box.hook_log()
        self.set_drives((self.mount, drive.Identity("SER123", "")))     # udev is not ready
        self.box.disk_sequence("39")
        time.sleep(0.4)
        self.set_drives((self.mount, DRIVE))
        self.box.wait(lambda: service.poll() is not None or self.mounts_known() == ["39"])
        self.assertIsNone(service.poll())
        self.assertEqual(self.box.hook_log(), log)
        self.box.set_mounts(one=None)
        self.box.end(service)

    def test_drive_sealed_elsewhere_during_sleep(self):
        service = self.up()
        count = len(self.box.hook_log())
        self.seal()
        self.box.disk_sequence("39")
        self.box.wait(lambda: len(self.box.hook_log()) == count + 2)
        self.assertIsNone(service.poll())
        self.box.set_mounts(one=None)
        self.box.end(service)

    def test_invalid_configuration_does_not_keep_secrets(self):
        service = self.up()
        service.kill()
        service.wait()
        (self.config / "config.toml").write_text("[host")
        self.assertIn("LEFT BEHIND", self.box.command("status"))
        self.box.command("cleanup", "--drive", state.drive_key(DRIVE))      # as systemd does
        self.assertEqual((self.box.files(), self.box.keys()), ([], []))
        self.box.set_mounts(one=None)
        self.box.command("cleanup")
        self.box.assert_empty()

    def test_unreadable_key_record_keeps_only_the_keys(self):
        service, path = self.up(), self.top / "host/state/boundvault/keys.json"
        good = path.read_bytes()
        for damaged in (b"{", good.replace(b'"format": 1', b'"format": 2')):
            path.write_bytes(damaged)
            self.box.wait(lambda: service.poll() is None)
        self.box.set_mounts(one=None)
        self.assertIn("SSH keys", self.box.end(service, status=1))
        self.assertEqual((self.box.files(), self.box.keys()), ([], [self.public_blob]))
        self.assertEqual(path.read_bytes(), damaged)        # not replaced by an empty one
        self.assertIn("SSH keys", self.failing("cleanup"))
        self.assertIn("SSH keys", json.loads(self.box.command("status", "--json"))["ssh_keys_problem"])
        second = self.box.serve(self.mount)                 # the rest is still published
        self.box.set_mounts(one=self.mount)
        self.box.wait(lambda: "sync/rclone.conf" in self.box.files())
        time.sleep(1)
        self.box.set_mounts(one=None)
        self.assertLessEqual(self.box.end(second, status=1).count("SSH keys"), 3)
        self.assertEqual((self.box.files(), path.read_bytes()), ([], damaged))
        path.write_bytes(good)
        self.box.command("cleanup")
        self.box.assert_empty()

    def failing(self, *argv):
        done = subprocess.run([sys.executable, LAUNCHER, *argv], env=self.box.env, text=True,
                              capture_output=True, timeout=30)
        self.assertEqual(done.returncode, 1, done.stdout + done.stderr)
        return done.stdout + done.stderr

    def test_unreadable_state_does_not_keep_secrets(self):
        outside = self.top / "outside"
        self.write(outside / "mine", b"the user's")
        for alive in (False, True):
            with self.subTest(alive=alive):
                self.box.hooks.write_text("")
                service = self.up()
                if not alive:
                    service.kill()
                    service.wait()
                else:                               # its last save would undo the damage
                    self.box.wait(lambda: json.loads(self.box.command("status", "--json"))
                                  ["drives"][0]["ready"])
                (self.box.vault / "link").symlink_to(outside)
                (self.box.vault / "state/shared.json").write_text("{")
                self.box.set_mounts(one=None)
                if alive:
                    service.communicate(timeout=20)
                self.assertIn("damaged", self.failing("cleanup", "--drive",
                                                      state.drive_key(DRIVE)))
                self.assertEqual((self.box.files(), self.box.keys()), ([], []))
                self.assertEqual((outside / "mine").read_text(), "the user's")
                self.box.command("cleanup")
                self.box.assert_empty()

    def test_cleanup_of_a_damaged_state_while_a_service_runs(self):
        """Else it would publish everything again while the cleanup waits for it."""
        for keys in (True, False):              # an SSH key is recorded elsewhere too
            with self.subTest(keys=keys):
                self.box.env["BV_INTERVAL"] = "2"   # the cleanup is there first
                if not keys:
                    path = self.root / "bundles/cloud/bundle.toml"
                    path.write_text(path.read_text().rpartition("[[item]]")[0])
                    (path.parent / "key").unlink()
                    self.seal()
                self.box.hooks.write_text("")
                service = self.up()
                self.box.wait(lambda: self.shown()["ready"])
                time.sleep(0.3)
                (self.box.vault / "state/shared.json").write_text("{")
                self.assertIn("damaged", self.failing("cleanup"))
                service.communicate(timeout=5)      # it lets go of the drive just before it ends
                self.box.assert_empty()
                self.box.command("cleanup")
                self.box.set_mounts(one=None)

    def test_service_of_another_drive_is_refused(self):
        self.box.set_mounts(one=self.mount)
        service = self.box.serve(self.mount, "--drive", state.drive_key(SECOND))
        self.assertIn("another drive", self.box.end(service, status=1))
        self.assertEqual(self.box.hook_log(), [])
        self.box.assert_empty()
        service = self.box.serve(self.mount, "--drive", state.drive_key(DRIVE))
        self.box.wait(self.box.hook_log)
        self.box.set_mounts(one=None)
        self.box.end(service)

    def test_program_whose_helper_does_not_let_go(self):
        self.script("slow", "setsid sleep 6 &\nsleep 6")
        start = time.monotonic()
        with self.assertRaisesRegex(Refused, "did not finish"):
            child.run(["slow"], timeout=0.5)
        self.assertLess(time.monotonic() - start, 5)

    def test_state_of_another_version(self):
        service = self.up()
        self.box.set_mounts(one=None)
        self.box.end(service)
        path = self.box.vault / "state/shared.json"
        path.write_text(json.dumps({**json.loads(path.read_text()), "format": 2}))
        self.box.command("status", status=1)


if __name__ == "__main__":
    unittest.main()
