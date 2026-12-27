# SPDX-License-Identifier: GPL-3.0-or-later
"""Starting by itself: login sessions, the desktop, the keyring, systemd, udevmon."""
import json
import os
import pathlib
import re
import shutil
import signal
import subprocess
import time
import unittest

from helpers import DRIVE, SECRET, World
from test_publish import Published

from boundvault import child, sessions, state, target

UDEVMON = shutil.which("udevmon")
ARRIVED, WITHDRAWING = f"arrived-{DRIVE}", f"withdrawing-{DRIVE}"


class Session(Published):
    """With login sessions and a user manager that a test controls."""

    def setUp(self):
        super().setUp()
        self.session = self.top / "session"
        self.box.env["BV_SESSION"] = str(self.session)
        self.login("tty")
        self.patience(20)

    def login(self, kind):
        """"" is logged out."""
        new = self.top / "session.new"
        new.write_text(kind)
        new.replace(self.session)

    def patience(self, seconds):
        path = self.config / "config.toml"
        lines = [f"wait = {seconds}" if line.startswith("wait = ") else line
                 for line in path.read_text().splitlines()]
        path.write_text("\n".join(lines) + "\n")

    def manager(self, text):
        """What the user manager says its variables are, now."""
        new = self.top / "variables.new"
        new.write_text(text)
        new.replace(self.top / "variables")
        self.script("systemctl", f"cat {self.top}/variables")

    def leave(self, service, status=0):
        self.box.set_mounts(one=None)
        err = self.box.end(service, status)
        self.box.assert_empty()
        return err


class Login(Session):
    # -- login and logout --------------------------------------------------------
    def test_logout_withdraws_and_login_publishes_again(self):
        service = self.up()
        for turn in (1, 2):
            self.login("")
            self.box.wait(lambda n=turn: self.box.hook_log().count(WITHDRAWING) == n
                          and not self.box.files() and not self.box.keys())
            self.box.assert_empty()
            time.sleep(0.3)
            self.assertIsNone(service.poll())
            self.assertEqual(self.box.files(), [])
            self.login("tty")
            self.box.wait(lambda n=turn: self.box.hook_log().count(ARRIVED) == n + 1)
            self.assertEqual(self.box.keys(), [self.public_blob])
        self.leave(service)

    def test_nothing_is_published_before_a_login(self):
        self.login("")
        self.box.set_mounts(one=self.mount)
        service = self.box.serve(self.mount)
        time.sleep(1)
        self.assertEqual((self.box.hook_log(), self.box.files()), ([], []))
        self.login("tty")
        self.box.wait(lambda: self.box.hook_log() == [ARRIVED])
        self.leave(service)

    def test_departure_and_stop_while_logged_out(self):
        service = self.up()
        self.login("")
        self.box.wait(lambda: WITHDRAWING in self.box.hook_log())
        self.leave(service)
        self.box.set_mounts(one=self.mount)
        service = self.box.serve(self.mount)
        status = pathlib.Path(f"/proc/{service.pid}/status")
        self.box.wait(lambda: int(re.search(r"SigCgt:\s*(\w+)", status.read_text())[1], 16)
                      >> signal.SIGTERM - 1 & 1)            # it has started so far
        time.sleep(0.3)
        service.send_signal(signal.SIGTERM)
        self.box.end(service)
        self.assertEqual(self.box.hook_log(), [ARRIVED, WITHDRAWING])

    def test_cleanup_stops_a_service_that_waits_for_a_login(self):
        self.login("")
        self.box.set_mounts(one=self.mount)
        service = self.box.serve(self.mount)
        self.box.wait(lambda: any((self.box.vault / "locks").glob("[0-9a-f]" * 16)))
        time.sleep(0.5)
        self.assertIsNone(service.poll())
        self.assertIn("nothing is published", self.box.command("cleanup"))
        self.box.end(service)
        self.login("tty")
        self.box.assert_empty()

    def test_never_another_process_with_the_same_id(self):
        with subprocess.Popen(["sleep", "30"]) as process:
            self.assertFalse(child.terminate(process.pid, "1"))
            self.assertIsNone(process.poll())
            started = child.start_time(process.pid)
            self.assertTrue(child.terminate(process.pid, started))
            self.assertEqual(process.wait(5), -signal.SIGTERM)
        self.assertFalse(child.terminate(process.pid, started))

    def test_real_sessions_can_be_asked(self):
        asked = sessions.Sessions()
        self.assertIsInstance(asked.open(), bool)
        self.assertLessEqual(asked.graphical(), asked.open())
        asked.flush()
        asked.close()

    # -- the desktop ---------------------------------------------------------------
    def test_agent_that_starts_late(self):
        self.manager("LANG=C")
        self.box.set_mounts(one=self.mount)
        service = self.box.serve(self.mount)
        self.box.wait(lambda: "env" in self.box.files())
        time.sleep(0.5)
        self.assertEqual((self.box.keys(), self.box.hook_log()), ([], []))
        self.manager(f"SSH_AUTH_SOCK={self.box.env['SSH_AUTH_SOCK']}")
        self.box.wait(lambda: self.box.hook_log() == [ARRIVED])
        self.assertEqual(self.box.keys(), [self.public_blob])
        self.leave(service)

    def test_graphical_login_is_awaited_before_choosing_the_agent(self):
        other = self.top / "other-agent"
        agent = subprocess.Popen(["ssh-agent", "-D", "-a", other], stdout=subprocess.DEVNULL)
        self.addCleanup(agent.wait)
        self.addCleanup(agent.kill)
        self.box.wait(other.exists)
        self.login("x11")
        self.manager(f"SSH_AUTH_SOCK={other}")
        self.box.set_mounts(one=self.mount)
        service = self.box.serve(self.mount)
        time.sleep(1)
        self.assertEqual(self.box.files(), [])
        self.manager(f"DISPLAY=:0\nSSH_AUTH_SOCK={self.box.env['SSH_AUTH_SOCK']}")
        self.box.wait(lambda: self.box.hook_log() == [ARRIVED])
        self.assertEqual(self.box.keys(), [self.public_blob])
        self.leave(service)

    def other_agent(self, name):
        """Another SSH agent; returns its socket and a function listing its keys."""
        socket = self.top / name
        agent = subprocess.Popen(["ssh-agent", "-D", "-a", socket], stdout=subprocess.DEVNULL)
        self.addCleanup(agent.wait)
        self.addCleanup(agent.kill)
        self.box.wait(socket.exists)

        def keys():
            done = subprocess.run(["ssh-add", "-L"], capture_output=True, text=True,
                                  env={**os.environ, "SSH_AUTH_SOCK": str(socket)})
            return [line.split()[1] for line in done.stdout.splitlines()
                    if line.startswith("ssh-")]
        return socket, keys

    def test_new_login_while_the_old_variables_are_still_there(self):
        new, new_keys = self.other_agent("new-agent")
        self.hooks("echo arrived-$1 $SSH_AUTH_SOCK >>$HOOKLOG", "true")
        old = self.box.env["SSH_AUTH_SOCK"]
        self.login("x11")
        self.manager(f"DISPLAY=:0\nSSH_AUTH_SOCK={old}")
        self.box.set_mounts(one=self.mount)
        service = self.box.serve(self.mount)
        self.box.wait(lambda: self.box.hook_log() == [ARRIVED, old])
        self.login("")
        self.box.wait(lambda: not self.box.files() and not self.box.keys())
        self.login("x11")                               # the old agent still runs
        time.sleep(1)
        self.assertEqual((self.box.files(), self.box.keys()), ([], []))
        self.manager(f"DISPLAY=:0\nSSH_AUTH_SOCK={new}")
        self.box.wait(lambda: self.box.hook_log()[2:] == [ARRIVED, str(new)])
        self.assertEqual((self.box.keys(), new_keys()), ([], [self.public_blob]))
        self.leave(service)
        self.assertEqual(new_keys(), [])

    def test_logout_does_not_wait_for_the_user_manager(self):
        self.hooks("echo arrived-$1 >>$HOOKLOG", "true")
        config = self.config / "config.toml"            # nothing to run at the logout
        config.write_text("[[hook]]".join(config.read_text().split("[[hook]]")[:2]))
        service = self.up()
        for name in ("systemctl", "busctl"):        # all questions share 2 seconds
            self.script(name, "sleep 5")
        self.login("")
        self.box.wait(lambda: not self.box.files() and not self.box.keys(), 4.5)
        self.stopping()
        self.leave(service)

    def stopping(self, *when):
        """systemctl says so from the moment `self.top/stop` exists."""
        self.script("busctl", f"[ -e {self.top}/prepare ] && echo b true || echo b false")
        self.script("systemctl", f"""case "$*" in
            "{' '.join(when)}") [ -e {self.top}/stop ] && echo stopping || echo running;;
            *is-system-running) echo running;;
            *) echo "SSH_AUTH_SOCK=$SSH_AUTH_SOCK";;
            esac""")

    def test_shutdown_keeps_the_contents_until_our_turn(self):
        for turn, when in enumerate((["is-system-running"], ["--user", "is-system-running"]), 1):
            with self.subTest(when):
                (self.top / "stop").unlink(missing_ok=True)
                self.stopping(*when)
                self.login("tty")
                service = self.up(arrivals=turn)
                before = self.box.files(), self.box.keys()
                self.assertEqual(before[1], [self.public_blob])
                (self.top / "stop").touch()
                self.login("")
                self.box.wait(lambda n=turn: self.box.hook_log().count(WITHDRAWING) == n)
                time.sleep(1)
                self.assertEqual((self.box.files(), self.box.keys()), before)
                service.send_signal(signal.SIGTERM)
                self.box.end(service)
                self.box.assert_empty()
                self.assertEqual(self.box.hook_log(), [ARRIVED, WITHDRAWING] * turn)

    def test_delayed_shutdown_and_one_that_is_called_off(self):
        self.stopping()
        service = self.up()
        (self.top / "prepare").touch()              # systemd itself is still running
        self.login("")
        self.box.wait(lambda: WITHDRAWING in self.box.hook_log())
        time.sleep(1)
        self.assertIn("sync/rclone.conf", self.box.files())
        self.script("busctl", "exit 1")             # no answer: it may still be coming
        self.script("systemctl", "exit 1")
        time.sleep(6)
        self.assertIn("sync/rclone.conf", self.box.files())
        (self.top / "prepare").unlink()
        self.stopping()
        self.box.wait(lambda: not self.box.files() and not self.box.keys())
        self.login("tty")
        self.box.wait(lambda: self.box.hook_log() == [ARRIVED, WITHDRAWING, ARRIVED])
        self.leave(service)

    def test_shutdown_that_begins_while_the_hooks_run(self):
        self.stopping("--user", "is-system-running")
        self.hooks("echo arrived-$1 >>$HOOKLOG",
                   f"touch {self.top}/stop; echo withdrawing-$1 >>$HOOKLOG")
        service = self.up()
        self.login("")
        self.box.wait(lambda: WITHDRAWING in self.box.hook_log())
        time.sleep(1)
        self.assertIn("sync/rclone.conf", self.box.files())
        self.box.set_mounts(one=None)               # the drive goes first after all
        self.box.end(service)
        self.box.assert_empty()

    def test_new_login_with_the_same_variables(self):
        self.login("x11")
        self.manager(f"DISPLAY=:0\nSSH_AUTH_SOCK={self.box.env['SSH_AUTH_SOCK']}")
        service = self.up()
        self.login("")
        self.box.wait(lambda: not self.box.files() and not self.box.keys())
        self.login("x11")
        self.box.wait(lambda: self.box.hook_log().count(ARRIVED) == 2)
        self.assertEqual(self.box.keys(), [self.public_blob])
        self.leave(service)

    def test_key_follows_the_desktop_to_another_agent(self):
        new, new_keys = self.other_agent("new-agent")
        self.manager(f"SSH_AUTH_SOCK={self.box.env['SSH_AUTH_SOCK']}")
        service = self.up()
        self.assertEqual(self.box.keys(), [self.public_blob])
        self.manager(f"SSH_AUTH_SOCK={new}")
        self.box.wait(lambda: new_keys() == [self.public_blob] and not self.box.keys())
        self.assertEqual(self.box.hook_log(), [ARRIVED])        # not another arrival
        self.assertIn("sync/rclone.conf", self.box.files())
        self.leave(service)
        self.assertEqual(new_keys(), [])

    def test_key_goes_to_the_agent_that_comes_after_a_locked_one(self):
        new, new_keys = self.other_agent("new-agent")
        self.lock_agent("-x")
        self.manager(f"SSH_AUTH_SOCK={self.box.env['SSH_AUTH_SOCK']}")
        service = self.up()
        self.manager(f"SSH_AUTH_SOCK={new}")
        self.box.wait(lambda: new_keys() == [self.public_blob])
        self.lock_agent("-X")
        self.assertEqual(self.box.keys(), [])
        self.leave(service)
        self.assertEqual(new_keys(), [])

    def test_desktop_is_awaited_for_a_hook_alone(self):
        self.drive([])
        self.seal()
        self.hooks("echo arrived-$1 $DISPLAY >>$HOOKLOG", "true")
        self.login("x11")
        self.manager("LANG=C")
        self.box.set_mounts(one=self.mount)
        service = self.box.serve(self.mount)
        time.sleep(1)
        self.assertEqual(self.box.hook_log(), [])
        self.manager("DISPLAY=:5")
        self.box.wait(lambda: self.box.hook_log() == [ARRIVED, ":5"])
        self.leave(service)

    def test_desktop_that_never_comes(self):
        self.patience(1)
        self.login("x11")
        self.manager(f"SSH_AUTH_SOCK={self.box.env['SSH_AUTH_SOCK']}")
        self.leave(self.up())

    # -- the keyring -----------------------------------------------------------------
    def keyring(self, answer):
        """answer: "unlocked", "locked", "empty" or "" (not running)."""
        new = self.top / "keyring.new"
        new.write_text(answer)
        new.replace(self.top / "keyring")
        self.script("busctl", f"""printf '%s\\n' "$*" >>{self.top}/busctl.log
case $(cat {self.top}/keyring) in
unlocked) echo '{{"type":"aoao","data":[["/item/1"],[]]}}';;
locked) echo '{{"type":"aoao","data":[[],["/item/1"]]}}';;
empty) echo '{{"type":"aoao","data":[[],[]]}}';;
*) exit 1;; esac""")
        self.script("secret-tool", f"echo \"$*\" >>{self.top}/secret-tool.log; "
                                   f"cat {self.top}/host.key")
        path = self.config / "config.toml"
        path.write_text(path.read_text().replace(
            f'type = "file"\npath = "{self.top}/host.key"',
            'type = "secretservice"\nattributes = {application = "boundvault", '
            'host = "{hostname}"}'))

    def test_key_from_the_keyring_once_it_is_unlocked(self):
        self.keyring("")
        self.box.set_mounts(one=self.mount)
        service = self.box.serve(self.mount)
        self.box.wait((self.top / "busctl.log").exists)
        self.keyring("locked")
        time.sleep(1)
        self.assertEqual(self.box.files(), [])
        self.assertFalse((self.top / "secret-tool.log").exists())   # it would ask the user
        self.keyring("unlocked")
        self.box.wait(lambda: self.box.hook_log() == [ARRIVED])
        self.assertIn(f"host {os.uname().nodename}", (self.top / "secret-tool.log").read_text())
        self.leave(service)

    def test_key_that_the_keyring_does_not_give(self):
        for answer, text in (("empty", "does not have it"), ("locked", "is locked"),
                             ("", "is not running")):
            with self.subTest(answer=answer):
                self.patience(0)
                self.keyring(answer)
                count = self.box.hook_log().count(ARRIVED)
                service = self.up(arrivals=count + 1)
                self.assertEqual(self.box.files(), [])
                self.assertIn(text, self.leave(service))

    # -- notifications ------------------------------------------------------------------
    def test_problems_are_shown_on_the_desktop(self):
        self.patience(0)
        self.bundle_file().write_bytes(b"x")
        shown = self.top / "shown"
        self.script("busctl", "echo 'b true'")
        self.script("notify-send", f'printf "%s\\n" "$@" >>{shown}')
        self.box.set_mounts(one=self.mount)
        service = self.box.serve(self.mount, "--notify")
        self.box.wait(lambda: shown.exists() and "damaged" in shown.read_text())
        self.assertNotIn(SECRET, shown.read_text())
        self.leave(service)
        shown.unlink()
        self.leave(self.up(arrivals=2))
        self.assertFalse(shown.exists())            # not without --notify

    # -- after a service of systemd ended -------------------------------------------------
    def test_cleanup_of_one_drive(self):
        key = state.drive_key(DRIVE)
        service = self.up()
        self.box.command("cleanup", "--drive", key)     # its service has the lock: not ours
        self.assertIn("env", self.box.files())
        service.kill()
        service.wait()
        self.box.command("cleanup", "--drive", "0" * 16)
        self.assertIn("env", self.box.files())
        self.box.command("cleanup", "--drive", key)
        self.assertEqual((self.box.files(), self.box.keys()), ([], []))
        self.box.command("cleanup")                     # it is not coming back
        self.box.assert_empty()


class Starting(World):
    def setUp(self):
        super().setUp()
        self.calls = self.top / "calls"
        self.script("systemd-run", f'printf "%s\\n" "$@" >>{self.calls}; exit ${{BV_FAIL:-0}}')

    def start(self, path):
        self.calls.write_text("")
        status, out = self.run_cli(path)
        self.assertEqual((status, out), (0, ""))
        return self.calls.read_text().splitlines()

    def test_not_sealed_is_nothing_to_do(self):
        self.assertEqual(self.start(self.mount), [])
        self.seal()
        self.mount.chmod(0)
        self.addCleanup(self.mount.chmod, 0o700)
        self.assertEqual(self.start(self.mount), [])
        self.assertEqual(self.start(self.key), [])      # a file can be a mountpoint too

    def test_service_of_a_sealed_drive(self):
        config = self.config / "config.toml"
        config.write_text(config.read_text() + '[[hook]]\nwhen = "withdrawing"\nrun = ["true"]\ntimeout = 100\n')
        self.seal()
        arguments = self.start(self.mount)
        self.assertEqual(arguments[-5:], ["serve", "--notify", "--drive", state.drive_key(DRIVE),
                                          str(self.mount)])
        for wanted in ("--no-block", "--property=TimeoutStopSec=260",
                       "--property=Before=boundvault.target",
                       "--property=Wants=boundvault.target", "--property=LimitCORE=0"):
            self.assertIn(wanted, arguments)
        os.environ.pop("XDG_STATE_HOME")
        self.assertIn(f"--setenv=XDG_STATE_HOME={os.environ['HOME']}/.local/state",
                      self.start(self.mount))
        units = {a for _ in range(2) for a in self.start(self.mount) if a.startswith("--unit=")}
        self.assertEqual(len(units), 2)
        os.environ["BV_FAIL"] = "1"
        self.refused("start", "cannot start")

    def test_time_to_stop(self):
        folder = self.config / "actions.d"
        for name in ("one", "two"):
            self.write(folder / f"{name}.toml", 'withdrawing = ["/bin/true"]\ntimeout = 100\n')
        self.seal()
        arguments = self.start(self.mount)
        self.assertFalse([a for a in arguments if "After" in a])    # would close a loop
        self.assertIn("--property=TimeoutStopSec=460", arguments)

    def test_dollar_in_the_path(self):
        odd = self.top / "a $HOME b"
        self.mount.rename(odd)
        self.mount = odd
        self.set_drives((odd, DRIVE))
        self.seal()
        self.assertEqual(self.start(odd)[-1], str(odd).replace("$", "$$"))

    def test_target_file(self):
        self.script("systemctl", f'echo "$*" >>{self.calls}')
        self.script("udevmon", 'case "$*" in *version*) echo \'{"features": ["apply", '
                    '"list-json", "dropin-owner"]}\';; *list*) echo "[]";; esac')
        path = self.config.parent / "systemd/user/boundvault.target"

        def run(*words, status=0):
            result = self.run_cli("udevmon", *words)
            self.assertEqual(result[0], status, result[1])
            return result[1]
        self.assertIn("+StopWhenUnneeded=yes", run("install", "--dry-run"))
        self.assertFalse(path.exists() or self.calls.exists())
        run("install")
        self.assertIn("StopWhenUnneeded=yes", path.read_text())
        self.assertNotIn("[Install]", path.read_text())
        self.assertIn("up to date", run("install"))
        self.assertEqual(self.calls.read_text().count("daemon-reload"), 1)
        run("remove")
        self.assertFalse(path.exists())
        self.assertIn("stop boundvault.target", self.calls.read_text().splitlines()[-1])
        path.write_text("[Unit]\n")
        for word in ("install", "remove"):
            self.assertIn("not made by boundvault", run(word, status=1))
        self.assertEqual(path.read_text(), "[Unit]\n")

    def test_remove_without_udevmon(self):
        self.script("systemctl", "true")
        path = self.config.parent / "systemd/user/boundvault.target"
        path.parent.mkdir(parents=True)
        path.write_bytes(target.TEXT)
        (self.bin / "udevmon").unlink()
        for name in ("lsblk", "sh", "true", "systemctl"):       # and no udevmon
            if not (self.bin / name).exists():
                (self.bin / name).symlink_to(shutil.which(name))
        os.environ["PATH"] = str(self.bin)
        status, out = self.run_cli("udevmon", "remove", "--dry-run")
        self.assertEqual((status, path.exists()), (0, True), out)
        status, out = self.run_cli("udevmon", "remove")
        self.assertEqual((status, path.exists()), (0, False), out)
        self.assertIn("udevmon is not installed", out)
        self.assertEqual(self.run_cli("udevmon", "install")[0], 1)
        self.assertFalse(path.exists())             # nothing half done

    def test_old_udevmon(self):
        self.script("systemctl", "true")
        for body in ("echo '{\"features\": [\"apply\"]}'", "exit 2", "echo x"):
            self.script("udevmon", body)
            status, out = self.run_cli("udevmon", "install")
            self.assertEqual(status, 1)
            self.assertIn("too old", out)

    @unittest.skipUnless(UDEVMON, "needs udevmon")
    def test_udevmon_action(self):
        self.script("udevmon", f'exec {UDEVMON} "$@"')      # with its own configuration
        self.script("systemctl", "true")
        folder = self.top / "udevmon"
        (folder / "config.d").mkdir(parents=True, mode=0o700)
        main = folder / "config.toml"
        self.write(main, "")
        folder.chmod(0o700)

        def actions():
            done = subprocess.run(["udevmon", "--config", main, "actions", "list", "--json"],
                                  capture_output=True, check=True, timeout=30)
            return json.loads(done.stdout)

        def run(*words):
            status, out = self.run_cli("udevmon", *words, "--config", main)
            self.assertEqual(status, 0, out)
            return out
        self.assertIn("boundvault", run("install", "--dry-run"))
        self.assertEqual(actions(), [])
        for _ in range(2):                          # again replaces it
            run("install")
            [action] = actions()
            self.assertEqual((action["name"], sorted(action["on"])),
                             ("boundvault", ["mounted", "startup"]))
        run("remove")
        self.assertEqual(actions(), [])
        self.assertIn("no action", run("remove"))


if __name__ == "__main__":
    unittest.main()
