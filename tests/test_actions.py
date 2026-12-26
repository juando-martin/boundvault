# SPDX-License-Identifier: GPL-3.0-or-later
"""Actions that a drive names and the computer defines, and what programs read."""
import json
import os
import pathlib
import signal
import subprocess
import sys
import time
import unittest

from helpers import DRIVE, SECRET, World, documented
from test_publish import LAUNCHER
from test_service import Session

from boundvault import publishing, state

KEY = state.drive_key(DRIVE)


class Actions(Session):
    def setUp(self):
        super().setUp()
        self.config_file = self.config / "config.toml"
        self.config_file.write_text(self.config_file.read_text().split("[[hook]]")[0])
        self.patience(0)
        self.manager(f"SSH_AUTH_SOCK={self.box.env['SSH_AUTH_SOCK']}\nDISPLAY=:7")
        for when in ("up", "down"):
            self.script(when, f'echo {when}-$2 >>$HOOKLOG')
        self.register()
        self.seal_with("sync")

    def register(self, name="sync", status=0, **changes):
        data = {"arrived": [f"{self.bin}/up", "{drive_id}", "{reason}"],
                "withdrawing": [f"{self.bin}/down", "{drive_id}", "{reason}"], **changes}
        return self.program("action", "add", name, status=status, data=json.dumps(data))[1]

    def program(self, *argv, status=0, data=""):
        """(stdout, stderr) of the command, run as another program would."""
        done = subprocess.run([sys.executable, LAUNCHER, *argv], env=self.box.env, text=True,
                              capture_output=True, timeout=30, input=data)
        self.assertEqual(done.returncode, status, done.stdout + done.stderr)
        self.assertNotIn(SECRET, done.stdout + done.stderr)
        return done.stdout, done.stderr

    def json(self, *argv, status=0):
        return documented(self.program(*argv, "--json", status=status)[0])

    def ready(self):
        return any(d["ready"] for d in self.json("status")["drives"])

    def seal_with(self, *actions, bundles=("cloud",)):
        self.drive(list(bundles), actions=actions)
        self.seal()

    def logged(self, *lines, seconds=15):
        try:
            self.box.wait(lambda: self.box.hook_log() == list(lines), seconds)
        except AssertionError:
            self.fail(f"{self.box.hook_log()} is not {list(lines)}")

    def arrive(self):
        self.box.set_mounts(one=self.mount)
        return self.box.serve(self.mount)

    def look_again(self):
        self.box.end(self.box.serve(self.mount))

    def crash(self, service):
        service.kill()
        service.wait()

    # -- order and reasons ---------------------------------------------------------
    def test_files_are_there_for_the_whole_time(self):
        for when in ("up", "down"):
            self.script(when, f"cmp $XDG_RUNTIME_DIR/boundvault/sync/rclone.conf {self.root}"
                              f"/bundles/cloud/rclone.conf && echo {when}-$2-$1-$DISPLAY >>$HOOKLOG")
        service = self.arrive()
        self.logged(f"up-mounted-{DRIVE}-:7")
        self.manager("DISPLAY=:8")                  # as it is when the action starts
        self.leave(service)
        self.logged(f"up-mounted-{DRIVE}-:7", f"down-unmounted-{DRIVE}-:8")

    def test_reasons_of_logout_and_stop(self):
        service = self.arrive()
        self.logged("up-mounted")
        self.login("")
        self.logged("up-mounted", "down-logout")
        self.login("tty")
        self.logged("up-mounted", "down-logout", "up-login")
        service.terminate()
        self.box.end(service)
        self.logged("up-mounted", "down-logout", "up-login", "down-stopped")
        self.box.assert_empty()

    def test_sealed_again(self):
        service = self.arrive()
        self.logged("up-mounted")
        self.seal()
        self.look_again()
        self.logged("up-mounted", "down-resealed", "up-resealed")
        self.leave(service)
        self.logged("up-mounted", "down-resealed", "up-resealed", "down-unmounted")

    def test_sealed_again_without_the_action(self):
        service = self.arrive()
        self.logged("up-mounted")
        self.seal_with()
        self.look_again()
        self.logged("up-mounted", "down-resealed", "down-stopped")
        self.leave(service)
        self.logged("up-mounted", "down-resealed", "down-stopped")

    def test_last_word_when_the_new_seal_is_refused(self):
        service = self.arrive()
        self.logged("up-mounted")
        self.header.write_bytes(self.header.read_bytes() + b"x")
        self.look_again()
        self.box.end(service, status=1)
        self.logged("up-mounted", "down-resealed", "down-stopped")
        self.box.assert_empty()

    def test_last_word_when_the_drive_goes_after_a_new_seal(self):
        self.script("down", f'echo down-$2 >>$HOOKLOG; [ $2 != resealed ] || '
                            f'while [ ! -e {self.top}/go ]; do sleep 0.02; done')
        service = self.arrive()
        self.logged("up-mounted")
        self.seal()
        self.look_again()
        self.logged("up-mounted", "down-resealed")
        self.box.set_mounts(one=None)
        (self.top / "go").touch()
        self.box.end(service)
        self.logged("up-mounted", "down-resealed", "down-unmounted")
        self.box.assert_empty()

    def test_crash_and_restart(self):
        service = self.arrive()
        self.logged("up-mounted")
        self.crash(service)
        self.box.command("cleanup", "--drive", KEY)
        self.logged("up-mounted", "down-recovered")
        service = self.box.serve(self.mount)
        self.logged("up-mounted", "down-recovered", "up-recovered")
        self.leave(service)
        self.logged("up-mounted", "down-recovered", "up-recovered", "down-unmounted")

    def test_drive_that_goes_between_crash_and_restart(self):
        self.crash(self.arrive_and_wait())
        self.box.command("cleanup", "--drive", KEY)
        self.box.set_mounts(one=None)
        self.box.command("cleanup", "--drive", KEY)
        self.logged("up-mounted", "down-recovered", "down-unmounted")
        self.box.assert_empty()

    def test_drive_that_went_with_the_crash(self):
        self.crash(self.arrive_and_wait())
        self.box.set_mounts(one=self.mount)             # plugged in again: another mount
        service = self.box.serve(self.mount)
        self.logged("up-mounted", "down-unmounted", "up-mounted")
        self.leave(service)

    def test_crash_of_the_restarted_service_too(self):
        self.crash(self.arrive_and_wait())
        self.box.command("cleanup", "--drive", KEY)
        self.box.command("cleanup", "--drive", KEY)     # systemd may give up after this one
        self.logged("up-mounted", "down-recovered", "down-stopped")
        self.box.assert_empty()

    def test_start_while_a_service_is_stopping(self):
        self.script("down", f'echo down-$2 >>$HOOKLOG; '
                            f'while [ ! -e {self.top}/go ]; do sleep 0.02; done')
        first = self.arrive_and_wait()
        first.terminate()
        self.logged("up-mounted", "down-stopped")
        second = self.box.serve(self.mount)
        time.sleep(0.7)
        self.assertIsNone(second.poll())
        (self.top / "go").touch()
        self.box.end(first)
        self.logged("up-mounted", "down-stopped", "up-mounted")
        self.leave(second)

    def test_failed_undo_is_retried_after_a_new_seal(self):
        service = self.arrive_and_wait()
        folder = self.box.vault / "sync"
        folder.chmod(0o500)
        self.addCleanup(lambda: folder.exists() and folder.chmod(0o700))
        self.seal_with("sync", bundles=())
        self.look_again()
        self.logged("up-mounted", "down-resealed", "up-resealed")
        self.assertEqual(self.box.files(), ["sync", "sync/rclone.conf"])
        folder.chmod(0o700)
        self.box.wait(lambda: not self.box.files())
        self.leave(service)

    def test_last_word_does_not_depend_on_the_mark(self):
        os.environ["XDG_RUNTIME_DIR"] = self.box.env["XDG_RUNTIME_DIR"]
        runtime = state.Runtime(str(self.state))
        with runtime.shared() as shared:
            shared.state["drives"][KEY] = {"hooks": [
                {"name": n, "run": ["sh", "-c", f"echo {n}-{{reason}} >>{self.box.hooks}"],
                 "values": {}, "timeout": 9, "told": False} for n in ("dropped", "new")]}
            shared.save()
        publishing.Publisher(runtime, KEY).run_withdrawing("stopped", only=1)
        self.assertEqual(self.box.hook_log(), ["dropped-stopped"])
        with runtime.shared() as shared:
            self.assertEqual([h["name"] for h in shared.state["drives"][KEY]["hooks"]], ["new"])

    def test_env_file_that_is_not_text(self):
        service = self.arrive_and_wait()
        with open(self.box.vault / "env", "ab") as file:
            file.write(b"X=\xff\n")
        self.box.set_mounts(one=None)
        self.box.end(service)
        self.assertEqual((self.box.files(), self.box.keys()), (["env"], []))
        self.assertEqual((self.box.vault / "env").read_bytes(), b"X=\xff\n")   # not ours

    def test_crash_of_an_action_that_only_arrives(self):
        data = json.dumps({"arrived": [f"{self.bin}/up", "x", "{reason}"]})
        self.program("action", "add", "sync", data=data)
        service = self.arrive_and_wait()
        self.crash(service)
        self.box.command("cleanup", "--drive", KEY)
        service = self.box.serve(self.mount)
        self.logged("up-mounted", "up-recovered")
        self.crash(service)
        self.box.command("cleanup", "--drive", KEY)
        self.box.command("cleanup")                     # the user's: starts afresh
        service = self.box.serve(self.mount)
        self.logged("up-mounted", "up-recovered", "up-mounted")
        self.leave(service)

    def test_changes_are_noticed_at_once(self):
        self.box.env["BV_INTERVAL"] = "30"
        service = self.arrive_and_wait()
        self.box.wait(self.ready)
        time.sleep(0.3)
        self.seal()
        start = time.monotonic()
        self.look_again()
        self.logged("up-mounted", "down-resealed", "up-resealed")
        self.assertLess(time.monotonic() - start, 10)
        service.terminate()
        self.box.end(service)

    def test_cleanup_after_a_crash_is_final(self):
        self.crash(self.arrive_and_wait())
        self.box.command("cleanup")
        self.logged("up-mounted", "down-stopped")
        self.box.assert_empty()

    def arrive_and_wait(self):
        service = self.arrive()
        self.logged("up-mounted")
        return service

    def test_logout_after_crash(self):
        self.crash(self.arrive_and_wait())
        self.box.command("cleanup", "--drive", KEY)
        self.login("")
        service = self.box.serve(self.mount)
        self.logged("up-mounted", "down-recovered", "down-logout")
        self.login("tty")
        self.logged("up-mounted", "down-recovered", "down-logout", "up-login")
        self.leave(service)

    # -- which actions run -----------------------------------------------------------
    def test_action_that_is_not_registered(self):
        self.program("action", "remove", "sync")
        shown = self.top / "shown"
        self.script("busctl", "echo 'b true'")
        self.script("notify-send", f'echo "$@" >>{shown}')
        self.box.set_mounts(one=self.mount)
        service = self.box.serve(self.mount, "--notify")
        self.box.wait(self.ready)
        self.assertIn("not registered here", self.leave(service))
        self.assertFalse(shown.exists())
        self.logged()

    def test_broken_registration_spoils_only_itself(self):
        self.register("other", arrived=[f"{self.bin}/up", "x", "other"])
        (self.config / "actions.d/sync.toml").write_text("arrived = [")
        self.seal_with("sync", "other")
        service = self.arrive()
        self.logged("up-other")
        self.assertIn("sync.toml", self.leave(service))
        listed = {a["name"]: a["problem"] for a in self.json("action", "list")}
        self.assertEqual((bool(listed["sync"]), listed["other"]), (True, ""))

    def test_registering_while_the_drive_is_served(self):
        self.program("action", "remove", "sync")
        service = self.arrive()
        self.box.wait(lambda: self.box.files())
        self.box.wait(self.ready)
        self.register()
        self.look_again()
        self.logged("up-resealed")
        self.leave(service)

    def test_order_of_programs(self):
        """The hooks, then the actions as the drive names them (integration.rst)."""
        self.config_file.write_text(self.config_file.read_text() + "".join(
            f'[[hook]]\nwhen = "{when}"\nrun = ["{self.bin}/{program}", "x", "hook"]\n'
            for when, program in (("arrived", "up"), ("withdrawing", "down"))))
        for name in ("zulu", "alpha"):
            self.register(name, arrived=[f"{self.bin}/up", "x", name],
                          withdrawing=[f"{self.bin}/down", "x", name])
        self.seal_with("zulu", "alpha")
        service = self.arrive()
        self.logged("up-hook", "up-zulu", "up-alpha")
        self.box.set_mounts(one=None)
        self.box.end(service)
        self.logged("up-hook", "up-zulu", "up-alpha", "down-hook", "down-zulu", "down-alpha")

    # -- a key that comes later --------------------------------------------------------
    def test_key_that_comes_later(self):
        key = self.top / "host.key"
        key.rename(self.top / "away")
        service = self.arrive()
        self.logged("up-mounted")                       # all the same
        self.assertEqual(self.box.files(), [])
        self.assertIn("key not available", self.box.command("status"))
        (self.top / "away").rename(key)
        self.box.wait(lambda: self.box.keys() == [self.public_blob])
        self.assertEqual(self.box.files(), ["env", "sync", "sync/rclone.conf"])
        self.box.wait(lambda: self.json("status")["drives"][0]["bundles"][0]["state"] == "ok")
        self.logged("up-mounted")
        self.assertEqual(self.leave(service).count("is not available"), 1)

    # -- start and wait ------------------------------------------------------------------
    def systemd(self):
        """systemd-run that starts the service without systemd."""
        self.script("systemd-run", f'for a; do last=$a; done\nsetsid {sys.executable} {LAUNCHER} '
                    f'serve --notify "$last" >/dev/null 2>>{self.top}/service.log </dev/null &\n'
                    f'echo $! >>{self.top}/pids')
        self.addCleanup(self.end_services)

    def end_services(self):
        self.box.set_mounts(one=None, two=None)
        path = self.top / "pids"
        pids = path.read_text().split() if path.exists() else []
        end = time.monotonic() + 10
        while left := [p for p in pids if pathlib.Path(f"/proc/{p}").exists()]:
            if time.monotonic() > end:      # it must not go on without its world
                for pid in left:
                    os.kill(int(pid), signal.SIGKILL)
                self.fail("a service outlived its test")
            time.sleep(0.05)

    def wait_json(self, status=0):
        return self.json("start", "--wait", self.mount, status=status)

    def test_start_and_wait(self):
        self.systemd()
        self.box.set_mounts(one=self.mount)
        out = self.wait_json()
        self.assertEqual((out["result"], out["signer"], out["id"]), ("ok", "owner", str(DRIVE)))
        self.assertEqual(out["actions"], [{"name": "sync", "registered": True, "status": 0,
                                           "error": ""}])
        self.assertEqual(out["bundles"][0]["state"], "ok")
        self.assertEqual(self.wait_json(), out)         # nothing changed: the same answer
        self.logged("up-mounted")
        self.seal()
        self.wait_json()
        self.logged("up-mounted", "down-resealed", "up-resealed")
        self.script("up", "exit 3")
        self.seal()
        out = self.wait_json(status=1)                  # sealed again: waits for the new one
        self.assertEqual((out["result"], out["sequence"], out["actions"][0]["status"]),
                         ("action-failed", 4, 3))
        self.register(arrived=[f"{self.bin}/down", "x", "changed"])
        self.assertEqual(self.wait_json()["result"], "ok")      # another registration too
        self.assertEqual(self.box.hook_log()[-1], "down-changed")

    def test_start_expects_a_drive(self):
        self.systemd()
        self.box.set_mounts(one=self.mount)
        for argv in (("--wait", "--json"), ()):
            out = self.box.command("start", *argv, "--expect", "SER999:BEEF-0001", self.mount,
                                   status=1)
            self.assertEqual("other-drive" in out, bool(argv))
        self.assertEqual(self.box.hook_log(), [])
        out = self.json("start", "--wait", "--expect", str(DRIVE), self.mount)
        self.assertEqual(out["result"], "ok")

    def test_start_and_wait_tells_what_another_drive_has(self):
        self.systemd()
        mount = self.second()
        self.box.set_mounts(one=self.mount, two=mount)
        self.assertEqual(self.wait_json()["kept"], [])
        out = self.json("start", "--wait", mount)
        self.assertEqual((out["result"], out["kept"]), ("ok", [
            {"type": "file", "name": "sync/rclone.conf", "differs": True, "drive": str(DRIVE)}]))
        self.assertIn("not from here", self.program("start", "--wait", mount)[0])

    def test_computer_without_a_key_runs_the_actions(self):
        """No config.toml at all: the trusted signers and the action are enough."""
        self.systemd()
        for bundles, result, status in ((), "ok", 0), (("cloud",), "not-for-this-computer", 5):
            with self.subTest(result):
                self.seal_with("sync", bundles=bundles)
                if not bundles:
                    kept = self.config_file.rename(self.top / "config.toml")
                    (self.top / "host.key").unlink()
                else:
                    self.config_file.unlink()
                self.box.set_mounts(one=self.mount)
                out = self.wait_json(status=status)
                self.assertEqual((out["result"], out["actions"][0]["status"]), (result, 0))
                self.assertEqual(self.box.files(), [])
                self.assertEqual(self.json("inspect", self.mount, status=status)["result"], result)
                self.box.set_mounts(one=None)
                self.box.wait(lambda: not self.json("status")["drives"])
                self.assertEqual(self.box.hook_log()[-2:], ["up-mounted", "down-unmounted"])
                self.config_file.write_text(kept.read_text())   # only to seal again
        self.assertNotIn("host key", (self.top / "service.log").read_text())

    def test_start_and_wait_says_what_is_wrong(self):
        self.systemd()
        self.box.set_mounts(one=self.mount)
        (self.top / "host.key").rename(self.top / "away")
        out = self.wait_json(status=6)                  # the whole answer all the same
        self.assertEqual((out["result"], out["signer"], out["bundles"][0]["name"],
                          out["actions"][0]["status"]),
                         ("key-not-available", "owner", "cloud", 0))
        found = self.json("inspect", self.mount, status=6)
        self.assertEqual((found["signer"], found["bundles"][0]["state"], found["bundles"][0]["files"],
                          found["actions"][0]["name"]), ("owner", "unusable", [], "sync"))
        self.header.write_bytes(self.header.read_bytes() + b"x")
        self.assertEqual(self.wait_json(status=4)["result"], "not-trusted")
        self.header.unlink()
        for file in self.folder.iterdir():
            file.unlink()
        self.assertEqual(self.wait_json(status=3)["result"], "not-sealed")
        self.program("start", self.mount)               # without --wait it is no error
        self.program("start", "--json", self.mount, status=2)

    def test_start_and_wait_tells_of_failed_publishing(self):
        self.systemd()
        self.box.stop_agent()
        self.box.set_mounts(one=self.mount)
        out = self.wait_json(status=1)
        self.assertEqual((out["result"], out["bundles"][0]["state"]), ("incomplete", "partly"))
        self.assertIn("no SSH agent", out["bundles"][0]["problem"])

    def test_start_and_wait_does_not_take_a_dead_services_word(self):
        self.crash(self.arrive_and_wait())
        self.script("systemd-run", "true")
        self.assertIn("has ended", self.wait_json(status=1)["error"])

    def test_start_and_wait_for_a_queued_service(self):
        self.script("systemd-run", "true")
        self.script("systemctl", "echo ActiveState=inactive; echo Job=7")
        self.box.set_mounts(one=self.mount)
        out = self.json("start", "--wait", "--timeout", "4", self.mount, status=1)
        self.assertIn("not ready after 4", out["error"])

    def test_start_and_wait_for_a_service_that_ends(self):
        self.script("systemd-run", "true")
        self.box.set_mounts(one=self.mount)
        self.assertIn("has ended", self.wait_json(status=1)["error"])

    # -- for programs ----------------------------------------------------------------------
    def test_inspect_results(self):
        out = self.json("inspect", self.mount)
        self.assertEqual((out["result"], out["drive"]["id"], out["bundles"][0]["name"]),
                         ("ok", str(DRIVE), "cloud"))
        self.assertEqual(out["actions"], [{"name": "sync", "registered": True, "error": ""}])
        text = self.config_file.read_text()
        self.config_file.write_text(text.replace(self.recipient, self.age_key("another")))
        other = self.json("inspect", self.mount, status=5)
        self.assertEqual((other["result"], set(other)), ("not-for-this-computer", set(out)))
        self.config_file.write_text(text)
        self.bundle_file().write_bytes(b"x")
        other = self.json("inspect", self.mount, status=1)
        self.assertEqual((other["result"], set(other)), ("incomplete", set(out)))
        self.seal_with("sync", bundles=())
        self.assertEqual(self.json("inspect", self.mount)["result"], "ok")

    def test_status_and_version(self):
        self.assertEqual(self.json("status"), {"drives": [], "others": [], "configuration": "",
                                               "ssh_keys_problem": "", "target": False,
                                               "key": "open", "askpass": None,
                                               "automatic": None})
        self.script("systemctl", "echo LoadState=loaded")
        self.assertTrue(self.json("status")["target"])
        self.manager(f"SSH_AUTH_SOCK={self.box.env['SSH_AUTH_SOCK']}")
        service = self.arrive_and_wait()
        self.box.wait(self.ready)
        [found] = self.json("status")["drives"]
        self.assertEqual((found["running"], found["files"], sorted(found["variables"])),
                         (True, ["sync/rclone.conf"], ["RCLONE_CONFIG", "TOKEN"]))
        self.assertEqual(found["ssh_keys"][0].split()[1], self.public_blob)
        self.leave(service)
        self.assertIn("actions", self.json("version")["features"])

    def test_registering(self):
        self.register(timeout=9)
        [action] = self.json("action", "list")
        self.assertEqual((action["name"], action["timeout"]), ("sync", 9))
        self.assertIn("reason", action["arrived"][2])
        for changes, text in (({"arrived": ["up"]}, "absolute path"), ({"more": 1}, "unknown"),
                              ({"arrived": [f"{self.bin}/up", "{what}"]}, "placeholder"),
                              ({"after": ["x.service"]}, "unknown"),
                              ({"timeout": 0}, "timeout"), ({"arrived": []}, "list of")):
            with self.subTest(changes=changes):
                self.assertIn(text, self.register(status=1, **changes))
        for name in ("../x", "a/b", "A", ""):
            self.assertIn("not valid", self.register(name, status=1))
        self.program("action", "add", "sync", status=1, data="[")
        self.program("action", "add", "sync", status=1, data="[]")
        self.assertEqual(self.json("action", "list"), [action])     # as it was
        self.assertEqual(os.listdir(self.config / "actions.d"), ["sync.toml"])
        for _ in range(2):
            self.program("action", "remove", "sync")
        self.assertEqual(self.json("action", "list"), [])


class Header(World):
    def test_names_of_actions(self):
        self.drive(["cloud"], actions=["one", "two"])
        self.assertIn("action two", self.seal("--dry-run"))
        self.seal()
        text = self.header_text()
        self.assertIn('actions = ["one", "two"]', text)
        for bad in ('["one", "one"]', '["/bin/sh"]', '"one"', "[1]", json.dumps(
                [f"a{i}" for i in range(17)])):
            with self.subTest(bad=bad):
                self.resign(text.replace('["one", "two"]', bad))
                self.refused("inspect", "actions")
        for bad in (["one", "one"], ["a b"]):
            self.drive(["cloud"], actions=bad)
            self.refused("seal", "actions")


if __name__ == "__main__":
    unittest.main()
