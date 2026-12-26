# SPDX-License-Identifier: GPL-3.0-or-later
"""Changing the source folder by command, and sealing for other programs."""
import contextlib
import io
import json
import os
import pty
import subprocess
import sys
import unittest
from unittest import mock

from helpers import DRIVE, SECRET, World, documented, sh

from boundvault import cli, drive, editing, sealing, signing

OTHER = drive.Identity("SER999", "FFFF-0001")


class Commands(World):
    def json(self, *argv, steps=None):
        """(exit status, the JSON answer)."""
        out, err = io.StringIO(), io.StringIO()
        stdin = io.TextIOWrapper(io.BytesIO(json.dumps(steps).encode()))
        with mock.patch.object(sys, "stdin", stdin), contextlib.redirect_stdout(out), \
                contextlib.redirect_stderr(err):
            status = cli.main([str(a) for a in argv])
        self.assertNotIn(SECRET, out.getvalue() + err.getvalue())
        return status, documented(out.getvalue())

    def apply(self, *steps, dry=False):
        status, answer = self.json("source", "apply", "--json", *(["--dry-run"] if dry else []),
                                   steps=list(steps))
        self.assertEqual(status, 0, answer)
        return answer

    def not_applied(self, text, *steps, status=1):
        before = self.tree()
        got, answer = self.json("source", "apply", "--json", steps=list(steps))
        self.assertEqual(got, status, answer)
        self.assertIn(text, answer["error"])
        self.assertEqual(self.tree(), before)
        return answer

    def tree(self):
        return {str(p): p.read_bytes() for p in sorted(self.root.rglob("*")) if p.is_file()}

    def show(self, *argv):
        status, answer = self.json("source", "show", "--json", *argv)
        self.assertEqual(status, 0, answer)
        return answer

    def needed(self, *argv):
        [found] = [d for d in self.show(*argv)["drives"] if d["name"] == "daily"]
        return found["seal_needed"], found["reasons"]

    def add(self, name="daily"):
        return {"do": "drive-add", "name": name, "mountpoint": str(self.mount)}

    @staticmethod
    def set(name="daily", **lists):
        return {"do": "drive-set", "name": name, **lists}


class Expect(Commands):
    OTHER = f"{DRIVE.serial}:BEEF-0001"

    def test_seal(self):
        before = self.header.read_bytes() if self.header.exists() else None
        for dry in ((), ("--dry-run",)):
            status, answer = self.json("seal", "--json", *dry, "--expect", self.OTHER, self.mount)
            self.assertEqual((status, answer["result"]), (1, "other-drive"))
        self.assertEqual(self.header.read_bytes() if self.header.exists() else None, before)
        self.assertEqual(self.json("seal", "--json", "--expect", DRIVE, self.mount)[0], 0)

    def test_drive_add(self):
        (self.root / "drives/daily.toml").unlink()
        self.not_applied("another drive", {**self.add(), "expect": self.OTHER})
        self.assertTrue(self.apply({**self.add(), "expect": str(DRIVE)})["changes"][0]["changed"])


class Remove(Commands):
    REMOVE = {"do": "drive-remove", "name": "daily"}

    def test_taken_off_the_list(self):
        before = self.tree()
        self.assertEqual(self.apply(self.REMOVE, dry=True)["changes"][0]["changed"], True)
        self.assertEqual(self.tree(), before)
        answer = self.apply(self.REMOVE)
        self.assertEqual((answer["drives"], answer["seal_again"]), ([], []))
        self.assertEqual(answer["changes"], [{"do": "drive-remove", "name": "daily",
                                              "changed": True,
                                              "text": "drive daily: take it off the list"}])
        self.assertEqual(self.show()["drives"], [])
        self.assertFalse(self.apply(self.REMOVE)["changes"][0]["changed"])     # it is so already
        self.assertEqual(self.json("seal", "--json", self.mount)[0], 7)

    def test_another_name_in_one_go(self):
        [old] = self.show()["drives"]
        self.apply(self.REMOVE, self.add("weekly"), self.set("weekly", add_bundles=["cloud"]))
        [new] = self.show()["drives"]
        self.assertEqual((new["name"], new["serial"], new["fs_uuid"]),
                         ("weekly", old["serial"], old["fs_uuid"]))

    def test_all_or_nothing(self):
        self.not_applied("no bundle", self.REMOVE, self.add("weekly"),
                         self.set("weekly", add_bundles=["nothing"]))
        self.not_applied("drive-remove", {**self.REMOVE, "mountpoint": "/x"})

    def test_drive_remove_only_the_one_that_is_meant(self):
        self.not_applied("is another drive by now", {**self.REMOVE, "expect": str(OTHER)})
        self.assertTrue(self.apply({**self.REMOVE, "expect": str(DRIVE)})["changes"][0]["changed"])
        self.assertFalse(self.apply({**self.REMOVE, "expect": str(DRIVE)})["changes"][0]["changed"])

    def test_source_remove(self):
        self.seal()
        before, on_drive = self.tree(), self.header.read_bytes()
        status, out = self.run_cli("source", "remove", "--dry-run", "daily")
        self.assertEqual((status, self.tree()), (0, before))
        self.assertIn("drive daily: take it off the list", out)
        status, answer = self.json("source", "remove", "--json", "daily")
        self.assertEqual((status, answer["drives"], [c["changed"] for c in answer["changes"]]), (0, [], [True]))
        self.assertEqual(self.show()["drives"], [])
        self.assertEqual(self.header.read_bytes(), on_drive)
        self.inspect_ok()                       # as the texts say: it is still accepted
        status, out = self.run_cli("source", "remove", "daily")
        self.assertEqual(status, 0)
        self.assertIn("nothing to change", out)
        self.assertNotIn("still accept", out)
        self.assertEqual(self.json("source", "remove", "--json", "../x")[0], 1)

    def test_source_remove_needs_no_signing_key(self):
        config = self.config / "config.toml"
        config.write_text("\n".join(line for line in config.read_text().splitlines()
                                    if not line.startswith("key")))
        self.assertFalse(self.show()["can_seal"])
        self.assertEqual(self.json("source", "remove", "--json", "daily")[0], 0)
        self.assertEqual(self.show()["drives"], [])

    def test_refused_before_anything_is_taken_off(self):
        self.drive([], "spare", type(DRIVE)("SER456", "BEEF-0001"))
        path = self.root / "drives/spare.toml"
        path.rename(self.top / "mine.toml")
        path.symlink_to(self.top / "mine.toml")
        self.not_applied("is a link", self.REMOVE, self.set("spare", add_bundles=["cloud"]))

    def test_interrupted_between_the_two_names(self):
        steps = self.REMOVE, self.add("weekly"), self.set("weekly", add_bundles=["cloud"])
        with mock.patch.object(editing.os, "unlink", side_effect=KeyboardInterrupt), \
                mock.patch.object(sys, "stdin", io.TextIOWrapper(io.BytesIO(
                    json.dumps(steps).encode()))):
            self.assertEqual(cli.main(["source", "apply"]), 130)
        self.assertEqual(len(list((self.root / "drives").iterdir())), 2)
        self.apply(*steps)
        self.assertEqual([d["name"] for d in self.show()["drives"]], ["weekly"])

    def test_two_names_exchanged_and_interrupted(self):
        """The same steps again put it right."""
        other = type(DRIVE)("SER456", "BEEF-0001")
        place = self.top / "drive2"
        place.mkdir()
        self.set_drives((self.mount, DRIVE), (place, other))
        self.drive(["cloud"], "spare", other)
        steps = [self.REMOVE, {**self.REMOVE, "name": "spare"},
                 {"do": "drive-add", "name": "daily", "mountpoint": str(place)}, self.add("spare"),
                 *(self.set(name, add_bundles=["cloud"]) for name in ("daily", "spare"))]
        real, written = editing._write, []

        def cut(*args):
            if written:
                raise KeyboardInterrupt
            written.append(args)
            real(*args)
        with mock.patch.object(editing, "_write", cut), \
                mock.patch.object(sys, "stdin", io.TextIOWrapper(io.BytesIO(
                    json.dumps(steps).encode()))):
            self.assertEqual(cli.main(["source", "apply"]), 130)
        self.apply(*steps)
        self.assertEqual({d["name"]: d["serial"] for d in self.show()["drives"]},
                         {"daily": other.serial, "spare": DRIVE.serial})

    def test_a_link_is_left_to_the_user(self):
        path = self.root / "drives/daily.toml"
        path.rename(self.top / "mine.toml")
        path.symlink_to(self.top / "mine.toml")
        self.not_applied("is a link", self.REMOVE)


class Apply(Commands):
    def test_set_up_a_new_drive(self):
        (self.root / "drives" / "daily.toml").unlink()
        steps = self.add(), self.set(add_actions=["kp-sync"], add_bundles=["cloud"])
        before = self.tree()
        preview = self.apply(*steps, dry=True)
        self.assertEqual(self.tree(), before)
        self.assertFalse(self.state.exists())
        done = self.apply(*steps)
        self.assertEqual({**preview, "dry_run": False}, done)
        self.assertEqual([c["changed"] for c in done["changes"]], [True, True])
        self.assertEqual(done["changes"][1]["text"],
                         "drive daily: add action kp-sync, add bundle cloud")
        self.assertEqual(done["drives"], [{
            "name": "daily", "serial": DRIVE.serial, "fs_uuid": DRIVE.fs_uuid, "now": None,
            "after": {"bundles": [{"name": "cloud", "hosts": ["laptop"], "other_keys": 0}],
                      "actions": ["kp-sync"]},
            "seal_needed": True, "reasons": ["not sealed yet"], "problem": ""}])
        self.assertEqual(done["seal_again"], ["daily"])
        self.assertTrue(self.is_private(self.root / "drives" / "daily.toml"))
        self.assertEqual([p.name for p in self.root.glob(".*")], [])
        self.assertIn("action kp-sync", self.seal())
        self.inspect_ok()

        before = self.tree()
        again = self.apply(*steps)
        self.assertEqual(self.tree(), before)
        self.assertEqual([c["changed"] for c in again["changes"]], [False, False])
        self.assertEqual((again["drives"][0]["seal_needed"], again["seal_again"]), (False, []))
        self.assertEqual(again["drives"][0]["now"], again["drives"][0]["after"])

    def test_unchanged_file_keeps_its_comments(self):
        path = self.root / "drives" / "daily.toml"
        self.write(path, "# mine\n" + path.read_text())
        self.apply(self.add(), self.set(add_bundles=["cloud"], remove_actions=["kp-sync"]))
        self.assertIn("# mine", path.read_text())

    def test_earlier_edits_show_in_the_preview(self):
        self.seal()
        self.bundle("more", '[[item]]\ntype = "env"\nname = "A"\nsource = "a"\n', {"a": "1"})
        self.host("laptop", ["cloud", "more"])
        self.drive(["cloud", "more"])                       # by hand, not yet sealed
        [found] = self.apply(self.add(), self.set(add_actions=["kp-sync"]), dry=True)["drives"]
        self.assertEqual([b["name"] for b in found["now"]["bundles"]], ["cloud"])
        self.assertEqual([b["name"] for b in found["after"]["bundles"]], ["cloud", "more"])
        self.assertEqual(found["reasons"], ["bundle more added", "action kp-sync added"])

    def test_retire_without_the_drive(self):
        self.drive(["cloud"], actions=["kp-sync"])
        self.seal()
        self.set_drives()
        [found] = self.apply(self.set(remove_actions=["kp-sync"],
                                      remove_bundles=["cloud"]))["drives"]
        self.assertEqual(found["now"]["actions"], ["kp-sync"])
        self.assertEqual(found["after"], {"bundles": [], "actions": []})
        self.assertEqual(self.needed(), (True, ["bundle cloud removed", "action kp-sync removed"]))
        self.set_drives((self.mount, DRIVE))
        self.seal()
        self.assertEqual(self.needed(), (False, []))
        self.assertEqual(list(self.folder.glob("*.age")), [])

    def test_refusals_change_nothing(self):
        self.bundle("alone", '[[item]]\ntype = "env"\nname = "A"\nsource = "a"\n', {"a": "1"})
        self.drive([], name="other", identity=OTHER)
        good = self.set(add_actions=["kp-sync"])
        self.not_applied("no host receives bundle alone", good, self.set(add_bundles=["alone"]))
        self.not_applied("there is no bundle nothing", good, self.set(add_bundles=["nothing"]))
        self.not_applied("already listed as daily", good, self.add("weekly"))
        self.not_applied("there is no drive weekly", good, self.set("weekly", add_actions=["a"]),
                         status=7)
        self.not_applied("nothing to add or remove", good, self.set())
        self.not_applied("both adds and removes", self.set(add_actions=["a"],
                                                          remove_actions=["a"]))
        self.not_applied("action name is not valid", self.set(add_actions=["../a"]))
        self.not_applied("drive name is not valid", self.add("My Stick"))
        self.not_applied("unknown 'add_action'", self.set(add_action=["a"]))
        self.not_applied("a step must be", good, {"do": "drive-rename", "name": "daily"})
        self.not_applied("a step must be", "daily")
        self.not_applied("a step must be", {"do": ["drive-add"]})
        self.not_applied("must be a list")
        self.not_applied("absolute path", {**self.add(), "mountpoint": "drive"})
        self.not_applied("no drive is mounted", {**self.add(), "mountpoint": str(self.top)})
        self.not_applied("actions must be a list of 0 to 16",
                         *(self.set(add_actions=[f"a{n}{i}" for i in range(9)]) for n in "xy"))
        self.set_drives((self.mount, drive.Identity("NEW", "AAAA-0001")))
        self.not_applied("other is another drive", self.add("other"))

    def test_not_json(self):
        with mock.patch.object(sys, "stdin", io.TextIOWrapper(io.BytesIO(b"{"))):
            status, out = self.run_cli("source", "apply")
        self.assertEqual((status, "not JSON" in out), (1, True))

    def test_linked_file_is_left_alone(self):
        path = self.root / "drives" / "daily.toml"
        path.rename(self.top / "elsewhere.toml")
        path.symlink_to(self.top / "elsewhere.toml")
        self.not_applied("is a link", self.set(add_actions=["kp-sync"]))
        self.assertTrue(path.is_symlink())

    def test_text_output(self):
        stdin = io.TextIOWrapper(io.BytesIO(json.dumps(
            [self.add(), self.set(add_actions=["kp-sync"])]).encode()))
        with mock.patch.object(sys, "stdin", stdin):
            status, out = self.run_cli("source", "apply", "--dry-run")
        self.assertEqual(status, 0, out)
        for text in ("add action kp-sync", "must be sealed (not sealed yet)",
                     "after: action kp-sync; bundle cloud for laptop", "nothing was written"):
            self.assertIn(text, out)


class Show(Commands):
    def test_everything_by_name(self):
        self.drive([], name="other", identity=OTHER)
        found = self.show("--drive", self.mount)
        self.assertTrue(found["can_seal"])
        self.assertEqual(found["drive"], {"serial": DRIVE.serial, "fs_uuid": DRIVE.fs_uuid,
                                          "name": "daily"})
        self.assertEqual(found["hosts"], [{"name": "laptop", "bundles": ["cloud"], "self": True}])
        self.assertEqual(found["bundles"], [{
            "name": "cloud", "hosts": ["laptop"], "problem": "",
            "items": [{"type": "file", "dest": "rclone.conf", "env": "RCLONE_CONFIG"}]}])
        self.assertEqual([(d["name"], d["seal_needed"]) for d in found["drives"]],
                         [("daily", True), ("other", None)])
        self.set_drives((self.mount, drive.Identity("NEW", "AAAA-0001")))
        self.assertIsNone(self.show("--drive", self.mount)["drive"]["name"])
        status, out = self.run_cli("source", "show", "--drive", self.mount)
        self.assertEqual((status, "is not listed" in out), (0, True))

    def test_one_broken_bundle_does_not_hide_the_rest(self):
        (self.root / "bundles" / "cloud" / "rclone.conf").unlink()
        found = self.show()
        self.assertIn("missing", found["bundles"][0]["problem"])
        self.assertIn("missing", found["drives"][0]["problem"])
        self.assertIsNone(found["drives"][0]["seal_needed"])

    def test_which_host_is_this_computer(self):
        self.host("desktop", ["cloud"], [self.age_key("other")])

        def marks():
            return {h["name"]: h["self"] for h in self.show()["hosts"]}
        self.assertEqual(marks(), {"desktop": False, "laptop": True})
        self.assertIn("host laptop (this computer): cloud", self.run_cli("source", "show")[1])
        self.host("laptop", ["cloud"], [self.age_key("former")])
        self.assertEqual(marks(), {"desktop": False, "laptop": False})
        config = self.config / "config.toml"
        config.write_text(config.read_text().replace(f'"{self.recipient}"', ""))
        self.host("laptop", ["cloud"])
        self.assertEqual(marks(), {"desktop": False, "laptop": False})

    def test_inspect_names_the_files_for_this_computer(self):
        self.bundle("more", '''
[[item]]
type = "file"
source = "a"
dest = "kp-sync/rclone.conf"
[[item]]
type = "env"
name = "TOKEN"
source = "b"
[[item]]
type = "file"
source = "b"
dest = "b"
''', {"a": "1", "b": "2"})
        self.bundle("private", '[[item]]\ntype = "file"\nsource = "f"\ndest = "f"\n', {"f": "1"})
        self.host("laptop", ["cloud", "more"])
        self.host("desktop", ["private"], [self.age_key("other")])
        self.drive(["cloud", "more", "private"])
        self.seal()

        def files(expected):
            status, answer = self.json("inspect", "--json", self.mount)
            self.assertEqual(status, expected, answer)
            return {b["name"]: b["files"] for b in answer["bundles"]}
        self.assertEqual(files(0), {"cloud": ["rclone.conf"],
                                    "more": ["kp-sync/rclone.conf", "b"], "private": []})
        (self.top / "host.key").unlink()
        self.assertEqual(files(6), {"cloud": [], "more": [], "private": []})

    def test_computer_that_does_not_seal(self):
        config = self.config / "config.toml"
        self.write(config, config.read_text().split("[seal]")[0])
        found = self.show("--drive", self.mount)
        self.assertEqual((found["can_seal"], found["drives"]), (False, []))
        self.assertEqual(found["drive"]["serial"], DRIVE.serial)
        for argv, steps in ((("source", "apply", "--json"), [self.add()]),
                            (("seal", "--json", self.mount), None)):
            status, answer = self.json(*argv, steps=steps)
            self.assertEqual((status, answer["result"]), (8, "cannot-seal"))
        found = self.show("--source", self.root)            # a folder, but no key
        self.assertEqual((found["can_seal"], found["problem"]), (False, "no signing key is set"))
        self.assertEqual(found["hosts"][0]["name"], "laptop")

    def test_what_makes_a_seal_necessary(self):
        self.assertEqual(self.needed(), (None, []))         # never seen the drive
        self.assertEqual(self.needed("--drive", self.mount), (True, ["not sealed yet"]))
        self.seal()
        for argv in ((), ("--drive", self.mount)):
            self.assertEqual(self.needed(*argv), (False, []))
        self.write(self.root / "bundles" / "cloud" / "rclone.conf", "token = new")
        both = [self.needed(), self.needed("--drive", self.mount)]
        self.assertEqual(both, [(True, ["contents of bundle cloud changed"])] * 2)
        self.seal()
        self.host("second", ["cloud"], [self.age_key("second")])
        self.assertEqual(self.needed(), (True, ["bundle cloud is for other computers"]))
        self.seal()
        self.assertEqual(self.needed(), (False, []))
        (self.root / "hosts" / "second.toml").unlink()
        [found] = self.show()["drives"]
        self.assertEqual(found["now"]["bundles"],
                         [{"name": "cloud", "hosts": ["laptop"], "other_keys": 1}])

    def test_record_of_another_seal_does_not_count(self):
        self.seal()
        record = (self.state / "sealed.json").read_bytes()
        self.assertTrue(self.is_private(self.state / "sealed.json"))
        self.assertNotIn(SECRET.encode(), record)
        self.seal()
        self.write(self.state / "sealed.json", record)      # as if sealed elsewhere since
        self.assertEqual(self.needed("--drive", self.mount), (None, []))
        self.write(self.state / "sealed.json", "[]")        # or by an older version
        self.assertEqual(self.needed("--drive", self.mount), (None, []))
        self.drive(["cloud"], actions=["kp-sync"])
        self.assertEqual(self.needed("--drive", self.mount), (True, ["action kp-sync added"]))
        self.write(self.state / "sealed.json", json.dumps({str(DRIVE): {"bundles": 3}}))
        self.assertEqual(self.needed(), (None, []))

    def test_failed_seal_leaves_nothing_known(self):
        self.seal()
        with mock.patch.object(sealing, "_write", side_effect=OSError(5, "gone")):
            self.refused("seal", "cannot write to the drive")
        self.assertEqual(self.needed(), (None, []))

    def test_signed_by_another_key(self):
        self.seal()
        other = self.ssh_key("other")
        found = self.needed("--drive", self.mount, "--key", other)
        self.assertEqual(found, (True, ["not sealed with this computer's signing key"]))
        self.inspect_ok()                   # though it is trusted


class SealJson(Commands):
    def test_answer(self):
        self.drive(["cloud"], actions=["kp-sync"])
        for dry in ("--dry-run",), ():
            status, answer = self.json("seal", "--json", *dry, self.mount)
            self.assertEqual((status, answer["result"]), (0, "ok"))
            self.assertEqual(answer["bundles"], [{
                "name": "cloud", "hosts": ["laptop"],
                "items": ["file rclone.conf (variable RCLONE_CONFIG)"]}])
            self.assertEqual((answer["actions"], answer["drive"]["name"]), (["kp-sync"], "daily"))
            self.assertEqual(answer["sequence"], None if dry else 1)
        self.set_drives((self.mount, OTHER))
        status, answer = self.json("seal", "--json", self.mount)
        self.assertEqual((status, answer["result"]), (7, "not-listed"))

    def with_passphrase(self, answer=None):
        """A signing key with a passphrase, and what the askpass program does."""
        self.key = self.ssh_key("locked", "correct")
        self.trust(self.key)
        config = self.config / "config.toml"
        config.write_text(config.read_text().replace("/signing", "/locked"))
        for name in ("DISPLAY", "WAYLAND_DISPLAY", "SSH_ASKPASS_REQUIRE"):
            os.environ.pop(name, None)
        self.script("askpass", answer or f"touch {self.top}/asked; exit 1")
        os.environ["SSH_ASKPASS"] = str(self.bin / "askpass")
        if answer:
            os.environ["DISPLAY"] = ":none"

    def locked_seal(self):
        status, answer = self.json("seal", "--json", self.mount)
        return status, answer["result"]

    def test_passphrase_cannot_be_asked(self):
        self.with_passphrase()
        self.assertIn("no graphical session", self.no_passphrase())
        self.assertFalse((self.top / "asked").exists())
        self.assertFalse(self.folder.exists())

    def no_passphrase(self):
        status, answer = self.json("seal", "--json", self.mount)
        self.assertEqual((status, answer["result"]), (9, "no-passphrase"))
        return answer["error"]

    def test_missing_askpass_program_is_named(self):
        self.with_passphrase("exit 1")
        self.assertIn("wrong or not given", self.no_passphrase())
        os.environ["SSH_ASKPASS"] = "/no/such-askpass"
        self.assertIn("missing: /no/such-askpass (SSH_ASKPASS)", self.no_passphrase())
        with mock.patch.object(signing, "_has_terminal", lambda: False):
            self.refused("seal", "missing: /no/such-askpass")   # not only with --json
        del os.environ["SSH_ASKPASS"]
        with mock.patch.object(signing, "ASKPASS", ("/no/default",)):
            self.assertIn("missing: /no/default", self.no_passphrase())

    def test_window_says_whose_passphrase_and_what_for(self):
        self.with_passphrase(f'echo "$1" >{self.top}/asked; echo "$SSH_ASKPASS" >{self.top}/var\n'
                             'echo correct')
        real = os.environ["SSH_ASKPASS"]
        self.assertEqual(self.locked_seal(), (0, "ok"))
        self.assertEqual((self.top / "asked").read_text(),
                         f"boundvault: passphrase of the signing key {self.key}, "
                         "to seal drive daily:\n")
        self.assertEqual((self.top / "var").read_text().strip(), real)
        (self.top / "asked").unlink()
        self.seal()                                 # a terminal's seal opens it too
        self.assertIn("to seal drive daily", (self.top / "asked").read_text())

    def test_window_without_programs_in_memory(self):
        self.with_passphrase("echo correct")
        real, refused = os.fchmod, []

        def fchmod(fd, mode):
            if mode == 0o700:
                refused.append(fd)
                raise PermissionError(1, "no")
            real(fd, mode)
        with mock.patch.object(signing.os, "fchmod", fchmod):
            self.assertEqual(self.locked_seal(), (0, "ok"))
        self.assertTrue(refused)

    def test_passphrase_cancelled_wrong_and_right(self):
        for answer, expected in (("exit 1", (9, "no-passphrase")),
                                 ("echo wrong", (9, "no-passphrase")),
                                 ("echo correct", (0, "ok"))):
            with self.subTest(answer):
                (self.top / "locked").unlink(missing_ok=True)
                self.with_passphrase(answer)
                self.assertEqual(self.locked_seal(), expected)
        self.inspect_ok()

    def test_key_in_the_agent(self):
        self.with_passphrase()
        socket = self.top / "agent"
        agent = subprocess.Popen(["ssh-agent", "-D", "-a", socket], stdout=subprocess.DEVNULL)
        self.addCleanup(agent.wait)
        self.addCleanup(agent.kill)
        os.environ["SSH_AUTH_SOCK"] = str(socket)
        plain = self.top / "plain"
        plain.write_bytes(self.key.read_bytes())
        plain.chmod(0o600)
        sh("ssh-keygen", "-q", "-p", "-P", "correct", "-N", "", "-f", str(plain))
        subprocess.run(["ssh-add", "-q", plain], check=True, timeout=10, capture_output=True)
        self.assertEqual(self.locked_seal(), (0, "ok"))

    def test_other_failure_is_not_the_passphrase(self):
        self.key.write_text("damaged")
        self.assertEqual(self.locked_seal(), (1, "failed"))

    def test_asks_on_the_terminal_without_an_askpass_program(self):
        """ssh-keygen sees no terminal, as it reads the text to sign, and on a
        desktop would only look for the program."""
        self.with_passphrase("exit 1")
        for changes in ({"SSH_ASKPASS": "/no/such-askpass"}, {"SSH_ASKPASS": None},
                        {"SSH_ASKPASS": None, "SSH_ASKPASS_REQUIRE": "force"}):
            for typed, expected in ((b"correct\n", 0), (b"wrong\n", 9)):
                with self.subTest(changes=changes, typed=typed):
                    pid, terminal = pty.fork()
                    if not pid:
                        with contextlib.suppress(BaseException):
                            for name, value in changes.items():
                                os.environ.pop(name, None)
                                os.environ.update({name: value} if value else {})
                            signing._ASKPASS = ("/no/default",)
                            os._exit(cli.main(["seal", str(self.mount)]))
                        os._exit(99)
                    shown, sent = b"", False
                    with contextlib.suppress(OSError):
                        while part := os.read(terminal, 4096):
                            shown += part
                            if b"Enter passphrase" in shown and not sent:
                                sent = os.write(terminal, typed)
                    os.close(terminal)
                    status = os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1])
                    self.assertEqual(status, expected, shown)
                    self.assertEqual(b"wrong or not given" in shown, bool(expected), shown)
        self.assertIn("sequence 3", self.inspect_ok())

    def test_never_asks_on_a_terminal(self):
        self.with_passphrase()
        pid, terminal = pty.fork()          # the child has a terminal of its own
        if not pid:
            with contextlib.suppress(BaseException):
                os._exit(cli.main(["seal", "--json", str(self.mount)]))
            os._exit(99)
        shown = b""
        with contextlib.suppress(OSError):  # raised when the child has gone
            while part := os.read(terminal, 4096):
                shown += part
                if b"passphrase for" in shown:
                    os.kill(pid, 9)
        os.close(terminal)
        self.assertEqual(os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1]), 9, shown)

    def test_system_errors_are_json_too(self):
        with mock.patch.object(sealing, "seal", side_effect=OSError(28, "No space", "x")):
            self.assertEqual(self.locked_seal(), (1, "failed"))


if __name__ == "__main__":
    unittest.main()
