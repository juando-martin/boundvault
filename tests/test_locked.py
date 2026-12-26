# SPDX-License-Identifier: GPL-3.0-or-later
"""Files that a drive unlocks (15), with real services."""
import contextlib
import io
import json
import os
import sys
import unittest
from unittest import mock

from helpers import DRIVE, SECRET, documented, sh
from boundvault import Refused, bundle, cli, config, files, locked
from test_publish import SECOND, Published

DEST = "kp-sync/database.key"
PLAIN = f"{SECRET}-key\0\xff".encode("latin-1")


class Locked(Published):
    """The world of `Published`, whose drive also brings the key "keepass"."""

    def setUp(self):
        super().setUp()
        self.unlocking = self.age_key("unlocking")
        self.identity = (self.top / "unlocking.key").read_bytes()
        self.bundle("cloud", f"""
[[item]]
type = "file"
source = "rclone.conf"
dest = "sync/rclone.conf"
[[item]]
type = "unlock-key"
name = "keepass"
source = "keepass.key"
recipient = "{self.unlocking}"
""", {"rclone.conf": self.payload, "keepass.key": self.identity})
        self.seal()
        self.file = self.top / "database.key.age"
        self.encrypt(PLAIN)
        self.register()

    def encrypt(self, data, recipient=None):
        new = self.top / "new.age"
        self.write(new, sh("age", "-r", recipient or self.unlocking, data=data))
        new.replace(self.file)

    def register(self, name="database", *options, status=0, **changes):
        table = {"key": "keepass", "recipient": self.unlocking, "file": str(self.file),
                 "dest": DEST, **changes}
        stdin = io.TextIOWrapper(io.BytesIO(json.dumps(table).encode()))
        with mock.patch.object(sys, "stdin", stdin):
            done, out = self.run_cli("locked", "add", name, *options)
        self.assertEqual(done, status, out)
        return out

    @property
    def published(self):
        return self.box.vault / DEST

    def status(self):
        return json.loads(self.box.command("status", "--json"))["drives"]

    def report(self):
        [found] = self.status()
        return found["locked"]

    def look_again(self, mount=None):
        """What `boundvault MOUNTPOINT` does while a service runs."""
        self.box.end(self.box.serve(mount or self.mount))

    def inspect(self, status=0):
        done, out = self.run_cli("inspect", "--json", self.mount)
        self.assertEqual(done, status, out)
        return json.loads(out[out.index("{"):out.rindex("}") + 1])


class Unlocking(Locked):
    def test_from_arrival_to_departure(self):
        self.hooks(f'cat "$XDG_RUNTIME_DIR/boundvault/{DEST}" >{self.top}/seen; '
                   "echo arrived-$1 >>$HOOKLOG", "echo withdrawing-$1 >>$HOOKLOG")
        service = self.up()
        self.assertEqual((self.top / "seen").read_bytes(), PLAIN)       # before the programs
        self.assertEqual(self.published.read_bytes(), PLAIN)
        self.assertTrue(self.is_private(self.published))
        self.assertFalse(self.published.is_symlink())
        ok = [{"name": "database", "dest": DEST, "state": "ok", "problem": ""}]
        self.assertEqual(self.report(), ok)
        self.assertEqual(self.inspect()["locked"], ok)
        self.assertIn(DEST, self.status()[0]["files"])
        secret = self.identity.split(b"\n")[-2]
        for top in self.box.top, self.state, self.log, self.config:
            for path in [top] if top.is_file() else top.rglob("*"):
                if path.is_file():
                    self.assertFalse(secret in path.read_bytes(), path)
        self.box.set_mounts(one=None)
        self.assertNotIn(secret.decode(), self.box.end(service))
        self.box.assert_empty()

    def test_drive_without_the_key(self):
        self.register("other", key="another", dest="other")
        self.up()
        self.assertEqual([one["name"] for one in self.report()], ["database"])
        self.assertEqual([one["name"] for one in self.inspect()["locked"]], ["database"])

    def test_computer_that_cannot_open_the_bundle(self):
        self.host("laptop", ["cloud"], [self.age_key("stranger")])
        self.seal()
        status, out = self.run_cli("inspect", "--json", self.mount)
        self.assertEqual((status, json.loads(out)["locked"]), (5, []))
        self.up()
        self.assertEqual((self.report(), self.box.files()), ([], []))

    def test_unusable_ones_hold_back_nothing(self):
        cases = {"missing": lambda: self.file.unlink(),
                 "damaged": lambda: self.file.write_bytes(self.file.read_bytes()[:-1]),
                 "encrypted to another key": lambda: self.encrypt(PLAIN, self.recipient),
                 "open to other users": lambda: self.file.chmod(0o666),
                 "cannot be opened": lambda: self.write(self.file, "nothing")}
        for number, (name, spoil) in enumerate(cases.items(), 1):
            with self.subTest(name):
                self.encrypt(PLAIN)
                spoil()
                service = self.up()
                [found] = self.report()
                self.assertEqual((found["name"], found["state"]), ("database", "unusable"))
                self.assertTrue(found["problem"])
                self.assertEqual(self.box.files(), ["sync", "sync/rclone.conf"])
                self.assertEqual(len(self.box.hook_log()), 1)           # the program ran
                self.assertEqual(self.inspect(1)["result"], "incomplete")
                self.box.set_mounts(one=None)
                self.assertIn("locked file database", self.box.end(service))
                self.box.assert_empty()
                self.box.hooks.write_text("")

    def test_bundle_wants_the_same_place(self):
        self.register("database", "--replace", dest="sync/rclone.conf")
        self.up()
        self.assertIn("publishes", self.report()[0]["problem"])
        self.assertEqual((self.box.vault / "sync/rclone.conf").read_bytes(), self.payload)

    def test_replaced_while_published(self):
        self.up()
        self.encrypt(b"second")
        before = self.box.hook_log()
        rclone = (self.box.vault / "sync/rclone.conf").stat().st_ino
        self.look_again()
        self.box.wait(lambda: self.published.read_bytes() == b"second")
        self.write(self.file, "damaged")
        self.look_again()
        self.box.wait(lambda: self.report()[0]["state"] == "unusable")
        self.assertEqual(self.published.read_bytes(), b"second")
        self.encrypt(b"third")
        self.look_again()
        self.box.wait(lambda: self.published.read_bytes() == b"third")
        self.box.wait(lambda: self.report()[0]["state"] == "ok")
        self.assertEqual(self.box.hook_log(), before)                   # no program ran
        self.assertEqual((self.box.vault / "sync/rclone.conf").stat().st_ino, rclone)

    def test_written_after_the_arrival(self):
        self.file.unlink()
        self.up()
        self.assertFalse(self.published.exists())
        self.encrypt(PLAIN)
        self.look_again()
        self.box.wait(self.published.exists)
        self.assertEqual(self.published.read_bytes(), PLAIN)

    def test_changed_registration_starts_over(self):
        self.up()
        self.register("database", "--replace", dest="elsewhere")
        self.look_again()
        self.box.wait((self.box.vault / "elsewhere").exists)
        self.assertFalse(self.published.exists())
        self.box.wait(lambda: len(self.box.hook_log()) == 3)            # withdrawing, arrived

    def second_key_drive(self):
        mount = self.top / "drive2"
        mount.mkdir()
        self.set_drives((self.mount, DRIVE), (mount, SECOND))
        self.bundle("two", f"""
[[item]]
type = "unlock-key"
name = "keepass"
source = "k"
recipient = "{self.unlocking}"
""", {"k": self.identity})
        self.host("laptop", ["cloud", "two"])
        self.drive(["two"], "other", SECOND)
        status, out = self.run_cli("seal", mount)
        self.assertEqual(status, 0, out)
        return mount

    def test_two_drives_with_the_key(self):
        first = self.up()
        mount = self.second_key_drive()
        second = self.up("two", mount)
        found = {d["id"]: d for d in self.status()}
        self.assertEqual([(k["name"], k["differs"]) for k in found[str(SECOND)]["kept"]],
                         [(DEST, False)])
        self.box.set_mounts(one=None)
        self.box.end(first)
        self.box.wait(self.published.exists)
        self.assertEqual(self.published.read_bytes(), PLAIN)
        self.assertEqual(self.box.files(), ["kp-sync", DEST])
        self.box.set_mounts(two=None)
        self.box.end(second)
        self.box.assert_empty()

    def test_two_bundles_with_a_key_of_one_name(self):
        items = [{"type": "unlock-key", "name": "keepass", "source": "k",
                  "recipient": self.unlocking}]
        one = bundle.check(items, {"k": self.identity})
        [(names, message)] = bundle.find_conflicts({"a": one, "b": one})
        self.assertEqual(names, {"a", "b"})
        self.assertIn("keepass", message)

    def test_start_waits_for_the_new_file(self):
        self.up()
        self.script("systemd-run", f"{sys.executable} {os.path.dirname(__file__)}/launcher.py serve {self.mount} "
                    ">/dev/null 2>&1 &")
        self.encrypt(b"new")
        answer = json.loads(self.box.command("start", "--wait", "--json", str(self.mount)))
        self.assertEqual(self.published.read_bytes(), b"new")
        self.assertEqual(answer["locked"][0]["state"], "ok")


class Registering(Locked):
    def list(self):
        status, out = self.run_cli("locked", "list", "--json")
        self.assertEqual(status, 0, out)
        return {one["name"]: one for one in documented(out)}

    def test_list(self):
        self.assertEqual(self.list(), {"database": {
            "name": "database", "key": "keepass", "recipient": self.unlocking,
            "file": str(self.file), "dest": DEST,
            "path": f"{os.environ['XDG_RUNTIME_DIR']}/boundvault/{DEST}", "exists": True,
            "previous": False, "problem": ""}})

    def test_again_and_differently(self):
        self.assertIn("was registered so", self.register())
        self.assertIn("--replace", self.register(dest="x", status=1))
        self.assertEqual(self.list()["database"]["dest"], DEST)
        self.register("database", "--replace", dest="x")
        self.assertEqual(self.list()["database"]["dest"], "x")

    def test_wrong_ones(self):
        for change in ({"dest": "../x"}, {"dest": "state/x"}, {"file": "relative"}, {"file": "/x.age.new"},
                       {"file": "/x.age.previous"},
                       {"recipient": "age1xyz"}, {"key": "No"}, {"more": 1}, {"file": 5}):
            with self.subTest(change):
                self.register("wrong", status=1, **change)
        self.register("inside", dest="kp-sync", status=1)
        self.assertEqual(list(self.list()), ["database"])

    def test_one_spoiled_by_hand(self):
        folder = self.config / "locked.d"
        self.write(folder / "bad.toml", "nonsense")
        self.assertEqual({k: bool(v["problem"]) for k, v in self.list().items()},
                         {"bad": True, "database": False})
        found = {one["name"]: one["state"] for one in self.inspect(1)["locked"]}
        self.assertEqual(found, {"bad": "unusable", "database": "ok"})
        (folder / "bad.toml").write_text((folder / "database.toml").read_text())
        self.assertTrue(all("same place" in one["problem"] for one in self.list().values()))

    def test_remove(self):
        status, out = self.run_cli("locked", "remove", "database")
        self.assertIn("still there", out)
        self.assertTrue(self.file.exists())
        self.assertIn("not registered", self.run_cli("locked", "remove", "database")[1])

    def test_nothing_registered_changes_nothing(self):
        self.run_cli("locked", "remove", "database")
        self.assertNotIn("locked", repr(config.load()))     # as services before it recorded it
        self.assertEqual(self.inspect()["locked"], [])

    def test_only_classic_keys(self):
        for data in b"", b"AGE-PLUGIN-X-1QQ\n", self.identity * 2, b"-----BEGIN X-----\n":
            with self.subTest(data[:12]), self.assertRaises(Refused):
                bundle.check_identity(data)


class Writing(Locked):
    def write_file(self, data, *argv, expected=0, result="ok"):
        return self.answer(["locked", "write", "database", *argv], data, expected, result)

    def check(self, *argv, data=b"", expected=0, result="ok"):
        return self.answer(["locked", "check", "database", *argv, self.mount], data, expected,
                           result)

    def answer(self, argv, data, expected, result):
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.object(sys, "stdin", io.TextIOWrapper(io.BytesIO(data))), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            status = cli.main([*map(str, argv), "--json"])
        answer = documented(out.getvalue())
        self.assertEqual((status, answer["result"]), (expected, result), answer)
        self.assertNotIn(SECRET, out.getvalue() + err.getvalue())
        return answer

    @property
    def previous(self):
        return self.top / "database.key.age.previous"

    def open(self, path):
        return sh("age", "-d", "-i", str(self.top / "unlocking.key"), str(path))

    def test_write_and_check(self):
        self.file.unlink()
        self.check(expected=1, result="not-written")
        answer = self.write_file(PLAIN)
        self.assertEqual(answer, {"result": "ok", "error": "", "name": "database",
                                  "file": str(self.file), "replaced": False, "previous": ""})
        self.assertTrue(self.is_private(self.file))
        self.assertEqual(self.open(self.file), PLAIN)
        self.assertTrue(self.check("--against", "-", data=PLAIN)["compared"])
        self.assertFalse(self.check()["compared"])
        self.check("--against", "-", data=PLAIN + b"x", expected=1, result="different")
        self.check("--against", "-", data=b"", expected=1, result="different")
        for path in self.top.rglob("*"):        # nothing readable was left anywhere
            if path.is_file():
                self.assertFalse(PLAIN in path.read_bytes(), path)

    def test_from_a_file_that_stays(self):
        self.file.unlink()
        original = self.top / "original"
        self.write(original, PLAIN)
        status, out = self.run_cli("locked", "write", "database", original)
        self.assertEqual(status, 0, out)
        self.assertIn("still there, readable", out)
        self.assertEqual(original.read_bytes(), PLAIN)
        self.check("--against", original)

    def test_never_overwritten_silently(self):
        before = self.file.read_bytes()
        self.write_file(b"B", expected=1, result="exists")
        self.assertEqual(self.file.read_bytes(), before)
        answer = self.write_file(b"B", "--replace")
        self.assertEqual((answer["replaced"], answer["previous"]), (True, str(self.previous)))
        self.assertEqual(self.previous.read_bytes(), before)
        # A is in use and B failed: writing C may not lose A.
        self.write_file(b"C", "--replace", expected=1, result="exists")
        self.assertEqual((self.open(self.previous), self.open(self.file)), (PLAIN, b"B"))
        self.previous.unlink()
        self.write_file(b"C", "--replace")
        self.assertEqual((self.open(self.previous), self.open(self.file)), (b"B", b"C"))

    def test_never_keeps_a_readable_one(self):
        """The registered file itself is still the readable one."""
        self.write(self.file, PLAIN)
        self.write_file(PLAIN, "--replace", expected=1, result="failed")
        self.assertEqual(self.file.read_bytes(), PLAIN)
        self.assertFalse(self.previous.exists())

    def test_interrupted_replacement(self):
        """Between keeping the old one and writing the new one; then again."""
        before, real = self.file.read_bytes(), files.store

        def once(path, *args):
            if not path.endswith(".previous"):
                raise KeyboardInterrupt
            real(path, *args)
        with mock.patch.object(files, "store", once), \
                mock.patch.object(sys, "stdin", io.TextIOWrapper(io.BytesIO(b"B"))):
            self.assertEqual(cli.main(["locked", "write", "database", "--replace"]), 130)
        self.assertEqual((self.file.read_bytes(), self.previous.read_bytes()), (before, before))
        self.write_file(b"B", "--replace")
        self.assertEqual((self.open(self.previous), self.open(self.file)), (PLAIN, b"B"))

    def test_full_disk(self):
        before = self.file.read_bytes()
        with mock.patch.object(files.os, "fsync", side_effect=OSError(28, "No space left")):
            self.write_file(b"B", "--replace", expected=1, result="failed")
        self.assertEqual(self.file.read_bytes(), before)
        self.assertEqual([p.name for p in self.top.glob("database.key.age*")], ["database.key.age"])

    def test_link_stays_a_link(self):
        real = self.top / "elsewhere"
        self.file.rename(real)
        self.file.symlink_to(real)
        self.write_file(b"B", "--replace")
        self.assertTrue(self.file.is_symlink())
        self.assertEqual(self.open(real), b"B")
        self.assertEqual(self.open(self.top / "elsewhere.previous"), PLAIN)
        [found] = documented(self.run_cli("locked", "list", "--json")[1])
        self.assertTrue(found["previous"])

    def test_refused(self):
        self.file.unlink()
        self.write_file(b"", expected=1, result="failed")
        self.write_file(b"x" * (locked.MAX_CONTENT + 1), expected=1, result="failed")
        self.assertFalse(self.file.exists())
        self.write_file(b"x" * locked.MAX_CONTENT)      # the largest one opens too
        self.check()
        self.answer(["locked", "write", "nobody"], b"x", 1, "not-registered")
        self.answer(["locked", "check", "nobody", self.mount], b"", 1, "not-registered")

    def test_check_says_why(self):
        self.register("other", key="another", dest="other")
        answer = self.answer(["locked", "check", "other", self.mount], b"", 1, "key-not-on-drive")
        self.assertIn("It brings: keepass", answer["error"])
        self.encrypt(PLAIN, self.recipient)
        self.check(expected=1, result="unusable")
        self.encrypt(PLAIN)
        self.register("database", "--replace", recipient=self.recipient)
        self.assertIn("recipient", self.check(expected=1, result="unusable")["error"])
        self.register("database", "--replace")
        (self.top / "host.key").rename(self.top / "gone")
        self.check(expected=6, result="key-not-available")
        (self.top / "gone").rename(self.top / "host.key")
        bundle_file = self.bundle_file()
        bundle_file.write_bytes(bundle_file.read_bytes()[:-1])
        self.check(expected=1, result="incomplete")
        self.host("laptop", ["cloud"], [self.age_key("stranger")])
        self.seal()
        self.check(expected=1, result="key-not-on-drive")

    def test_new_database(self):
        """As kp-sync does it: write, check, and have it appear."""
        self.file.unlink()
        self.up()
        self.write_file(b"new key")
        self.check("--against", "-", data=b"new key")
        self.look_again()
        self.box.wait(self.published.exists)
        self.assertEqual(self.published.read_bytes(), b"new key")


if __name__ == "__main__":
    unittest.main()
