# SPDX-License-Identifier: GPL-3.0-or-later
"""The source folder encrypted at rest (15.3)."""
import base64
import contextlib
import functools
import io
import json
import os
import pathlib
import pty
import re
import shutil
import socketserver
import struct
import sys
import threading
import unittest
from unittest import mock

from helpers import SECRET, documented, sh
from boundvault import agecrypt, child, cli, encrypting, files, sealing, signing, source
from test_source import Commands

WORDS = "päss wörd 1"


@functools.lru_cache
def folder_key():
    """(identity, source.key, source.pub), made once: age takes its time."""
    identity = sh("age-keygen")
    public = agecrypt.public_half(identity).encode()
    return identity, child.run_answering(["age", "-p"], identity, WORDS.encode())[1], public


class Encrypted(Commands):
    def setUp(self):
        super().setUp()
        self.cloud = self.root / "bundles" / "cloud"
        self.windows(WORDS)

    def windows(self, *answers):
        """What the askpass program answers, one after another, then the last again."""
        for number, answer in enumerate(answers):
            self.write(self.top / f"answer{number}", answer + "\n")
        self.write(self.top / "asked", "")
        self.script("askpass", f'n=$(wc -l <{self.top}/asked); echo "$1" >>{self.top}/asked\n'
                               f'[ $n -lt {len(answers)} ] || n={len(answers) - 1}\n'
                               f"cat {self.top}/answer$n")
        os.environ.update(SSH_ASKPASS=str(self.bin / "askpass"), DISPLAY=":none")

    def asked(self):
        return (self.top / "asked").read_text().splitlines()

    def with_key(self):
        """An encrypted folder whose payload is still readable."""
        _, key, public = folder_key()
        self.write(self.root / "source.key", key)
        self.write(self.root / "source.pub", public + b"\n")

    def encrypted(self):
        """The same, all encrypted."""
        self.with_key()
        self.store("cloud", "rclone.conf", self.payload)
        (self.cloud / "rclone.conf").unlink()

    def store(self, bundle, name, data):
        self.write(self.root / "bundles" / bundle / f"{name}.age",
                   sh("age", "-r", folder_key()[2].decode(), data=data))

    def content(self, name="rclone.conf"):
        identity = self.top / "identity"
        self.write(identity, folder_key()[0])
        return sh("age", "-d", "-i", str(identity), str(self.cloud / f"{name}.age"))

    def files(self):
        return sorted(p.name for p in self.cloud.iterdir())

    def lock_signing_key(self, passphrase):
        self.key = self.ssh_key("locked", passphrase)
        self.trust(self.key)
        config = self.config / "config.toml"
        config.write_text(config.read_text().replace("/signing", "/locked"))
        self.log.unlink()               # making the key named the passphrase, not we

    def assert_not_told(self):
        """No program got the passphrase as an argument or variable."""
        told = self.log.read_text()
        self.assertIn("ssh-keygen", told)
        self.assertFalse(WORDS in told, "the passphrase was in arguments or variables")

    def answer(self, *argv, expected=0, result="ok"):
        status, answer = self.json(*argv[:1], *argv[1:], "--json")
        self.assertEqual((status, answer["result"]), (expected, result), answer)
        return answer

    def put(self, *argv, data=b"", expected=0, result="ok"):
        out = io.StringIO()
        stdin = io.TextIOWrapper(io.BytesIO(data))
        with mock.patch.object(sys, "stdin", stdin), contextlib.redirect_stdout(out), \
                contextlib.redirect_stderr(io.StringIO()):
            status = cli.main(["source", "put", *map(str, argv), "--json"])
        answer = documented(out.getvalue())
        self.assertEqual((status, answer["result"]), (expected, result), answer)
        return answer

    def drive_state(self):
        [found] = self.show()["drives"]
        return found["seal_needed"], found["reasons"]


class Migration(Encrypted):
    def test_whole_way(self):
        self.seal()
        self.assertEqual(self.asked(), [])
        answer = self.answer("source", "encrypt")
        self.assertEqual(answer, {
            "result": "ok", "error": "", "created": True, "deleted": [], "remaining": [],
            "encrypted": ["bundles/cloud/rclone.conf.age"],
            "readable": ["bundles/cloud/rclone.conf"]})
        self.assertIn("needs neither this computer nor a drive", self.asked()[0])
        self.assertEqual((self.cloud / "rclone.conf").read_bytes(), self.payload)
        self.assertEqual(self.drive_state(), (False, []))       # not to be sealed for this
        self.assertEqual(self.show()["readable"], ["bundles/cloud/rclone.conf"])
        answer = self.answer("source", "encrypt", "--delete-readable")
        self.assertEqual(answer["deleted"], ["bundles/cloud/rclone.conf"])
        self.assertEqual(self.files(), ["bundle.toml", "rclone.conf.age"])
        self.assertEqual(self.drive_state(), (False, []))
        found = self.show()
        self.assertEqual((found["encrypted"], found["contents_checked"], found["readable"]),
                         (True, False, []))
        self.seal()
        self.assertIn("RCLONE_CONFIG", self.inspect_ok())
        for path in self.root.rglob("*"):
            if path.is_file():
                self.assertNotIn(SECRET.encode(), path.read_bytes())
                self.assertFalse(path.stat().st_mode & 0o077, path)
        self.assert_not_told()

    def test_by_hand_with_age_alone(self):
        self.encrypted()
        status, identity, _ = child.run_answering(["age", "-d", str(self.root / "source.key")],
                                                  b"", WORDS.encode())
        self.assertEqual((status, identity), (0, folder_key()[0]))
        self.assertEqual(self.content(), self.payload)

    def interrupted(self, step):
        """Die while the file number `step` is half written, then go on."""
        self.seal()
        self.write(self.cloud / "bundle.toml", (self.cloud / "bundle.toml").read_text() + """
[[item]]
type = "env"
name = "TOKEN"
source = "token"
""")
        self.write(self.cloud / "token", SECRET)
        real, at = files.replace, 0

        def dies(path, data, temporary=None, **options):
            nonlocal at
            at -= 1
            if at == 0:
                fd = os.open(temporary or f"{path}.new", os.O_WRONLY | os.O_CREAT, 0o600)
                os.write(fd, data[:len(data) // 2])
                os._exit(77)
            real(path, data, temporary, **options)
        pid = os.fork()
        if not pid:
            with contextlib.suppress(BaseException), contextlib.redirect_stdout(io.StringIO()):
                at = step
                with mock.patch.object(files, "replace", dies):
                    cli.main(["source", "encrypt"])
            os._exit(1)
        self.assertEqual(os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1]), 77)
        self.assertEqual((self.cloud / "token").read_text(), SECRET)
        self.assertEqual(self.show()["bundles"][0]["problem"], "")
        self.assertEqual(self.answer("source", "encrypt")["created"], step < 3)
        self.assertEqual(self.files(), ["bundle.toml", "rclone.conf", "rclone.conf.age",
                                        "token", "token.age"])

    def test_interrupted_at_the_public_half(self):
        self.interrupted(1)

    def test_interrupted_at_the_key(self):
        self.interrupted(2)

    def test_interrupted_at_the_first_payload(self):
        self.interrupted(3)

    def test_interrupted_at_the_second_payload(self):
        self.interrupted(4)

    def test_interrupted_at_the_record(self):
        self.interrupted(5)

    def test_interrupted_deletion(self):
        self.encrypted()
        self.store("cloud", "token", SECRET.encode())
        self.write(self.cloud / "bundle.toml", (self.cloud / "bundle.toml").read_text() +
                   '\n[[item]]\ntype = "env"\nname = "TOKEN"\nsource = "token"\n')
        for name, data in ("rclone.conf", self.payload), ("token", SECRET):
            self.write(self.cloud / name, data)
        real = os.unlink

        def once(path, **options):
            real(path, **options)
            raise KeyboardInterrupt
        with mock.patch.object(encrypting.os, "unlink", once):
            self.assertEqual(cli.main(["source", "encrypt", "--delete-readable"]), 130)
        self.assertEqual(len(self.files()), 4)
        self.answer("source", "encrypt", "--delete-readable")
        self.assertEqual(self.files(), ["bundle.toml", "rclone.conf.age", "token.age"])

    def test_links(self):
        self.with_key()
        real = self.top / "elsewhere.conf"
        self.write(real, self.payload)
        (self.cloud / "rclone.conf").unlink()
        (self.cloud / "rclone.conf").symlink_to(real)
        self.answer("source", "encrypt")
        self.assertEqual(self.content(), self.payload)
        answer = self.answer("source", "encrypt", "--delete-readable")
        self.assertEqual(answer["remaining"], [os.path.realpath(real)])
        self.assertEqual(real.read_bytes(), self.payload)
        self.assertEqual(self.files(), ["bundle.toml", "rclone.conf.age"])

    def test_copies_that_differ(self):
        self.encrypted()
        self.write(self.cloud / "rclone.conf", "another")
        for argv in ("source", "encrypt"), ("source", "encrypt", "--delete-readable"):
            self.answer(*argv, expected=1, result="different")
        self.answer("seal", self.mount, expected=1, result="different")
        self.assertFalse(self.folder.exists())
        self.assertEqual((self.cloud / "rclone.conf").read_text(), "another")
        self.assertEqual(self.content(), self.payload)

    def test_changed_between_comparing_and_deleting(self):
        self.encrypted()
        self.write(self.cloud / "rclone.conf", self.payload)
        real = sealing.carry_over

        def edited(*args):
            real(*args)
            self.write(self.cloud / "rclone.conf", "newer")
        with mock.patch.object(sealing, "carry_over", edited):
            self.answer("source", "encrypt", "--delete-readable", expected=1, result="different")
        self.assertEqual((self.cloud / "rclone.conf").read_text(), "newer")

    def test_unfinished_file_is_deleted_too(self):
        self.encrypted()
        self.write(self.cloud / source.UNFINISHED, SECRET)
        answer = self.answer("source", "encrypt", "--delete-readable")
        self.assertEqual(answer["deleted"], [f"bundles/cloud/{source.UNFINISHED}"])
        self.assertEqual(self.files(), ["bundle.toml", "rclone.conf.age"])

    def test_edited_readable_copy_is_not_called_sealed(self):
        self.encrypted()
        self.answer("seal", self.mount)
        self.assertIs(self.drive_state()[0], False)
        self.write(self.cloud / "rclone.conf", "newer")
        self.assertIsNone(self.drive_state()[0])

    def test_key_too_large_for_the_pipe(self):
        self.encrypted()
        self.write(self.root / "source.key", folder_key()[1] + b"x" * 60000)
        self.answer("seal", self.mount, expected=1, result="failed")

    def test_full_disk(self):
        self.with_key()
        with mock.patch.object(files.os, "fsync", side_effect=OSError(28, "No space left")):
            self.answer("source", "encrypt", expected=1, result="failed")
        self.assertEqual(self.files(), ["bundle.toml", "rclone.conf"])
        self.answer("source", "encrypt")

    def test_not_encrypted_yet(self):
        self.answer("source", "encrypt", "--delete-readable", expected=1, result="failed")
        self.with_key()
        self.answer("source", "encrypt", "--delete-readable", expected=1, result="failed")
        self.assertEqual(self.files(), ["bundle.toml", "rclone.conf"])
        self.assertEqual(self.asked(), [])

    def test_two_new_passphrases_that_differ(self):
        self.windows("one", "two")
        self.answer("source", "encrypt", expected=9, result="no-passphrase")
        self.assertEqual(sorted(p.name for p in self.root.iterdir()),
                         ["bundles", "drives", "hosts"])

    def test_names_that_collide(self):
        self.bundle("cloud", "".join(f'[[item]]\ntype = "file"\nsource = "{n}"\ndest = "{n}"\n'
                                     for n in ("a", "a.age")), {"a": b"1", "a.age": b"2"})
        self.answer("source", "encrypt", expected=1, result="failed")
        self.assertFalse((self.root / "source.key").exists())

    def digests(self):
        """The bundles in sealed.json that have a digest of their contents."""
        known = json.loads((self.state / "sealed.json").read_text())
        return [n for r in known.values() for n, b in r["bundles"].items() if "digest" in b]

    def test_no_digest_of_the_contents_is_kept(self):
        """With it a weak secret could be guessed without the passphrase."""
        self.seal()
        old = (self.state / "sealed.json").read_bytes()
        self.assertEqual(self.digests(), ["cloud"])
        self.answer("source", "encrypt")
        self.assertEqual((self.digests(), self.drive_state()), ([], (False, [])))
        self.answer("source", "encrypt", "--delete-readable")
        self.assertEqual((self.digests(), self.drive_state()), ([], (False, [])))
        self.seal()
        self.assertEqual((self.digests(), self.drive_state()), ([], (False, [])))
        # What an earlier version kept for another drive goes at the next seal, and only that.
        path = self.state / "sealed.json"
        known = {**json.loads(path.read_text()), "OTHER:1": next(iter(json.loads(old).values()))}
        self.write(path, json.dumps(known))
        self.assertEqual(self.digests(), ["cloud"])
        with mock.patch.object(sealing, "_write", side_effect=OSError(5, "gone")):
            self.answer("seal", self.mount, expected=1, result="failed")
        self.assertEqual(self.digests(), [])            # also if the seal fails
        self.write(path, json.dumps(known))
        self.seal()
        self.assertEqual(self.digests(), [])
        left = json.loads(path.read_text())["OTHER:1"]
        self.assertEqual(left["bundles"]["cloud"]["stored"], known["OTHER:1"]["bundles"]["cloud"]["stored"])
        self.put("cloud", "rclone.conf", "--replace", data=b"[new]\n")
        self.assertEqual(self.drive_state(), (True, ["contents of bundle cloud changed"]))

    def test_changed_since_the_seal_stays_so(self):
        self.seal()
        self.write(self.cloud / "rclone.conf", "changed")
        self.with_key()
        self.answer("source", "encrypt")
        self.assertEqual(self.drive_state(), (True, ["contents of bundle cloud changed"]))

    def test_record_of_an_older_version(self):
        self.encrypted()
        self.seal()
        path = sealing._records(str(self.state))
        with open(path, encoding="utf-8") as file:
            known = json.load(file)
        for record in known.values():
            del record["bundles"]["cloud"]["stored"]
        self.write(self.top / "old", json.dumps(known))
        shutil.copy(self.top / "old", path)
        self.assertEqual(self.drive_state(), (None, []))


class Sealing(Encrypted):
    def setUp(self):
        super().setUp()
        self.encrypted()

    def test_one_passphrase_for_both(self):
        self.lock_signing_key(WORDS)
        self.answer("seal", self.mount)
        self.assertEqual(len(self.asked()), 1)
        self.assertIn("to seal drive daily", self.asked()[0])
        self.assert_not_told()
        self.inspect_ok()

    def test_two_passphrases_and_the_failed_try_is_silent(self):
        self.lock_signing_key("another")
        self.windows(WORDS, "another")
        agent = self.top / "agent"
        pid = int(sh("ssh-agent", "-a", str(agent)).split(b"SSH_AGENT_PID=")[1].split(b";")[0])
        self.addCleanup(os.kill, pid, 15)
        os.environ["SSH_AUTH_SOCK"] = str(agent)
        err = self.top / "err"
        saved = os.dup(2)
        with open(err, "wb") as file:
            os.dup2(file.fileno(), 2)
            try:
                self.answer("seal", self.mount)
            finally:
                os.dup2(saved, 2)
                os.close(saved)
        self.assertEqual(err.read_text(), "")
        self.assertEqual(len(self.asked()), 2)
        self.assertIn("signing key", self.asked()[1])
        listed = child.run(["ssh-add", "-l"])
        self.assertIn(b"no identities", listed[1])
        self.inspect_ok()

    def test_agent_that_offers_the_key_but_refuses(self):
        """As GNOME's does with a key in ~/.ssh."""
        self.lock_signing_key(WORDS)
        public = base64.b64decode(pathlib.Path(f"{self.key}.pub").read_text().split()[1])
        asked = []

        def text(data):
            return struct.pack(">I", len(data)) + data

        class Agent(socketserver.StreamRequestHandler):
            def handle(self):
                while size := self.rfile.read(4):
                    kind = self.rfile.read(struct.unpack(">I", size)[0])[0]
                    asked.append(kind)
                    self.wfile.write(text(b"\x0c\0\0\0\x01" + text(public) + text(b"")
                                          if kind == 11 else b"\x05"))     # the list, or failure

        path = str(self.top / "agent")
        server = socketserver.ThreadingUnixStreamServer(path, Agent)
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        os.environ["SSH_AUTH_SOCK"] = path
        status, _, err = child.run(["ssh-keygen", "-Y", "sign", "-n", "x", "-f", str(self.key)])
        self.assertEqual((status != 0, b"agent refused" in err, 13 in asked), (True, True, True))
        asked.clear()
        self.answer("seal", self.mount)
        self.assertEqual((len(self.asked()), asked), (1, []))
        self.inspect_ok()

    def test_questions_are_as_promised(self):
        """Password managers recognise them by the expressions of integration.rst."""
        page = (pathlib.Path(__file__).parents[1] / "docs/integration.rst").read_text()
        folder, signing_key, _ = re.findall(r"^   (boundvault: passphrase .*)$", page, re.M)
        self.lock_signing_key("another")
        self.windows(WORDS, "another")
        self.answer("seal", self.mount)
        first, second = self.asked()
        self.assertEqual(re.fullmatch(folder, first).groups(),
                         (str(self.root), "to seal drive daily"))
        self.assertEqual(re.fullmatch(signing_key, second).groups(),
                         (str(self.key), "to seal drive daily"))
        self.assertIsNone(re.fullmatch(folder, second))
        self.assertIsNone(re.fullmatch(signing_key, first))
        self.store("cloud", "rclone.conf", self.payload)
        for options, purpose in ((), "to encrypt what is readable"), \
                (("--delete-readable",), "to delete the readable copies"):
            self.windows(WORDS)
            self.write(self.cloud / "rclone.conf", self.payload)
            self.answer("source", "encrypt", *options)
            [asked] = self.asked()
            self.assertEqual(re.fullmatch(folder, asked).groups(), (str(self.root), purpose))
        self.addCleanup(os.chdir, os.getcwd())
        os.chdir(self.root.parent)                      # a relative path is made absolute
        self.windows(WORDS, "another")
        self.answer("seal", "--source", self.root.name, self.mount)
        self.assertEqual(re.fullmatch(folder, self.asked()[0])[1], str(self.root))
        # A new one must never be taken for one of them, not even by its folder's name.
        new = self.root.parent / "boundvault: passphrase of the source folder "
        shutil.copytree(self.root, new)
        for name in ("source.key", "source.pub"):
            (new / name).unlink()
        shutil.rmtree(new / "bundles/cloud")
        self.windows(WORDS)
        self.answer("source", "encrypt", "--source", new)
        self.assertEqual(len(self.asked()), 2)
        for asked in self.asked():
            self.assertRegex(asked, "^boundvault: (the same )?new passphrase")
            for known in folder, signing_key:
                self.assertIsNone(re.fullmatch(known, asked))

    def test_wrong_or_missing(self):
        self.windows("wrong")
        answer = self.answer("seal", self.mount, expected=9, result="no-passphrase")
        self.assertIn("source folder", answer["error"])
        del os.environ["DISPLAY"]
        self.answer("seal", self.mount, expected=9, result="no-passphrase")
        for bad in "", "a\x03b", "x" * 1001:
            self.windows(bad)
            os.environ["DISPLAY"] = ":none"
            self.answer("seal", self.mount, expected=9, result="no-passphrase")
        self.assertFalse(self.folder.exists())

    def test_dry_run_asks_nothing(self):
        self.assertFalse(self.answer("seal", self.mount, "--dry-run")["contents_checked"])
        self.assertEqual(self.asked(), [])

    def test_contents_are_checked_before_writing(self):
        self.bundle("cloud", '[[item]]\ntype = "env"\nname = "TOKEN"\nsource = "token"\n', {})
        self.store("cloud", "token", b"two\nlines")
        self.assertEqual(self.show()["bundles"][0]["problem"], "")
        self.answer("seal", self.mount, expected=1, result="failed")
        self.assertFalse(self.folder.exists())

    def test_damaged(self):
        path = self.cloud / "rclone.conf.age"
        whole = path.read_bytes()
        path.write_bytes(whole[:-1] + bytes([whole[-1] ^ 1]))
        answer = self.answer("seal", self.mount, expected=1, result="failed")
        self.assertIn("rclone.conf.age", answer["error"])
        path.write_bytes(whole)
        other = agecrypt.public_half(sh("age-keygen"))
        self.write(self.root / "source.pub", other + "\n")
        self.assertIn("does not belong", self.answer(
            "seal", self.mount, expected=1, result="failed")["error"])

    def test_lost_key_is_named(self):
        (self.root / "source.key").unlink()
        self.assertIn("is source.key missing", self.show()["bundles"][0]["problem"])

    def test_on_a_terminal(self):
        for name in "DISPLAY", "SSH_ASKPASS":
            del os.environ[name]
        self.lock_signing_key(WORDS)
        pid, terminal = pty.fork()
        if not pid:
            with contextlib.suppress(BaseException):
                signing._ASKPASS = ("/no/default",)
                os._exit(cli.main(["seal", str(self.mount)]))
            os._exit(99)
        shown, sent = b"", False
        with contextlib.suppress(OSError):
            while part := os.read(terminal, 4096):
                shown += part
                if b"to seal drive daily:" in shown and not sent:
                    sent = os.write(terminal, WORDS.encode() + b"\n")
        os.close(terminal)
        self.assertEqual(os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1]), 0, shown)
        self.assertNotIn(WORDS.encode(), shown)
        self.inspect_ok()


class NewKey(Encrypted):
    def new_key(self, *argv, **expected):
        return self.answer("source", "new-key", *argv, **expected)

    def item(self, bundle):
        return self.root / "bundles" / bundle / "bundle.toml"

    def test_into_a_new_bundle(self):
        self.encrypted()
        answer = self.new_key("keepass", "unlock")
        public = answer["recipient"]
        self.assertEqual(answer, {
            "result": "ok", "error": "", "name": "keepass", "bundle": "unlock", "created": True,
            "recipient": public, "stored": "bundles/unlock/keepass.key.age"})
        identity = self.top / "identity"
        self.write(identity, folder_key()[0])
        private = sh("age", "-d", "-i", str(identity),
                     str(self.root / "bundles" / "unlock" / "keepass.key.age"))
        self.assertEqual(agecrypt.public_half(private), public)
        secret = private.split(b"\n")[-2]
        self.assertTrue(secret.startswith(b"AGE-SECRET-KEY-1"))
        for path in self.top.rglob("*"):        # in no file, argument or variable
            if path.is_file():
                self.assertFalse(secret in path.read_bytes(), path)
        self.host("laptop", ["cloud", "unlock"])
        self.drive(["cloud", "unlock"])
        self.assertIn({"type": "unlock-key", "name": "keepass", "recipient": public},
                      self.show()["bundles"][1]["items"])
        self.assertEqual(self.asked(), [])
        self.seal()
        self.assertIn("unlocking key keepass", self.inspect_ok())

    def test_into_an_old_one_with_its_comments(self):
        self.encrypted()
        text = "# mine\n" + self.item("cloud").read_text().rstrip() + "  # last"
        self.write(self.item("cloud"), text)
        self.assertFalse(self.new_key("keepass", "cloud")["created"])
        self.assertTrue(self.item("cloud").read_text().startswith(text + "\n"))
        self.assertEqual(self.show()["bundles"][0]["problem"], "")
        self.new_key("keepass", "cloud", expected=1, result="exists")
        self.new_key("keepass", "another", expected=1, result="exists")
        self.assertFalse(self.item("another").parent.exists())

    def test_refused(self):
        self.new_key("keepass", "cloud", expected=1, result="failed")   # it would be readable
        self.encrypted()
        self.write(self.item("cloud"), 'item = [{type = "file", source = "rclone.conf", '
                                       'dest = "x"}]\n')
        before = self.files(), self.item("cloud").read_text()
        self.new_key("keepass", "cloud", expected=1, result="failed")
        self.new_key("Not valid", "cloud", expected=1, result="failed")
        self.assertEqual((self.files(), self.item("cloud").read_text()), before)

    def test_interrupted(self):
        self.encrypted()
        real = encrypting._store

        def once(folder, name, data):
            if name == "bundle.toml":
                raise KeyboardInterrupt
            return real(folder, name, data)
        with mock.patch.object(encrypting, "_store", once):
            self.assertEqual(cli.main(["source", "new-key", "keepass", "unlock"]), 130)
        self.assertIn("delete that file", self.new_key("keepass", "unlock", expected=1,
                                                       result="exists")["error"])
        (self.root / "bundles" / "unlock" / "keepass.key.age").unlink()
        self.new_key("keepass", "unlock")

    def test_key_of_another_recipient(self):
        self.encrypted()
        self.new_key("keepass", "cloud")
        self.put("cloud", "keepass.key", "--replace", data=sh("age-keygen"), expected=1,
                 result="failed")
        self.store("cloud", "keepass.key", sh("age-keygen"))
        self.assertIn("does not belong", self.answer("seal", self.mount, expected=1,
                                                     result="failed")["error"])
        self.store("cloud", "keepass.key", b"AGE-PLUGIN-X-1QQ\n")      # age would run a program
        self.answer("seal", self.mount, expected=1, result="failed")


class Put(Encrypted):
    def test_encrypted_without_a_passphrase(self):
        self.encrypted()
        self.seal()
        self.write(self.top / "asked", "")
        self.put("cloud", "rclone.conf", data=b"x", expected=1, result="exists")
        self.assertEqual(self.content(), self.payload)
        answer = self.put("cloud", "rclone.conf", "--replace", data=b"new")
        self.assertEqual(answer, {"result": "ok", "error": "", "encrypted": True, "used": True,
                                  "stored": "bundles/cloud/rclone.conf.age", "replaced": True})
        self.assertEqual(self.content(), b"new")
        self.assertEqual(self.drive_state(), (True, ["contents of bundle cloud changed"]))
        self.assertEqual(self.asked(), [])

    def test_from_a_file(self):
        self.encrypted()
        self.write(self.top / "token", SECRET)
        answer = self.put("cloud", "token", self.top / "token")
        self.assertFalse(answer["used"])
        self.assertEqual((self.top / "token").read_text(), SECRET)
        self.assertEqual(self.content("token"), SECRET.encode())

    def test_never_over_another_payload(self):
        """x.age is what the encrypted x would be called."""
        self.with_key()
        for name in "x", "box.key":
            self.bundle("cloud", f'[[item]]\ntype = "file"\nsource = "{name}.age"\ndest = "a"\n',
                        {f"{name}.age": b"mine"})
            if name == "x":
                self.put("cloud", "x", data=b"other", expected=1, result="failed")
                self.put("cloud", "x", "--replace", data=b"other", expected=1, result="failed")
            else:
                self.answer("source", "new-key", "box", "cloud", expected=1, result="failed")
            self.assertEqual((self.cloud / f"{name}.age").read_bytes(), b"mine")

    def test_readable_folder_stays_so(self):
        answer = self.put("cloud", "rclone.conf", "--replace", data=b"new")
        self.assertFalse(answer["encrypted"])
        self.assertEqual((self.cloud / "rclone.conf").read_bytes(), b"new")
        self.assertEqual(self.files(), ["bundle.toml", "rclone.conf"])

    def test_refused(self):
        self.bundle("keys", '[[item]]\ntype = "ssh-agent"\nsource = "id"\n'
                    '[[item]]\ntype = "env"\nname = "TOKEN"\nsource = "token"\n', {})
        self.with_key()
        for argv, data in ((("cloud", "new"), b""), (("keys", "id"), b"no key"),
                           (("keys", "token"), b"a\nb"), (("cloud", "../x"), b"x"),
                           (("nothing", "x"), b"x"), (("cloud", "bundle.toml", "--replace"), b"x"),
                           (("cloud", "big"), b"x" * (source.MAX_PAYLOAD + 1)),
                           (("cloud", "rclone.conf", "--replace"), b"readable beside it")):
            with self.subTest(argv):
                self.put(*argv, data=data, expected=1, result="failed")
        self.assertEqual(self.files(), ["bundle.toml", "rclone.conf"])


if __name__ == "__main__":
    unittest.main()
