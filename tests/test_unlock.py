# SPDX-License-Identifier: GPL-3.0-or-later
"""A host key with a passphrase: the process that keeps it, and those who need it."""
import concurrent.futures
import contextlib
import functools
import json
import os
import pathlib
import re
import signal
import socket
import subprocess
import sys
import time
import unittest
from unittest import mock

from helpers import DRIVE, SECRET, World, sh
from test_publish import LAUNCHER, SECOND, Host

from boundvault import KeyNotAvailable, Refused, agecrypt, child, config, files, hostkey, keeper, signing

WORDS = "höst wörd 7"
QUESTION = re.compile(r"boundvault: passphrase of the host key (/.+), (to [^,]+):")


@functools.lru_cache
def host_key():
    """(identity, the same with a passphrase), made once: age takes its time."""
    identity = sh("age-keygen")
    return identity, agecrypt.encrypt_with_passphrase(identity, WORDS.encode())


class Unlocking(World):
    def setUp(self):
        super().setUp()
        self.path = self.top / "host.key"
        self.write(self.path, host_key()[1])
        self.write(self.top / "readable", host_key()[0])
        self.recipient = sh("age-keygen", "-y", str(self.top / "readable")).decode().strip()
        (self.top / "readable").unlink()
        text = (self.config / "config.toml").read_text()
        self.settings = re.sub('recipients = .*', f'recipients = ["{self.recipient}"]\n'
                               f'askpass = "{self.bin}/asks"', text)
        self.write(self.config / "config.toml", self.settings)
        self.host("laptop", ["cloud"])
        self.box = Host(self)
        self.session = self.top / "session"
        self.session.write_text("x11")
        self.box.env.update(BV_SESSION=str(self.session), DISPLAY=":none")
        # What systemd would do, with the test's stand-ins inside.
        self.script("systemd-run", f'echo "$*" >>{self.top}/units\n'
                    'while [ "$1" != -- ]; do shift; done; shift 4\n'
                    f"setsid sh -c 'echo $$ >>{self.top}/started; exec \"$0\" \"$@\"' "
                    f'{sys.executable} {LAUNCHER} "$@" >>{self.top}/journal 2>&1 </dev/null &')
        self.answers(WORDS)
        self.addCleanup(self.end_units)
        patch = mock.patch.dict(os.environ, self.box.env)
        patch.start()
        self.addCleanup(patch.stop)

    def answers(self, *answers, before="", after=""):
        """What the window gives, one after another, then the last again. None is a cancel."""
        (self.top / "asked").touch()
        done = len(self.asked())
        for number, answer in enumerate(answers, done):
            (self.top / f"answer{number}").unlink(missing_ok=True)
            if answer is not None:
                self.write(self.top / f"answer{number}", answer + "\n")
        last = done + len(answers) - 1
        self.script("asks", f'n=$(wc -l <{self.top}/asked); echo "$1" >>{self.top}/asked\n'
                            f"echo $$ $PPID >>{self.top}/windows\n{before}\n"
                            f"[ $n -lt {last} ] || n={last}\n"
                            f"cat {self.top}/answer$n 2>/dev/null || exit 1\n{after}")

    def asked(self):
        return (self.top / "asked").read_text().splitlines()

    def windows(self):
        """[(process id of a window, of who opened it)]."""
        path = self.top / "windows"
        return [tuple(map(int, line.split())) for line in path.read_text().splitlines()] \
            if path.exists() else []

    def keeper(self):
        """The keeper's process id, None if there is none."""
        connection = keeper._connect()
        if not connection:
            return None
        with connection:
            return keeper._peer(connection)[0]

    def gone(self, pid):
        return child.start_time(pid) is None

    def end_units(self):
        path = self.top / "started"
        for pid in map(int, path.read_text().split() if path.exists() else ()):
            if not self.gone(pid) and str(LAUNCHER) in "".join(
                    pathlib.Path(f"/proc/{pid}/cmdline").read_text()):
                os.kill(pid, signal.SIGKILL)
                self.box.wait(lambda p=pid: self.gone(p))

    def condition(self):
        return keeper.condition(str(self.path))

    def need(self, drive=str(DRIVE), seconds=30):
        keeper.need(str(self.path), drive, seconds)

    def refuses(self, words, *args):
        with self.assertRaisesRegex(KeyNotAvailable, words):
            self.need(*args)

    def in_background(self, function, *args):
        pool = concurrent.futures.ThreadPoolExecutor(1)
        self.addCleanup(pool.shutdown)
        return pool.submit(function, *args)

    def seconds_to_answer(self, seconds):
        self.write(self.config / "config.toml", self.settings.replace(
            "[host]", f"[host]\npassphrase_wait = {seconds}", 1))


class Keeper(Unlocking):
    def test_asks_once_and_opens(self):
        self.assertEqual(self.condition(), "locked")
        self.need()
        self.need()
        self.assertEqual((self.condition(), len(self.asked())), ("unlocked", 1))
        page = (LAUNCHER.parents[1] / "docs/integration.rst").read_text()
        self.assertIn(QUESTION.pattern, page)       # as promised to password managers
        self.assertEqual(QUESTION.fullmatch(self.asked()[0]).groups(),
                         (str(self.path), f"to open drive {DRIVE}"))
        data = agecrypt.encrypt(b"x" * 3000000, [self.recipient])
        self.assertEqual(keeper.open_bundle(str(self.path), data), b"x" * 3000000)
        with self.assertRaisesRegex(Refused, "cannot be decrypted"):
            keeper.open_bundle(str(self.path), data[:-1])
        self.assertIn("LimitCORE=0", (self.top / "units").read_text())
        self.assertIn("MemorySwapMax=0", (self.top / "units").read_text())
        folder = self.box.vault / "state"
        self.assertEqual((folder / "key").stat().st_mode & 0o777, 0o600)
        # The secrets are in no argument, variable, log or file.
        seen = self.log.read_bytes() + (self.top / "journal").read_bytes()
        for path in (p for p in folder.iterdir() if p.is_file()):
            seen += path.read_bytes()
        self.assertNotIn(b"AGE-SECRET-KEY", seen)
        self.assertNotIn(WORDS.encode(), seen)

    def test_the_program_of_the_user_manager(self):
        """What `status` names is what opens the window."""
        text = re.sub("askpass = .*\n", "", self.settings)
        self.write(self.config / "config.toml", text)
        with mock.patch.dict(os.environ, SSH_ASKPASS=str(self.bin / "asks")), \
                mock.patch.object(signing, "ASKPASS", ()):
            self.box.env["SSH_ASKPASS"] = os.environ["SSH_ASKPASS"]
            self.assertEqual(json.loads(self.box.command("status", "--json"))["askpass"],
                             str(self.bin / "asks"))
            self.need()
        self.assertEqual(len(self.asked()), 1)

    def test_a_serial_number_with_a_comma(self):
        """The question has none, so that password managers still recognise it."""
        self.need("SER,1, 2:AB12-CD34")
        self.assertEqual(QUESTION.fullmatch(self.asked()[0]).group(2),
                         "to open drive SER_1_ 2:AB12-CD34")

    def test_a_later_source_with_a_wrong_path(self):
        self.write(self.config / "config.toml", self.settings.replace(
            'identity = ["file"]', 'identity = ["file", "other"]')
            + '\n[source.other]\ntype = "file"\npath = "not/absolute"\n')
        self.need()
        self.box.command("unlock")

    def test_wrong_then_right_from_one_process(self):
        self.answers("wrong", "wrong again", WORDS)
        self.need()
        self.assertEqual((len(self.asked()), len(set(self.asked()))), (3, 1))
        self.assertEqual(len({parent for _, parent in self.windows()}), 1)

    def test_wrong_three_times_and_then_a_new_process(self):
        self.answers("a", "b", "c", WORDS)
        self.refuses("wrong 3 times")
        self.assertEqual(len(self.asked()), 3)
        self.need()                         # a password manager may look into its store again
        self.assertNotEqual(self.windows()[2][1], self.windows()[3][1])

    def test_cancelled(self):
        self.answers(None)
        self.refuses("no passphrase was given$")
        self.assertEqual((self.condition(), len(self.asked())), ("locked", 1))

    def test_the_program_that_asks_fails(self):
        """Its words are not repeated: they could have anything."""
        for body, words in (("echo SECRET >&2; exit 1", "may have failed; run .*asks test to"),
                            ("exit 5", "failed with status 5"), ("kill -9 $$", "signal 9"),
                            ("head -c 300000 /dev/zero >&2; exit 1", "may have failed")):
            self.script("asks", body)
            with self.assertRaisesRegex(KeyNotAvailable, words) as found:
                self.need()
            self.assertNotIn("SECRET", str(found.exception))
            found = json.loads(self.box.command("unlock", "--json", status=9))
            self.assertRegex(found["error"], words)
        self.assertNotIn("SECRET", (self.top / "journal").read_text())

    def test_not_answered_in_time(self):
        self.seconds_to_answer(10)
        self.answers(WORDS, before="exec sleep 60")
        start = time.monotonic()
        self.refuses("not given in time")
        self.assertLess(time.monotonic() - start, 14)
        self.assertTrue(self.gone(self.windows()[0][0]))

    def test_one_window_for_all_who_wait(self):
        self.answers(WORDS, before="sleep 1")
        waiting = [self.in_background(self.need, d) for d in (str(DRIVE), str(SECOND))]
        self.box.wait(lambda: self.condition() == "asking")
        for one in waiting:
            one.result(20)
        self.assertEqual(len(self.asked()), 1)

    def test_who_goes_does_not_take_the_window_from_others(self):
        self.answers(WORDS, before="sleep 2")
        first = self.client({"request": "need", "path": str(self.path), "drive": "a"})
        self.box.wait(self.windows)
        second = self.in_background(self.need)
        time.sleep(0.5)
        first.close()
        second.result(20)
        self.assertEqual(len(self.asked()), 1)

    def test_nobody_waits_any_more(self):
        self.answers(WORDS, before="exec sleep 60")
        only = self.client({"request": "need", "path": str(self.path), "drive": "a"})
        self.box.wait(self.windows)
        only.close()
        self.box.wait(lambda: self.gone(self.windows()[0][0]) and not self.keeper())

    def test_unlock_answers_the_open_question(self):
        self.answers(WORDS, before="exec sleep 60")
        waiting = self.in_background(self.need)
        self.box.wait(self.windows)
        with self.assertRaisesRegex(Refused, "is wrong"):
            keeper.unlock(str(self.path), b"wrong")
        self.assertFalse(waiting.done())        # that was another one's mistake
        keeper.unlock(str(self.path), WORDS.encode())
        waiting.result(10)
        self.assertTrue(self.gone(self.windows()[0][0]))

    def test_every_end_takes_the_window_along(self):
        def logout(_pid):
            self.session.write_text("")

        def lock(_pid):
            keeper.lock(str(self.state))
        for end in (lambda pid: os.kill(pid, signal.SIGTERM), logout, lock,
                    lambda pid: os.kill(pid, signal.SIGKILL)):
            self.session.write_text("x11")
            self.answers(WORDS, before="exec sleep 60")
            before = len(self.windows())
            waiting = self.client({"request": "need", "path": str(self.path), "drive": "a"})
            self.box.wait(lambda n=before: len(self.windows()) > n)
            pid = self.keeper()
            end(pid)
            self.box.wait(lambda p=pid: self.gone(p) and self.gone(self.windows()[-1][0]))
            waiting.close()

    def test_nobody_logged_in(self):
        self.session.write_text("")
        with mock.patch.object(keeper, "STARTING", 2):
            self.refuses("does not start")
        self.assertIn("nobody is logged in", (self.top / "journal").read_text())
        self.assertEqual(self.asked(), [])

    def test_without_a_desktop_or_a_program(self):
        self.write(self.config / "config.toml", self.settings.replace("/asks", "/nothing"))
        self.refuses("askpass")
        del self.box.env["DISPLAY"], os.environ["DISPLAY"]
        self.session.write_text("tty")
        self.box.wait(lambda: not self.keeper())
        self.refuses("no desktop")

    def test_lock(self):
        self.assertFalse(keeper.lock(str(self.state)))
        self.need()
        pid = self.keeper()
        self.assertTrue(keeper.lock(str(self.state)))
        self.assertTrue(self.gone(pid))
        self.assertEqual(self.condition(), "locked")
        with self.assertRaises(KeyNotAvailable):
            keeper.open_bundle(str(self.path), b"x")

    def test_another_file_is_another_key(self):
        self.need()
        self.write(self.path, host_key()[1])
        self.assertEqual(self.condition(), "locked")
        self.assertEqual(keeper._call({"request": "open", "path": str(self.path)},
                                      b"x", start=False)[0]["result"], "locked")
        with self.assertRaisesRegex(Refused, "does not name"):
            keeper.unlock(str(self.key), b"x")          # only what the configuration names

    def test_killed(self):
        """Its socket stays behind and is replaced."""
        self.need()
        os.kill(self.keeper(), signal.SIGKILL)
        self.box.wait(lambda: not self.keeper())
        self.assertTrue((self.box.vault / "state/key").exists())
        self.assertEqual(self.condition(), "locked")
        self.need()
        self.assertEqual(self.condition(), "unlocked")

    # -- strange clients ---------------------------------------------------------------
    def client(self, request=None, raw=b""):
        if not self.keeper():
            keeper._start()
            self.box.wait(self.keeper)
        connection = keeper._connect()
        self.addCleanup(connection.close)
        connection.sendall(json.dumps({"size": 0, **request}).encode() + b"\n" if request else raw)
        return connection

    def test_rubbish(self):
        self.need()
        for raw in (b"x" * 5000, b"\n", b"[]\n", b"7\n", b'{"request": "state"}\n',
                    b'{"request": "open", "size": -1}\n', b'{"request": "open", "size": true}\n',
                    b'{"request": "open", "size": 99999999999}\n', b"[" * 4000 + b"\n",
                    b'{"request": "no", "size": 0}\n', b'{"request": "state", "size": 0}\nmore',
                    b'{"request": "need", "size": 0, "drive": "a\\nb", "path": "x"}\n',
                    b'{"request": "need", "size": 0, "drive": 5, "path": "x"}\n'):
            with self.subTest(raw=raw[:60]):
                connection = self.client(raw=raw)
                with contextlib.suppress(ConnectionResetError):
                    self.assertEqual(connection.recv(100), b"")
        self.assertEqual(self.condition(), "unlocked")

    def test_who_sends_nothing_or_half_keeps_nobody_waiting(self):
        self.need()
        idle = self.client(raw=b"")
        half = self.client(raw=b'{"request": "open", "size": 500}\nhalf')
        self.assertEqual(self.condition(), "unlocked")
        for one in idle, half:
            one.settimeout(keeper.SLOW + 5)
            self.assertEqual(one.recv(10), b"")

    def test_without_a_runtime_folder(self):
        self.need()
        with mock.patch.dict(os.environ):
            place = os.getcwd()
            self.addCleanup(os.chdir, place)
            os.chdir(os.environ.pop("XDG_RUNTIME_DIR"))
            self.assertIsNone(keeper._connect())

    def test_another_user(self):
        self.need()
        with mock.patch.object(keeper, "_peer", return_value=(1, os.getuid() + 1)):
            self.assertIsNone(keeper._connect())
        ours, its = socket.socketpair()
        with ours, its:
            self.assertEqual(keeper._peer(ours), (os.getpid(), os.getuid()))


class Commands(Unlocking):
    def json(self, *argv, status=0):
        return json.loads(self.box.command(*argv, "--json", status=status))

    def test_unlock_and_lock(self):
        found = self.json("status")
        self.assertEqual((found["key"], found["askpass"]), ("locked", str(self.bin / "asks")))
        self.assertIn("is locked", self.box.command("status"))
        self.assertEqual(self.json("unlock"),
                         {"result": "ok", "error": "", "key": "unlocked", "changed": True})
        self.assertEqual(QUESTION.fullmatch(self.asked()[0]).groups(),
                         (str(self.path), "to unlock it"))
        self.assertFalse(self.json("unlock")["changed"])
        self.assertEqual((self.json("status")["key"], len(self.asked())), ("unlocked", 1))
        self.assertEqual(self.json("lock"), {"result": "ok", "error": "", "changed": True})
        self.assertFalse(self.json("lock")["changed"])
        self.assertEqual(self.json("status")["key"], "locked")

    def test_unlock_that_fails(self):
        self.answers("a", "b", "c")
        self.assertEqual(self.json("unlock", status=9)["result"], "no-passphrase")
        self.assertEqual(len(self.asked()), 3)
        self.answers(None)
        self.assertEqual(self.json("unlock", status=9)["result"], "no-passphrase")
        self.path.unlink()
        self.assertEqual(self.json("unlock", status=6)["result"], "key-not-available")

    def test_a_readable_key_needs_nothing(self):
        self.write(self.path, host_key()[0])
        self.assertEqual(self.json("unlock"),
                         {"result": "ok", "error": "", "key": "open", "changed": False})
        self.assertIsNone(self.keeper())

    def test_inspect_never_asks(self):
        self.seal()
        found = self.json("inspect", str(self.mount), status=6)
        self.assertIn("boundvault unlock", found["error"])
        self.assertEqual(found["bundles"][0]["problem"], "key not available")
        self.assertEqual(self.asked(), [])
        self.json("unlock")
        self.assertEqual(self.json("inspect", str(self.mount))["bundles"][0]["state"], "ok")


class HostKey(Unlocking):
    def setUp(self):
        super().setUp()
        self.write(self.path, host_key()[0])
        self.copy = self.top / "host.key.readable"

    def json(self, *argv, status=0):
        return json.loads(self.box.command("host-key", "encrypt", "--json", *argv, status=status))

    def opens(self, words):
        return agecrypt.decrypt_with_passphrase(self.path.read_bytes(), words.encode(),
                                                ("it", "it")) == host_key()[0]

    def test_first_passphrase_and_the_readable_copy(self):
        self.answers("new one")
        self.assertEqual(self.json("--delete-readable", status=1)["result"], "failed")
        self.assertEqual(self.json(), {"result": "ok", "error": "", "file": str(self.path),
                                       "changed": False, "readable": str(self.copy)})
        self.assertRegex(self.asked()[0],
                         f"^boundvault: new passphrase for the host key {self.path}")
        self.assertRegex(self.asked()[1], "^boundvault: the same new passphrase")
        self.assertTrue(self.opens("new one"))
        self.assertEqual((self.copy.read_bytes(), self.copy.stat().st_mode & 0o777),
                         (host_key()[0], 0o600))
        self.assertEqual(self.json("--delete-readable")["deleted"], [str(self.copy)])
        self.assertEqual(QUESTION.fullmatch(self.asked()[2]).group(2),
                         "to delete the readable copy")
        self.assertFalse(self.copy.exists())
        self.assertEqual(self.json("--delete-readable")["deleted"], [])
        self.assertEqual(len(self.asked()), 3)
        self.box.command("unlock")

    def test_another_passphrase(self):
        self.write(self.path, host_key()[1])
        self.need()
        self.answers(WORDS, "second", "second")
        found = self.json()
        self.assertEqual((found["changed"], found["readable"]), (True, ""))
        self.assertTrue(self.opens("second"))
        self.assertFalse(self.copy.exists())
        self.assertEqual(self.condition(), "locked")    # the keeper forgets the old one

    def test_refused(self):
        def same():
            return self.path.read_bytes(), self.copy.exists()
        for data, answers, word in ((host_key()[0], ("a", "b"), "no-passphrase"),
                                    (host_key()[0], (None,), "no-passphrase"),
                                    (host_key()[1], ("wrong",), "no-passphrase"),
                                    (b"no key", ("a",), "failed")):
            self.write(self.path, data)
            self.answers(*answers)
            before = same()
            self.assertEqual(self.json(status=9 if word == "no-passphrase" else 1)["result"], word)
            self.assertEqual(same(), before)

    def test_another_key_is_never_replaced_or_deleted(self):
        self.write(self.copy, "another key")
        self.assertEqual(self.json(status=1)["result"], "different")
        self.write(self.path, host_key()[1])
        self.assertEqual(self.json("--delete-readable", status=1)["result"], "different")
        self.assertEqual(self.copy.read_text(), "another key")

    def test_what_an_interruption_left(self):
        """It goes if it is this key or its beginning. Another key is never lost."""
        self.write(self.path, host_key()[1])
        left = self.top / "host.key.readable.new"
        for data in (b"", host_key()[0][:50], host_key()[0]):
            self.write(left, data)
            self.assertEqual(self.json("--delete-readable")["deleted"], [str(left)])
        other = sh("age-keygen")
        self.write(left, other)
        self.write(self.copy, host_key()[0])
        self.assertEqual(self.json("--delete-readable", status=1)["result"], "different")
        self.assertTrue(self.copy.exists())
        self.copy.unlink()
        self.write(self.path, host_key()[0])
        self.assertEqual(self.json(status=1)["result"], "different")
        self.assertEqual((left.read_bytes(), self.path.read_bytes()), (other, host_key()[0]))

    def test_interrupted_before_and_after_the_copy(self):
        self.interrupted_at(1, 2)

    def test_interrupted_before_the_key_is_replaced(self):
        self.interrupted_at(3, 4)

    def interrupted_at(self, *steps_to_stop_at):
        """Whatever it was doing, the key opens and the same command goes on."""
        real, settings = files.store, config.load()
        for at in steps_to_stop_at:
            self.write(self.path, host_key()[0])
            self.copy.unlink(missing_ok=True)
            self.answers("new one")
            steps = []

            def store(path, data, temporary, now=at, seen=steps):
                for step in (lambda: None, lambda: real(path, data, temporary)):
                    seen.append(path)
                    if len(seen) == now:
                        raise KeyboardInterrupt
                    step()
            with self.assertRaises(KeyboardInterrupt), \
                    mock.patch.object(files, "store", store), \
                    mock.patch.dict(os.environ, SSH_ASKPASS=str(self.bin / "asks")):
                hostkey.encrypt(settings)
            readable = self.path.read_bytes() == host_key()[0]
            self.assertTrue(readable or self.opens("new one") and self.copy.exists())
            self.assertEqual(self.json()["changed"], not readable)


class Drives(Unlocking):
    """The services of drives, with the keeper that they start."""

    def setUp(self):
        super().setUp()
        self.write(self.config / "config.toml", self.settings + f"""
[[hook]]
when = "arrived"
run = ["sh", "-c", "echo arrived >>{self.box.hooks}"]
""")
        self.settings = (self.config / "config.toml").read_text()
        self.seal()
        self.box.set_mounts(one=self.mount)

    def served(self):
        """What `status` says of the drive, None before its service is there."""
        return next(iter(json.loads(self.box.command("status", "--json"))["drives"]), None)

    def ready(self):
        self.box.wait(lambda: (self.served() or {}).get("ready"))

    def test_arrives_before_the_key_is_unlocked(self):
        """The programs wait for the answer and find what the drive brings."""
        self.answers(WORDS, before="sleep 1.5")
        self.box.serve(self.mount)
        self.box.wait(self.windows)
        self.assertEqual((self.box.hook_log(), self.box.files()), ([], []))
        self.box.wait(self.box.hook_log)
        self.assertEqual(self.box.files(), ["env", "rclone.conf"])
        self.assertEqual(self.asked(), [f"boundvault: passphrase of the host key {self.path}, "
                                        f"to open drive {DRIVE}:"])

    def test_cancelled_and_unlocked_later(self):
        self.answers(None)
        self.box.serve(self.mount)
        self.ready()
        self.assertEqual((self.box.hook_log(), self.box.files()), (["arrived"], []))
        self.assertIn("boundvault unlock", self.served()["problem"])
        time.sleep(1)                       # some looks at the key later
        self.assertEqual(len(self.asked()), 1)
        self.answers(WORDS)
        self.box.command("unlock")
        self.box.wait(self.box.files)
        self.box.wait(lambda: not self.served()["problem"])

    def test_unlock_wakes_the_drives(self):
        self.answers(None, WORDS)
        self.box.serve(self.mount, BV_INTERVAL="60")
        self.ready()
        self.box.command("unlock")
        self.box.wait(self.box.files, 5)

    def test_what_is_published_stays_when_it_is_locked(self):
        service = self.box.serve(self.mount)
        self.ready()
        before = self.box.files()
        self.box.command("lock")
        self.box.command("start", "--wait", str(self.mount))    # there is nothing new
        found = self.served()
        self.assertEqual((self.box.files(), found["problem"], found["bundles"][0]["state"]),
                         (before, "", "ok"))
        self.assertEqual(len(self.asked()), 1)
        self.box.set_mounts(one=None)
        self.box.end(service)
        self.assertEqual(self.box.files(), [])

    def test_locked_while_another_drive_goes(self):
        """The place that becomes free is taken once the key is there again."""
        other = self.top / "drive2"
        other.mkdir()
        self.set_drives((self.mount, DRIVE), (other, SECOND))
        self.drive(["cloud"], "spare", SECOND)
        self.run_cli("seal", other)
        first = self.box.serve(self.mount)
        self.ready()
        self.box.set_mounts(two=other)
        self.box.serve(other)

        def drives():
            return {d["id"]: d for d in
                    json.loads(self.box.command("status", "--json"))["drives"]}
        self.box.wait(lambda: str(SECOND) in drives() and drives()[str(SECOND)]["ready"])
        self.assertEqual(len(self.asked()), 1)
        self.box.command("lock")
        self.box.set_mounts(one=None)
        self.box.end(first)
        time.sleep(1)
        found = drives()[str(SECOND)]
        self.assertEqual((found["problem"], found["bundles"][0]["state"], len(self.asked())),
                         ("", "ok", 1))
        self.box.command("unlock")
        self.box.wait(lambda: "rclone.conf" in drives()[str(SECOND)]["files"])

    def test_sealed_again_while_locked(self):
        self.box.serve(self.mount)
        self.ready()
        self.box.command("lock")
        self.write(self.root / "bundles/cloud/rclone.conf", "new")
        self.seal()
        self.box.command("start", "--wait", str(self.mount))
        self.assertEqual(len(self.asked()), 2)      # `start` is something that the user did
        self.assertEqual((self.box.vault / "rclone.conf").read_text(), "new")

    def test_start_asks_again(self):
        self.answers(None)
        self.box.serve(self.mount)
        self.ready()
        self.box.command("start", "--wait", str(self.mount), status=6)
        self.assertEqual(len(self.asked()), 2)
        self.answers(WORDS)
        self.box.command("start", "--wait", str(self.mount))
        self.assertEqual(len(self.asked()), 3)
        self.assertTrue(self.box.files())

    def test_start_does_not_count_the_time_of_the_question(self):
        # The question alone takes longer. The rest has 10 s, also on a busy computer.
        self.answers(WORDS, before="sleep 11")
        self.box.command("start", "--wait", "--timeout", "10", str(self.mount))

    def test_two_drives_one_question(self):
        other = self.top / "drive2"
        other.mkdir()
        self.set_drives((self.mount, DRIVE), (other, SECOND))
        self.drive(["cloud"], "spare", SECOND)
        self.run_cli("seal", other)
        self.box.set_mounts(two=other)
        self.answers(WORDS, before="sleep 1")
        for place in self.mount, other:
            self.box.serve(place)
        self.box.wait(lambda: len(self.box.hook_log()) == 2)
        self.assertEqual(len(self.asked()), 1)

    def test_goes_while_it_is_asked_for(self):
        self.answers(WORDS, before="exec sleep 60")
        service = self.box.serve(self.mount)
        self.box.wait(self.windows)
        self.box.set_mounts(one=None)
        self.box.end(service)
        self.box.wait(lambda: self.gone(self.windows()[0][0]))
        self.assertEqual(self.box.hook_log(), [])

    def test_logout_and_login(self):
        self.box.serve(self.mount)
        self.ready()
        pid = self.keeper()
        self.session.write_text("")
        self.box.wait(lambda: self.gone(pid) and not self.box.files())
        self.assertEqual(len(self.asked()), 1)
        self.session.write_text("x11")
        self.box.wait(lambda: len(self.asked()) == 2 and self.box.files())


if __name__ == "__main__":
    unittest.main()
