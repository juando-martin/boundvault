# SPDX-License-Identifier: GPL-3.0-or-later
"""Sealing several drives in one go, the steps that are told, and signals meanwhile."""
import contextlib
import io
import json
import os
import pathlib
import shutil
import signal
import subprocess
import sys
import time
import unittest
from unittest import mock

from helpers import DRIVE, documented
from test_encrypted import WORDS, Encrypted

from boundvault import child, cli, drive, sealing

LAUNCHER = pathlib.Path(__file__).with_name("launcher.py")
SECOND = drive.Identity("SER456", "BEEF-0001")


class Batch(Encrypted):
    def setUp(self):
        super().setUp()
        self.other = self.top / "drive2"
        self.other.mkdir()
        self.set_drives((self.mount, DRIVE), (self.other, SECOND))
        self.write(self.root / "drives/spare.toml", 'bundles = ["cloud"]\n[drive]\n'
                   f'serial = "{SECOND.serial}"\nfs_uuid = "{SECOND.fs_uuid}"\n')

    def headers(self):
        return [path.read_bytes() if path.exists() else None for path in
                (place / "boundvault/header" for place in (self.mount, self.other))]

    def batch(self, *argv, status=0):
        """(the answer, the steps that were told)."""
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            got = cli.main(["seal", "--json", "--progress", *map(str, argv)])
        answer = documented(out.getvalue())
        self.assertEqual(got, status, answer)
        told = [json.loads(line) for line in err.getvalue().splitlines() if line[0] == "{"]
        return answer, [(one["step"], one["mountpoint"]) for one in told]

    def steps(self, *places):
        return [(step, str(place)) for place in places
                for step in ("writing", "reading-back", "done")]


class Several(Batch):
    def test_each_passphrase_once(self):
        self.encrypted()
        self.lock_signing_key("another")
        self.windows(WORDS, "another")
        answer, told = self.batch(self.mount, self.other)
        self.assertEqual((answer["result"], [d["result"] for d in answer["drives"]]),
                         ("ok", ["ok", "ok"]))
        self.assertEqual([(d["mountpoint"], d["drive"]["name"], d["sequence"])
                          for d in answer["drives"]],
                         [(str(self.mount), "daily", 1), (str(self.other), "spare", 1)])
        self.assertEqual(told, [("passphrase", None), ("passphrase", None),
                                *self.steps(self.mount, self.other)])
        self.assertEqual([line.split(", ")[-1] for line in self.asked()],
                         ["to seal 2 drives:"] * 2)
        self.assert_not_told()

    def test_one_passphrase_for_all(self):
        self.encrypted()
        self.lock_signing_key(WORDS)
        self.batch(self.mount, self.other)
        self.assertEqual(len(self.asked()), 1)

    def test_wrong_passphrase_of_the_signing_key(self):
        self.lock_signing_key("another")
        answer, _ = self.batch(self.mount, self.other, status=9)
        self.assertEqual([d["result"] for d in answer["drives"]], ["no-passphrase"] * 2)
        self.assertEqual((self.headers(), len(self.asked())), ([None, None], 1))

    def test_one_refused_none_sealed(self):
        (self.root / "drives/spare.toml").unlink()
        answer, told = self.batch(self.mount, self.other, status=7)
        self.assertEqual((answer["result"], [d["result"] for d in answer["drives"]], told),
                         ("not-listed", ["not-done", "not-listed"], []))
        self.assertEqual(self.headers(), [None, None])

    def test_one_that_fails_does_not_stop_the_next(self):
        real, calls = sealing._write, []

        def failing(*args):
            calls.append(args)
            if len(calls) == 1:
                raise OSError(5, "Input/output error")
            real(*args)
        with mock.patch.object(sealing, "_write", failing):
            answer, _ = self.batch(self.mount, self.other, status=1)
        self.assertEqual([d["result"] for d in answer["drives"]], ["failed", "ok"])
        self.assertIn("cannot write", answer["error"])
        self.assertEqual([h is not None for h in self.headers()], [False, True])

    def test_expected_and_given_twice(self):
        for argv, results in (
                (("--expect", DRIVE, "--expect", DRIVE, self.mount, self.other),
                 ["not-done", "other-drive"]),
                ((self.mount, self.mount), ["not-done", "failed"])):
            answer, _ = self.batch(*argv, status=1)
            self.assertEqual([d["result"] for d in answer["drives"]], results)
        self.batch("--expect", DRIVE, "--expect", SECOND, self.mount, self.other)
        with contextlib.redirect_stderr(io.StringIO()):
            for argv in (["--expect", str(DRIVE), str(self.mount), str(self.other)],
                         ["--progress", str(self.mount)]):
                with self.assertRaises(SystemExit) as wrong:
                    cli.main(["seal", *argv])
                self.assertEqual(wrong.exception.code, 2)

    def test_as_text_and_dry(self):
        status, out = self.run_cli("seal", "--dry-run", self.mount, self.other)
        self.assertEqual((status, out.count("dry run"), self.headers()), (0, 2, [None, None]))
        status, out = self.run_cli("seal", self.mount, self.other)
        self.assertEqual((status, out.count("sealed and read back")), (0, 2), out)


class Interrupted(Batch):
    def test_steps_of_one_drive(self):
        self.lock_signing_key(WORDS)
        _, told = self.batch(self.mount)
        self.assertEqual(told, [("passphrase", str(self.mount)), *self.steps(self.mount)])

    def test_signal_while_it_writes(self):
        """The drive is finished, and the next one is not begun."""
        real = sealing._write

        def interrupted(*args):
            os.kill(os.getpid(), signal.SIGTERM)
            real(*args)
        with mock.patch.object(sealing, "_write", interrupted):
            answer, told = self.batch(self.mount, self.other, status=130)
            self.assertEqual((answer["result"], [d["result"] for d in answer["drives"]]),
                             ("cancelled", ["ok", "cancelled"]))
            self.assertEqual(told, self.steps(self.mount))
            answer, _ = self.batch(self.mount)      # one alone is just sealed
            self.assertEqual(answer["result"], "ok")
        self.assertIsNone(self.headers()[1])
        self.assertIs(signal.getsignal(signal.SIGTERM), signal.SIG_DFL)

    def test_ctrl_c_reaches_no_program_that_reads_back(self):
        """A terminal sends it to the whole process group."""
        real = shutil.which("ssh-keygen", path=os.environ["PATH"].partition(":")[2])
        self.script("ssh-keygen", f'case "$*" in *verify*) sleep 0.7;; esac; exec {real} "$@"')
        for step in "writing", "reading-back":
            with subprocess.Popen(
                    [sys.executable, LAUNCHER, "seal", "--json", "--progress", str(self.mount)],
                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                    start_new_session=True, env={
                        **os.environ, "BV_MOUNTINFO": "/proc/self/mountinfo",
                        "BV_DISKSEQ": "/dev/null"}) as process:
                while json.loads(process.stderr.readline())["step"] != step:
                    pass
                time.sleep(0.2)
                os.killpg(process.pid, signal.SIGINT)
                out, _ = process.communicate(timeout=15)
            self.assertEqual((process.returncode, json.loads(out)["result"]), (0, "ok"))

    def test_signal_just_before_it_writes(self):
        real = sealing._names_in_use

        def interrupted(*args):
            with contextlib.suppress(KeyboardInterrupt):    # as if somebody swallowed it
                os.kill(os.getpid(), signal.SIGINT)
                time.sleep(1)
            return real(*args)
        with mock.patch.object(sealing, "_names_in_use", interrupted):
            answer, told = self.batch(self.mount, status=130)
        self.assertEqual((answer["result"], told, self.headers()[0]), ("cancelled", [], None))

    def test_reader_that_has_gone(self):
        class Gone(io.StringIO):
            def write(self, _):
                raise BrokenPipeError(32, "Broken pipe")
        for after, status in ((0, 130), (1, 0)):
            out, real, lines = io.StringIO(), print, []

            def told(*args, file=None, **options):
                if file is not None and args[0].startswith("{"):
                    lines.append(args[0])
                    file = Gone() if len(lines) > after else file
                real(*args, file=file, **options)
            with mock.patch("boundvault.batch.print", told, create=True), \
                    mock.patch.object(sys, "stderr", io.StringIO()), \
                    contextlib.redirect_stdout(out):
                got = cli.main(["seal", "--json", "--progress", str(self.mount)])
                sys.stderr.close()
            self.assertEqual(got, status, out.getvalue())
            self.assertEqual(self.headers()[0] is None, status == 130)

    def test_signal_while_the_passphrase_is_asked_for(self):
        self.encrypted()
        self.script("askpass", f"echo $$ >{self.top}/window; exec sleep 60")
        window = self.top / "window"
        for number in signal.SIGTERM, signal.SIGINT:
            window.unlink(missing_ok=True)
            with subprocess.Popen([sys.executable, LAUNCHER, "seal", "--json", "--progress",
                                   str(self.mount)], stdout=subprocess.PIPE, text=True,
                                  stderr=subprocess.PIPE, env={
                                      **os.environ, "BV_MOUNTINFO": "/proc/self/mountinfo",
                                      "BV_DISKSEQ": "/dev/null"}) as process:
                end = time.monotonic() + 15
                while not (window.exists() and window.read_text().strip()):
                    self.assertLess(time.monotonic(), end)
                    time.sleep(0.02)
                process.send_signal(number)
                out, _ = process.communicate(timeout=10)
            self.assertEqual((process.returncode, json.loads(out)["result"]), (130, "cancelled"))
            end = time.monotonic() + 10     # it was killed, but a busy computer takes its time
            while child.start_time(window.read_text().strip()) and time.monotonic() < end:
                time.sleep(0.02)
            self.assertIsNone(child.start_time(window.read_text().strip()))
            self.assertEqual(self.headers()[0], None)


if __name__ == "__main__":
    unittest.main()
