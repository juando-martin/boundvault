# SPDX-License-Identifier: GPL-3.0-or-later
"""Runs boundvault's commands for the window, without stopping it. No GTK here: `post`
hands a function to the main loop (`GLib.idle_add`)."""
import json
import os
import signal
import subprocess
import threading
import time

from .. import units

COMMAND = units.own_command()       # never what the current folder has: it may be a stick's
#: Seconds for a command that only reads.
READING = 60
#: Seconds for the rest of the output once a command has ended: a program that it started can hold the pipe.
REST = 2


class Job:
    """A command that runs. `done(status, answer, errors)` comes once, in the main loop, with
    the JSON answer or None; `step(table)` for each line of JSON on standard error."""

    def __init__(self, post, arguments, done, *, data=None, step=None, timeout=None):
        self.arguments, self.steps = arguments, []
        self._post, self._done, self._step = post, done, step
        self._lock, self._ended = threading.Lock(), False
        try:
            # A session of its own: what the terminal or the end of the window does, does not reach a seal.
            self._process = subprocess.Popen(
                [*COMMAND, *arguments], stdin=subprocess.PIPE if data is not None else subprocess.DEVNULL,
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True)
        except OSError as exc:
            self._process, why = None, str(exc)
            post(lambda: done(1, None, why) and False)
            return
        threading.Thread(target=self._run, args=(data, timeout), daemon=True).start()

    def _run(self, data, timeout):
        process, out, errors = self._process, [], []
        readers = [threading.Thread(target=lambda: out.extend(iter(lambda: process.stdout.read1(65536), b"")), daemon=True),
                   threading.Thread(target=self._messages, args=(errors,), daemon=True)]
        for reader in readers:
            reader.start()
        timer = threading.Timer(timeout, self.kill) if timeout else None
        if timer:
            timer.daemon = True
            timer.start()
        if data is not None:
            try:
                process.stdin.write(data)
                process.stdin.close()
            except OSError:
                pass            # its answer says why it did not read
        # Wait without the lock, else a time limit could not end it; it stays ours until reaped.
        os.waitid(os.P_PID, process.pid, os.WEXITED | os.WNOWAIT)
        with self._lock:
            status = process.wait()
            self._ended = True
        if timer:
            timer.cancel()
        end = time.monotonic() + REST
        for reader in readers:
            reader.join(max(0, end - time.monotonic()))
        text = "".join(errors).strip()
        self._post(lambda: self._done(status, _table(b"".join(out)), text) and False)

    def _messages(self, errors):
        for line in self._process.stderr:
            table = _table(line) if self._step else None
            if isinstance(table, dict) and "step" in table:
                if not self._ended:
                    self._post(lambda table=table: self._step(table) and False)
            else:
                errors.append(line.decode("utf-8", "replace"))

    def _signal(self, number):
        with self._lock:            # never a process that is no longer ours
            if self._process and not self._ended and self._process.returncode is None:
                os.kill(self._process.pid, number)

    def cancel(self):
        """Ask it to end. A seal that writes already finishes that drive first."""
        self._signal(signal.SIGTERM)

    def kill(self):
        """For commands that only read."""
        self._signal(signal.SIGKILL)


class Watch:
    """`status --watch`: calls `changed` for every line, `ended` when it is over."""

    def __init__(self, post, changed, ended):
        self._stopped = False
        self._process = subprocess.Popen([*COMMAND, "status", "--json", "--watch"], stdin=subprocess.DEVNULL,
                                         stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, start_new_session=True)

        def run():
            for _ in self._process.stdout:
                post(lambda: not self._stopped and changed() and False)
            self._process.wait()
            post(lambda: not self._stopped and ended() and False)
        threading.Thread(target=run, daemon=True).start()

    def stop(self):
        self._stopped = True
        self._process.terminate()


def _table(text):
    try:
        return json.loads(text)
    except ValueError:
        return None


def explain(status, answer, errors):
    """Why a command failed, for people."""
    if isinstance(answer, dict) and answer.get("error"):
        return str(answer["error"])
    return errors or (f"it was ended by signal {-status}" if status < 0 else f"it ended with status {status}")
