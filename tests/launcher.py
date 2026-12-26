# SPDX-License-Identifier: GPL-3.0-or-later
"""Runs the command with a simulated mount table and, if asked, dies with
SIGKILL just before the n-th step that changes something."""
import os
import pathlib
import signal
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent / "src"))

from boundvault import child, cli, desktop, publishing, serving, state, watching  # noqa: E402

watching.MOUNTINFO = os.environ["BV_MOUNTINFO"]
watching._disk_sequence = lambda _number: pathlib.Path(os.environ["BV_DISKSEQ"]).read_text()
state.MEMORY = tuple(os.environ.get("BV_MEMORY", "tmpfs ramfs").split())
watching.SETTLE = 1
child.STEP = 0.05
watching.INTERVAL = float(os.environ.get("BV_INTERVAL", "0.05"))
serving.RETRY = 0.2
serving.DOUBT = float(os.environ.get("BV_DOUBT", "0.5"))
desktop.RENEWAL = 3


class Sessions:
    """Login sessions as a file says: "", "tty" or "x11"."""
    fd = None

    def _read(self):
        path = os.environ.get("BV_SESSION")
        return pathlib.Path(path).read_text().strip() if path else "tty"

    def open(self):
        return bool(self._read())

    def graphical(self):
        return self._read() == "x11"

    def flush(self):
        pass

    close = flush


watching.Sessions = Sessions
left = int(os.environ.get("BV_KILL", "0"))


def counted(owner, name):
    real = getattr(owner, name)

    def call(*args, **kwargs):
        global left
        left -= 1
        if left == 0:
            os.kill(os.getpid(), signal.SIGKILL)
        return real(*args, **kwargs)
    setattr(owner, name, call)


if left:
    counted(state.Runtime, "write")
    counted(os, "replace")          # inside write: the new file is there, not yet in place
    counted(state.Shared, "save_keys")
    counted(publishing.Publisher, "_remove_file")
    counted(publishing.Publisher, "_write_file")
    counted(child, "start")
sys.exit(cli.main())
