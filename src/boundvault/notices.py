# SPDX-License-Identifier: GPL-3.0-or-later
"""Messages to the log and, from a service, to the desktop. Never secrets."""
import contextlib
import html
import os
import sys
import time

from . import Refused, child

#: Whether problems are shown on the desktop too. Set by `serve --notify`.
desktop = False
_pending = []
#: Seconds that a message waits for a desktop that can show it.
PATIENCE = 60


def log(message):
    """A line on standard error, which is the journal in a service."""
    try:
        print(f"boundvault: {message}", file=sys.stderr, flush=True)
    except (OSError, ValueError):       # its reader has gone, which must stop no service
        with contextlib.suppress(OSError):
            nowhere = os.open(os.devnull, os.O_WRONLY)
            os.dup2(nowhere, 2)         # what waits in the buffer goes there
            os.close(nowhere)


def problem(message):
    """Something the user should know about."""
    log(message)
    if desktop:
        _pending.append((time.monotonic(), message))


def flush():
    """Show what is pending, once the desktop can (some time after login)."""
    if not _pending:
        return
    try:
        status, out, _ = child.run(
            ["busctl", "--user", "--auto-start=no", "call", "org.freedesktop.DBus",
             "/org/freedesktop/DBus", "org.freedesktop.DBus", "NameHasOwner", "s",
             "org.freedesktop.Notifications"], timeout=5)
        if status == 0 and out.strip() == b"b true":
            text = "\n".join(html.escape(m) for _, m in _pending)
            child.run(["notify-send", "--app-name=boundvault", "--icon=dialog-warning", "--",
                       "boundvault", text], timeout=5)
            _pending.clear()
    except Refused:
        pass
    _pending[:] = [p for p in _pending if time.monotonic() - p[0] < PATIENCE]
