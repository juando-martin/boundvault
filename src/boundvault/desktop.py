# SPDX-License-Identifier: GPL-3.0-or-later
"""Waiting for the desktop at login (6.2)."""
import os
import time

from . import Refused, child


def manager_environment():
    """The user manager's variables. Ours are a copy from when we started,
    maybe before the desktop set them, and can name another SSH agent."""
    try:
        status, out, _ = child.run(["systemctl", "--user", "show-environment"], timeout=10)
    except Refused:
        status = 1
    if status:
        return dict(os.environ)
    return dict(line.partition("=")[::2] for line in out.decode("utf-8", "replace").splitlines())


_STOPPING = (       # each with its answer when that is so
    # logind first: a program can delay the shutdown by some seconds, in which
    # the session may end already, while systemd is still "running".
    (["busctl", "get-property", "org.freedesktop.login1", "/org/freedesktop/login1",
      "org.freedesktop.login1.Manager", "PreparingForShutdown"], b"b true"),
    (["systemctl", "is-system-running"], b"stopping"),
    (["systemctl", "--user", "is-system-running"], b"stopping"))


def is_stopping(seconds=2):
    """Whether the computer or the user manager is stopping, or about to, so
    that systemd will stop us too, in its order. None if one of them did not
    say; all of them together get `seconds`."""
    end, answer = time.monotonic() + seconds, False
    for question, yes in _STOPPING:
        try:
            _, out, _ = child.run(question, timeout=max(0, end - time.monotonic()))
        except Refused:
            out = b""
        if out.strip() == yes:
            return True
        if not out.strip():
            answer = None
    return answer


_FOR_PROGRAMS = ("DISPLAY", "WAYLAND_DISPLAY", "XAUTHORITY", "DBUS_SESSION_BUS_ADDRESS",
                 "SSH_AUTH_SOCK")


def for_programs(now=None):
    """The variables of the present desktop, for hooks and actions: from `now`, or as the user
    manager has them."""
    now = manager_environment() if now is None else now
    return {name: now[name] for name in _FOR_PROGRAMS if name in now}


#: Seconds that a new login gets to replace the old session's variables.
RENEWAL = 10


class Desktop:
    """The time one arrival gives the desktop to become ready. `old` are the
    variables of the session before, if there was one: the user manager and
    even its SSH agent can live on, so they look right but are not."""

    def __init__(self, watch, seconds, old=None):
        self._watch = watch
        self._old = old
        self._end = time.monotonic() + seconds
        self._renewal = time.monotonic() + min(RENEWAL, seconds)

    def wait(self):
        """Sleep a little; False when the time is up."""
        if time.monotonic() >= self._end:
            return False
        self._watch.wait(0.5)
        return True

    def settle(self):
        """Wait until a graphical login has set its variables."""
        while self._watch.sessions.graphical():
            variables = for_programs()
            ready = variables.get("DISPLAY") or variables.get("WAYLAND_DISPLAY")
            if ready and self._old and variables == self._old:
                ready = time.monotonic() >= self._renewal       # maybe they stay the same
            if ready or not self.wait():
                return
