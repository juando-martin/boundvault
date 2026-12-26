# SPDX-License-Identifier: GPL-3.0-or-later
"""Noticing that a drive has gone or that we are asked to stop (6.2, 6.3)."""
import ctypes
import os
import re
import select
import signal
import time

from . import Refused
from .sessions import Sessions

#: What is mounted, as the kernel tells it.
MOUNTINFO = "/proc/self/mountinfo"
#: Seconds after which a service looks again even if nothing woke it.
INTERVAL = 5
#: Seconds that a disk gets to be recognised after the computer slept.
SETTLE = 10


class Departed(Exception):
    """The drive has gone, or the service must stop."""

    def __init__(self, message, reason):
        super().__init__(message)
        self.reason = reason            # as hooks are told (8)


def _disk_sequence(number):
    """Unlike a mount id, never used twice (Linux 5.15). For a partition it is
    its disk's. A mounted disk gets a new one when the computer wakes up."""
    path = os.path.realpath(f"/sys/dev/block/{number}")
    for folder in (path, os.path.dirname(path)):
        try:
            with open(os.path.join(folder, "diskseq"), encoding="ascii") as file:
                return file.read().strip()
        except OSError:
            continue
    return ""


def mount(mountpoint):
    """What identifies the mount now visible at this path, or None."""
    wanted, found = os.path.realpath(mountpoint), None
    with open(MOUNTINFO, encoding="utf-8", errors="surrogateescape") as file:
        for line in file:
            fields = line.split(" ")
            path = re.sub(r"\\([0-7]{3})", lambda m: chr(int(m[1], 8)), fields[4])
            if path == wanted:
                found = fields[0], fields[2]        # the last one covers the others
    return [found[0], found[1], _disk_sequence(found[1])] if found else None


_IN_MOVED_TO = 0x80


def _changes(folder):
    """A descriptor that wakes us when a file is moved into the folder, which is
    how the shared state changes (never by reading it). None if impossible: the
    timer notices too, only later."""
    libc = ctypes.CDLL(None)
    fd = libc.inotify_init1(os.O_NONBLOCK | os.O_CLOEXEC)
    if fd >= 0 and libc.inotify_add_watch(fd, os.fsencode(folder),
                                          ctypes.c_uint32(_IN_MOVED_TO)) < 0:
        os.close(fd)
        fd = -1
    return fd if fd >= 0 else None


class LoggedOut(Departed):
    """The drive is still here, but the user has no open session."""


class Watch:
    """Watches one mount, the user's sessions and the folder of the shared state,
    from before anything is read from the drive.

    `recognise`, once it is set, says whether the drive mounted there is still
    ours, and raises Refused while that cannot be told."""
    #: A function, set by the service.
    recognise = None

    def __init__(self, mountpoint, folder):
        self.mountpoint = os.path.realpath(mountpoint)
        self.mount = mount(self.mountpoint)
        self.stopping = False
        self._doubt = None              # (new disk sequence, until when, next look)
        self._looking = False
        self.sessions = Sessions()
        self._file = open(MOUNTINFO, "rb")
        self._read, self._write = os.pipe2(os.O_NONBLOCK | os.O_CLOEXEC)
        self._poll = select.poll()
        self._poll.register(self._file, select.POLLPRI | select.POLLERR)
        self._poll.register(self._read, select.POLLIN)
        if self.sessions.fd is not None:
            self._poll.register(self.sessions.fd, select.POLLIN)
        self._changes = _changes(folder)
        if self._changes is not None:
            self._poll.register(self._changes, select.POLLIN)
        # SIGHUP: the terminal of a `serve` by hand was closed. `nohup` ignores it, and so do we.
        self._previous = {n: signal.signal(n, self._stop)
                          for n in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP)
                          if signal.getsignal(n) != signal.SIG_IGN or n != signal.SIGHUP}

    def _stop(self, *_):
        self.stopping = True
        try:
            os.write(self._write, b"x")
        except BlockingIOError:
            pass

    def present(self):
        """Whether the mount of the start is still there, with the same drive."""
        now = mount(self.mountpoint) if self.mount else None
        if now is None:
            return False
        if now == self.mount:
            return True
        if not self.recognise or now[:2] != self.mount[:2] or not now[2]:
            return False
        return self._recognised(now)

    def _recognised(self, now):
        """The same mount, but the kernel has read its disk anew, as after a
        sleep, in which it may have been swapped. Another drive is refused at
        once. The same one is believed only after SETTLE seconds: udev, who tells
        what is on it, can be late. Until then nothing is withdrawn."""
        if self._looking:               # asked again by the program that looks
            return True
        moment = time.monotonic()
        if self._doubt is None or self._doubt[0] != now[2]:
            self._doubt = now[2], moment + SETTLE, moment
        _, end, following = self._doubt
        if moment < following:
            return True
        self._looking = True
        try:
            ours = self.recognise()
        except Refused:
            ours = None
        finally:
            self._looking = False
        if ours is False:
            return False
        if moment < end:
            self._doubt = now[2], end, min(end, moment + 1)
            return True
        if ours:
            self.mount, self._doubt = now, None
        return bool(ours)

    def check(self, session=True):
        """Raise Departed or LoggedOut if the service must not go on. `session` false ignores
        logouts."""
        if self.stopping:
            raise Departed("asked to stop", "stopped")
        if not self.present():
            raise Departed("the drive has gone", "unmounted")
        if session and not self.sessions.open():
            raise LoggedOut("logged out", "logout")

    def wait(self, seconds=None, session=True):
        """Sleep until something changed, at most `seconds`; then check."""
        seconds = INTERVAL if seconds is None else seconds
        self._poll.poll(1000 * (min(seconds, 1) if self._doubt else seconds))
        self.sessions.flush()
        if self._changes is not None:
            try:
                os.read(self._changes, 65536)       # what is left wakes us again
            except BlockingIOError:
                pass
        self.check(session)

    def wait_for_session(self):
        """Sleep until the user logs in, or raise Departed."""
        while not self.sessions.open():
            self.wait(session=False)

    def close(self):
        """Give the signals and descriptors back."""
        for number, handler in self._previous.items():
            signal.signal(number, handler)
        self._file.close()
        self.sessions.close()
        if self._changes is not None:
            os.close(self._changes)
        os.close(self._read)
        os.close(self._write)
