# SPDX-License-Identifier: GPL-3.0-or-later
"""Telling another program when `status` or `source show` may have something new (8.2)."""
import ctypes
import os
import select
import time

from . import Refused, config, state, watching

#: Seconds in which several changes count as one.
TOGETHER = 0.2
# Written and closed, moved, made, deleted, other rights.
_EVENTS = 0x8 | 0x40 | 0x80 | 0x100 | 0x200 | 0x4


class Observer:
    """Compares what was there with what is there. inotify and the mount table only wake it:
    what they miss, such as a folder that is made later, is seen some seconds later."""

    def __init__(self, reader=None):
        self._libc = ctypes.CDLL(None)
        self._wakes = self._libc.inotify_init1(os.O_NONBLOCK | os.O_CLOEXEC)
        self._mounts = open(watching.MOUNTINFO, "rb")
        self._reader = reader
        self._poll = select.poll()
        self._poll.register(self._mounts, select.POLLPRI | select.POLLERR)
        if self._wakes >= 0:
            self._poll.register(self._wakes, select.POLLIN)
        if reader is not None:
            self._poll.register(reader, 0)          # only whether it is still open
        self._source = ""
        self._seen = self._look()

    def close(self):
        """Give the descriptors back."""
        self._mounts.close()
        if self._wakes >= 0:
            os.close(self._wakes)

    def _files(self, folder, only=None, depth=3):
        """{path: what changes when it is written}, and from now on a change wakes us."""
        found = {}
        if self._wakes >= 0:
            self._libc.inotify_add_watch(self._wakes, os.fsencode(folder), ctypes.c_uint32(_EVENTS))
        try:
            entries = list(os.scandir(folder))
        except OSError:
            return found
        for entry in entries:
            if only and entry.name not in only:
                continue
            try:
                info = entry.stat()
                if entry.is_dir() and depth and not only:
                    found.update(self._files(entry.path, depth=depth - 1))
            except OSError:
                info = None                 # it has gone, or is a link to nothing
            found[entry.path] = info and (info.st_ino, info.st_size, info.st_mtime_ns,
                                          info.st_mode)
        return found

    def _look(self):
        settings = config.folders()
        try:
            self._source = config.load().seal_source
        except (Refused, OSError):
            pass                            # the source folder is still where it was
        with open(watching.MOUNTINFO, "rb") as file:
            mounts = file.read()
        return {"mounts": mounts,
                "state": {**self._files(os.path.join(state.Runtime(settings.state).folder, "state"),
                                        ("shared.json", "key.json")),
                          **self._files(settings.state, ("keys.json", "sealed.json"))},
                "source": self._source and self._files(self._source),
                "configuration": self._files(settings.folder)}

    def changes(self):
        """Wait for the next change and return its names, or None once the reader has gone."""
        while True:
            for fd, event in self._poll.poll(1000 * watching.INTERVAL):
                if fd == self._reader and event & (select.POLLERR | select.POLLHUP):
                    return None
                if fd == self._wakes:
                    time.sleep(TOGETHER)
                    os.read(self._wakes, 1 << 20)
            before, self._seen = self._seen, self._look()
            changed = [name for name in before if before[name] != self._seen[name]]
            if changed:
                return changed
