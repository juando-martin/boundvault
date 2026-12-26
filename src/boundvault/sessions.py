# SPDX-License-Identifier: GPL-3.0-or-later
"""The user's login sessions, asked from logind through libsystemd (6.3).

The user manager is no help: one program left over from an old session keeps
it, and us, running after a logout."""
import ctypes
import os


class Sessions:
    """Asks for the sessions, and has a descriptor that tells when they change."""
    #: States that count as logged in. A session that is `closing` does not.
    OPEN = ("active", "online")
    #: Types of session that have a desktop.
    GRAPHICAL = ("x11", "wayland", "mir")

    def __init__(self):
        self.fd = None
        self._monitor = ctypes.c_void_p()
        try:
            self._lib = ctypes.CDLL("libsystemd.so.0")
        except OSError:
            self._lib = None
        self._free = ctypes.CDLL(None).free
        self._free.argtypes = [ctypes.c_void_p]
        # Without logind nothing can be known: count as logged in.
        self.known = self._lib is not None and os.path.isdir("/run/systemd/seats")
        if self.known and self._lib.sd_login_monitor_new(
                b"session", ctypes.byref(self._monitor)) >= 0:
            self.fd = self._lib.sd_login_monitor_get_fd(self._monitor)

    def _take(self, pointer):
        """A string that libsystemd allocated."""
        value = ctypes.cast(pointer, ctypes.c_char_p).value.decode("ascii", "replace")
        self._free(pointer)
        return value

    def _property(self, session, name):
        result = ctypes.c_void_p()
        status = getattr(self._lib, f"sd_session_get_{name}")(session, ctypes.byref(result))
        return self._take(result) if status >= 0 and result else ""

    def _open(self):
        """The types of the user's open sessions."""
        names = ctypes.POINTER(ctypes.c_void_p)()
        count = self._lib.sd_uid_get_sessions(os.getuid(), 0, ctypes.byref(names))
        if not names:
            return []
        sessions = [self._take(names[i]).encode() for i in range(max(count, 0))]
        self._free(ctypes.cast(names, ctypes.c_void_p))
        return [self._property(s, "type") for s in sessions
                if self._property(s, "class").startswith("user")
                and self._property(s, "state") in self.OPEN]

    def open(self):
        """Whether the user is logged in. True where there is no logind to ask."""
        return not self.known or bool(self._open())

    def graphical(self):
        """Whether one of the open sessions has a desktop."""
        return self.known and any(t in self.GRAPHICAL for t in self._open())

    def flush(self):
        """After the descriptor woke us: ready for the next change."""
        if self.fd is not None:
            self._lib.sd_login_monitor_flush(self._monitor)

    def close(self):
        """Stop watching."""
        if self.fd is not None:
            self._lib.sd_login_monitor_unref.restype = ctypes.c_void_p
            self._lib.sd_login_monitor_unref(self._monitor)
            self.fd = None
