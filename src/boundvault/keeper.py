# SPDX-License-Identifier: GPL-3.0-or-later
"""The process that keeps this computer's key while it is unlocked, and how to talk to it.

It is started when it is first needed, asks for the passphrase, opens bundles for every program
of the user and has no request that gives the key away (a program of the user can still take it
from memory: docs/security.rst). It ends with `lock`, at the logout, and when a
question is not answered. One thread, since a program that a thread starts dies with it."""
import contextlib
import ctypes
import fcntl
import json
import mmap
import os
import re
import select
import shutil
import signal
import socket
import struct
import subprocess
import time

from . import (KeyNotAvailable, NoPassphrase, Refused, agecrypt, child, config, files, rules,
               signing, state, units, watching)
from .desktop import for_programs, manager_environment

#: The keeper's unit. The fixed name keeps systemd from running two.
UNIT = "boundvault-key.service"
#: How often one question is asked before it is given up.
ATTEMPTS = 3
#: Seconds that a client may take to send its request, or to take the answer.
SLOW = 10
#: Seconds that a keeper without a key and without a question stays.
IDLE = 10
#: Seconds in which a keeper must have started or ended.
STARTING = 20
_MAX_LINE, _MAX_CLIENTS = 4096, 64
_DRIVE = re.compile(r"[^\x00-\x1f\x7f]{1,300}")
_PR_SET_DUMPABLE = 4


def _place(name):
    return os.path.join(os.environ.get("XDG_RUNTIME_DIR", ""), "boundvault", "state", name)


# -- for everybody else ----------------------------------------------------------------
def _connect():
    """A connection to the keeper, or None if there is none."""
    if not os.path.isabs(_place("key")):    # never a socket that happens to be where we are
        return None
    connection = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM | socket.SOCK_CLOEXEC)
    try:
        connection.settimeout(SLOW)
        connection.connect(_place("key"))
        if _peer(connection)[1] != os.getuid():
            raise OSError
        return connection
    except OSError:
        connection.close()
        return None


def _peer(connection):
    """(process id, user id) of the other side, as the kernel knows them."""
    return struct.unpack("3i", connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))[:2]


def _exchange(connection, request, data, seconds):
    """(answer, its data), or None if the keeper ended before it answered. `child.check` can end
    the waiting."""
    end, seen, answer = time.monotonic() + seconds, bytearray(), None
    with connection:
        try:
            connection.sendall(json.dumps({**request, "size": len(data)}).encode() + b"\n" + data)
            while True:
                if child.check:
                    child.check()
                if time.monotonic() > end:
                    raise KeyNotAvailable("the process that keeps the key does not answer")
                if not select.select([connection], [], [], child.STEP)[0]:
                    continue
                part = connection.recv(1 << 16)
                if not part:
                    return None
                seen += part
                if answer is None and b"\n" in seen:
                    line, _, rest = bytes(seen).partition(b"\n")
                    answer, seen = json.loads(line), bytearray(rest)
                if answer is not None and len(seen) >= answer["size"]:
                    return answer, bytes(seen)
        except (OSError, ValueError, KeyError, TypeError):
            return None


def _start():
    """Have systemd start a keeper. Whether it did shows when it can be reached: another
    program may be faster, and the unit of the one before may not be gone yet."""
    child.run(units.run(UNIT, "boundvault: this computer's key",
                        ("Type=exec", "LimitCORE=0", "MemorySwapMax=0", "TimeoutStopSec=15"), ["keeper"]))


def _call(request, data=b"", seconds=60, start=True):
    """The keeper's answer, from one that is started if need be. Without `start` None if there
    is none."""
    end, started = time.monotonic() + STARTING, 0
    while True:
        connection = _connect()
        if connection:
            began = time.monotonic()
            answer = _exchange(connection, request, data, seconds)
            if answer or not start:
                return answer
            if time.monotonic() - began > 2:        # not one that was just ending
                raise KeyNotAvailable("the process that keeps the key has ended")
        elif not start:
            return None
        elif time.monotonic() - started > 2:
            _start()
            started = time.monotonic()
        if child.check:
            child.check()
        if time.monotonic() > end:
            raise KeyNotAvailable("the process that keeps the key does not start: see journalctl "
                                  f"--user -u {UNIT}")
        time.sleep(0.05)


def condition(path):
    """`unlocked`, `asking` or `locked`, for the key in the file `path`. Never asks."""
    with contextlib.suppress(KeyNotAvailable):
        answer = _call({"request": "state", "path": path}, seconds=5, start=False)
        if answer:
            return answer[0]["result"]
    return "locked"


def need(path, drive, seconds):
    """Return once the key in the file `path` is unlocked. The user is asked, or was asked
    already, on behalf of `drive`, for at most `seconds`. KeyNotAvailable says why not."""
    answer = _call({"request": "need", "path": path, "drive": drive}, seconds=seconds + 60)[0]
    if answer["result"] != "ok":
        raise KeyNotAvailable(answer["error"])


def open_bundle(path, data):
    """The contents of one encrypted bundle. Never asks."""
    answer = _call({"request": "open", "path": path}, data, start=False)
    if not answer or answer[0]["result"] == "locked":
        raise KeyNotAvailable("this computer's key was locked just now")
    if answer[0]["result"] != "ok":
        raise Refused(answer[0]["error"])
    return answer[1]


def unlock(path, passphrase):
    """Have the key kept that `passphrase` opens. NoPassphrase if it is wrong."""
    answer = _call({"request": "unlock", "path": path}, passphrase, seconds=120)[0]
    if answer["result"] == "wrong":
        raise NoPassphrase(answer["error"])
    if answer["result"] != "ok":
        raise KeyNotAvailable(answer["error"])


def lock(persistent):
    """End the keeper and with it the key, and wait until it has gone. True if there was one."""
    found, end, owner = False, time.monotonic() + STARTING, ("0", "")
    while True:
        held = _own_lock(persistent)
        if held is not None:
            os.close(held)
            # It gives its lock back when it ends, a moment before it has gone.
            if not found or child.start_time(owner[0]) != owner[1]:
                return found
        with contextlib.suppress(OSError, ValueError), \
                open(_place("key.lock"), encoding="ascii") as file:
            pid, started = file.read().split()
            owner = pid, started
        found = True
        _call({"request": "lock"}, start=False)
        if time.monotonic() > end:
            raise Refused(f"the key is not locked: its process does not end. Run systemctl --user "
                          f"kill --signal=KILL {UNIT}")
        time.sleep(0.05)


def _own_lock(persistent):
    """The lock that the keeper has as long as it lives, or None."""
    state.Runtime(persistent)               # makes the folder, if it is private
    fd = os.open(_place("key.lock"), os.O_RDWR | os.O_CREAT | os.O_CLOEXEC, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        return fd
    except BlockingIOError:
        os.close(fd)
        return None


def program(settings, variables):
    """The program that asks for the host key's passphrase, or "" if none is found."""
    for name in (settings.askpass, variables.get("SSH_ASKPASS"), *signing.ASKPASS):
        if name:
            found = shutil.which(name)
            if found or name == settings.askpass:   # a wrong setting is not passed over
                return found or ""
    return ""


# -- the keeper itself -------------------------------------------------------------------
class _End(Exception):
    """The keeper is to end now."""


class _Memory:
    """A secret in memory of its own, which is kept out of the swap if the system allows it,
    and overwritten when it is closed."""

    def __init__(self, data):
        self._map, self._size = mmap.mmap(-1, len(data)), len(data)
        view = ctypes.c_char.from_buffer(self._map)
        ctypes.CDLL(None).mlock(ctypes.byref(view), ctypes.c_size_t(len(data)))
        del view
        self._map[:] = data

    def read(self):
        """A copy, for a program that needs it."""
        return self._map[:self._size]

    def close(self):
        """Overwrite it and give it back."""
        self._map[:] = bytes(self._size)
        self._map.close()


class _Client:
    """One connection: a request, then an answer."""

    def __init__(self, connection):
        self.connection = connection
        self.seen = bytearray()
        self.request = None             # once its line is there
        self.waiting = False            # for the user's answer
        self.out = None                 # what is still to be sent
        self.end = time.monotonic() + SLOW

    def answer(self, result, error="", data=b""):
        """Have this sent."""
        line = {"result": result, "error": error, "size": len(data)}
        self.out, self.waiting = memoryview(json.dumps(line).encode() + b"\n" + data), False
        self.end = time.monotonic() + SLOW


class _Question:
    """The one question that is open, on behalf of everybody who waits."""

    def __init__(self, settings, path, words):
        self.settings, self.path, self.words = settings, path, words
        self.end = time.monotonic() + settings.passphrase_wait
        self.tried = 0
        self.process = None
        self.asks = ""                  # the program of the window
        self.errors = None              # a file in memory for its messages; only the size counts
        self.look = 0                   # when to look for the desktop again


class Keeper:
    """The process. `run` returns when it has nothing to keep any more."""

    def __init__(self, persistent):
        self._persistent = persistent
        self._stopping = self._leaving = False
        self._key = self._path = self._version = None
        self._question = None
        self._clients = []
        self._sessions = watching.Sessions()
        self._quiet = time.monotonic()      # since when there is nothing to do

    def run(self):
        """Keep the key until the end. Returns whether this was the keeper: there may be one."""
        ctypes.CDLL(None).prctl(_PR_SET_DUMPABLE, 0)    # nobody looks into this process
        wake, woken = os.pipe2(os.O_NONBLOCK | os.O_CLOEXEC)
        for number in (signal.SIGTERM, signal.SIGINT):
            signal.signal(number, self._stop)
        signal.set_wakeup_fd(woken, warn_on_full_buffer=False)
        end = time.monotonic() + 5
        while (held := _own_lock(self._persistent)) is None:    # one that is just ending
            if time.monotonic() > end:
                return False
            time.sleep(0.05)
        if not self._sessions.open():
            raise Refused("nobody is logged in, so the key stays locked")
        os.ftruncate(held, 0)
        os.pwrite(held, f"{os.getpid()} {child.start_time(os.getpid())}".encode(), 0)
        child.check = self._check
        listener = self._listen()
        try:
            while self._step(listener, wake):
                pass
        except _End:
            pass
        finally:
            child.check = None
            for name in ("key", "key.json"):
                with contextlib.suppress(FileNotFoundError):
                    os.unlink(_place(name))
            self._forget()
            if self._question:
                self._close_window()
            listener.close()
            for client in self._clients:
                client.connection.close()
            self._sessions.close()
        return True                         # the lock stays until the process has gone

    def _stop(self, *_):
        self._stopping = True

    def _check(self):
        if self._stopping or not self._sessions.open():
            raise _End

    @staticmethod
    def _listen():
        """The socket gets its name when it can be used, and replaces one of a keeper that
        was killed."""
        listener = socket.socket(socket.AF_UNIX,
                                 socket.SOCK_STREAM | socket.SOCK_CLOEXEC | socket.SOCK_NONBLOCK)
        path = _place("key.new")
        with contextlib.suppress(FileNotFoundError):
            os.unlink(path)
        listener.bind(path)
        os.chmod(path, 0o600)
        listener.listen(_MAX_CLIENTS)
        os.replace(path, _place("key"))
        return listener

    def _tell(self, word):
        """A file for those who watch the folder; the drives' services do. It is only a hint,
        the socket has the truth."""
        files.replace(_place("key.json"), json.dumps({"key": word}).encode())

    # -- the loop --------------------------------------------------------------------------
    def _step(self, listener, wake):
        """Wait for something and deal with it. False when it is time to go."""
        self._check()
        self._advance()
        now = time.monotonic()
        for client in [c for c in self._clients if self._leaving and not c.out]:
            self._drop(client)              # the next keeper is for it
        busy = self._question or self._clients
        if busy or self._unlocked():
            self._quiet = now
        if (self._leaving and not self._clients) or now - self._quiet > IDLE:
            return False
        poll = select.poll()
        poll.register(wake, select.POLLIN)
        if not self._leaving:
            poll.register(listener, select.POLLIN)
        if self._sessions.fd is not None:
            poll.register(self._sessions.fd, select.POLLIN)
        clients = {c.connection.fileno(): c for c in self._clients}
        for number, client in clients.items():
            poll.register(number, select.POLLOUT if client.out else select.POLLIN)
        ready = dict(poll.poll(100 if busy else 1000 * watching.INTERVAL))
        self._sessions.flush()
        if wake in ready:
            os.read(wake, 512)
        for number in ready:
            if number in clients:
                self._serve(clients[number])
        if listener.fileno() in ready:
            self._accept(listener)
        for client in list(self._clients):
            if not client.waiting and time.monotonic() > client.end:
                self._drop(client)
        return True

    def _accept(self, listener):
        try:
            connection, _ = listener.accept()
        except OSError:
            return
        if _peer(connection)[1] != os.getuid() or len(self._clients) >= _MAX_CLIENTS:
            connection.close()
            return
        connection.setblocking(False)
        self._clients.append(_Client(connection))

    def _drop(self, client):
        client.connection.close()
        self._clients.remove(client)

    def _serve(self, client):
        """Go on with one client, which is dropped once it is done, has gone or sends rubbish."""
        try:
            if client.out:
                client.out = client.out[client.connection.send(client.out):]
                if not client.out:
                    self._drop(client)
                return
            part = client.connection.recv(1 << 16)
            client.seen += part
            if not part or client.waiting:
                raise ValueError
            if client.request is None:
                line, found, rest = bytes(client.seen).partition(b"\n")
                if len(line) > _MAX_LINE:
                    raise ValueError
                if not found:
                    return
                client.request, client.seen = json.loads(line), bytearray(rest)
                size = client.request["size"]
                if type(size) is not int or not 0 <= size <= rules.MAX_BUNDLE:
                    raise ValueError
            if len(client.seen) > client.request["size"]:
                raise ValueError
            if len(client.seen) == client.request["size"]:
                self._handle(client, client.request, bytes(client.seen))
        except BlockingIOError:
            pass
        except (OSError, ValueError, KeyError, TypeError, RecursionError):
            self._drop(client)

    def _handle(self, client, request, data):
        what, path = request["request"], request.get("path")
        mine = path == self._path and self._unlocked()
        asking = self._question and self._question.path == path
        if what == "lock":
            self._forget()
            self._finish("locked", "it was locked while the question was open")
            self._leaving = True
            client.answer("ok")
        elif what == "state":
            client.answer("unlocked" if mine else "asking" if asking else "locked")
        elif what == "open":
            if not mine:
                client.answer("locked")
                return
            try:
                client.answer("ok", data=agecrypt.decrypt(data, self._key.read()))
            except Refused as exc:
                client.answer("failed", str(exc))
        elif what == "unlock":
            try:
                self._settings(path)
                self._open(path, data)
                client.answer("ok")
            except NoPassphrase as exc:
                client.answer("wrong", str(exc))
            except (Refused, OSError) as exc:
                client.answer("failed", str(exc))
        elif what == "need" and mine:
            client.answer("ok")
        elif what == "need" and self._question and not asking:
            client.answer("failed", "another key is being asked for")
        elif what == "need" and _DRIVE.fullmatch(request["drive"]):
            try:
                # The question is promised to have no other comma; a serial number may.
                drive = request["drive"].replace(",", "_")
                self._question = self._question or _Question(
                    self._settings(path), path, "boundvault: passphrase of the host key "
                    f"{path}, to open drive {drive}:")
                client.waiting = True
            except (Refused, OSError) as exc:
                client.answer("failed", str(exc))
        else:
            raise ValueError

    @staticmethod
    def _settings(path):
        """The present configuration. Only a file that it names is ever opened."""
        settings = config.load()
        if path not in settings.key_files():
            raise Refused(f"the configuration does not name {path} any more")
        return settings

    # -- the key ------------------------------------------------------------------------------
    def _forget(self):
        if self._key:
            self._key.close()
        self._key = self._path = self._version = None

    def _unlocked(self):
        """Whether there is a key, from the file as it is now."""
        if self._key and files.version(self._path) != self._version:
            self._forget()                  # another passphrase, or another key
            self._tell("locked")
        return self._key is not None

    def _open(self, path, passphrase):
        """Keep the key, if the passphrase is right, and answer all who wait for it."""
        version = files.version(path)
        data = signing.private_file(path, "host key")
        if not agecrypt.is_encrypted(data) or len(data) > agecrypt.MAX_WITH_PASSPHRASE:
            raise Refused(f"{path} is not a key with a passphrase")
        identity = agecrypt.decrypt_with_passphrase(data, passphrase, (path, "the host key"))
        agecrypt.public_half(identity)
        if files.version(path) != version:
            raise Refused(f"{path} was changed just now: try again")
        self._check()
        self._forget()
        self._key, self._path, self._version = _Memory(identity), path, version
        if self._question and self._question.path == path:
            self._finish("ok")
        self._tell("unlocked")

    # -- the question ---------------------------------------------------------------------------
    def _close_window(self):
        process = self._question.process
        if process:
            if process.returncode is None:
                child.stop(process, (signal.SIGTERM, signal.SIGKILL))
            process.stdout.close()
            self._question.process = None
        if self._question.errors is not None:
            os.close(self._question.errors)
            self._question.errors = None

    def _finish(self, result, error=""):
        """The one result for all who wait. Unless it is good this process ends: the next
        question then comes from a new one, which a password manager may answer from its store."""
        if not self._question:
            return
        self._close_window()
        self._question = None
        for client in self._clients:
            if client.waiting:
                client.answer(result, error)
        self._leaving = self._leaving or result != "ok"

    def _advance(self):
        """Go on with the question: open the window, or take what was typed."""
        question = self._question
        if not question:
            return
        if not any(c.waiting for c in self._clients):
            self._finish("cancelled")
        elif time.monotonic() > question.end:
            self._finish("no-answer", "its passphrase was not given in time" if question.process
                         or question.tried else "no desktop was ready to ask for its passphrase")
        elif question.process is None:
            self._show(question)
        elif question.process.poll() is not None:
            answer = b""
            with contextlib.suppress(BlockingIOError):      # something it started has the pipe
                answer = os.read(question.process.stdout.fileno(), _MAX_LINE)
            status = question.process.returncode
            why = signing.no_answer(question.asks, status, os.fstat(question.errors).st_size > 0)
            self._close_window()
            self._typed(question, b"" if status else answer.rstrip(b"\r\n"), why)

    def _show(self, question):
        if time.monotonic() < question.look:
            return
        manager = manager_environment()
        variables = for_programs(manager)
        if not (variables.get("DISPLAY") or variables.get("WAYLAND_DISPLAY")):
            question.look = time.monotonic() + 0.5
            if not self._sessions.graphical():
                self._finish("no-desktop", "there is no desktop to ask for its passphrase in")
            return
        asks = program(question.settings, manager)
        if not asks:
            self._finish("no-program", "no program was found that asks for its passphrase: set "
                         "[host] askpass")
            return
        question.asks = asks
        try:
            question.errors = child.memory_fd()
            question.process = child.start(
                [asks, question.words], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                stderr=question.errors, env={**os.environ, **variables})
            os.set_blocking(question.process.stdout.fileno(), False)
        except Refused as exc:
            self._finish("no-program", str(exc))

    def _typed(self, question, answer, why):
        if not answer:
            self._finish("declined", why)
            return
        question.tried += 1
        try:
            signing.check_passphrase(answer)
            self._open(question.path, answer)
        except NoPassphrase:
            if question.tried == ATTEMPTS:
                self._finish("wrong", f"its passphrase was wrong {ATTEMPTS} times")
        except (Refused, OSError) as exc:
            self._finish("failed", str(exc))
