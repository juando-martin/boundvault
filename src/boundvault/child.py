# SPDX-License-Identifier: GPL-3.0-or-later
"""Running other programs: no shell, a time limit, secrets never in arguments."""
import contextlib
import ctypes
import fcntl
import json
import os
import select
import selectors
import signal
import socket
import subprocess
import termios
import time

from . import Refused


_LIBC = ctypes.CDLL(None, use_errno=True)
_MFD_CLOEXEC = 1


def memory_fd():
    """The descriptor of a new, empty file in memory. Through the C library: `os` lacks memfd_create in a Python that was built
    for an older one (as some standalone builds are). Never a file on a disk."""
    if not hasattr(_LIBC, "memfd_create"):
        raise Refused("cannot keep secrets in memory: this system has no memfd_create")
    fd = _LIBC.memfd_create(b"boundvault", ctypes.c_uint(_MFD_CLOEXEC))
    if fd < 0:
        raise Refused(f"cannot keep secrets in memory: {os.strerror(ctypes.get_errno())}")
    return fd


@contextlib.contextmanager
def memory_file(data):
    """An anonymous in-memory file, as (path for a child, fd to pass to it)."""
    fd = memory_fd()
    try:
        os.fchmod(fd, 0o600)                # ssh-keygen refuses open private keys
        view = memoryview(data)
        while view:
            view = view[os.write(fd, view):]
        yield f"/proc/self/fd/{fd}", fd
    finally:
        os.close(fd)


#: Set while a drive is being processed. Called often, and raises when it has gone.
check = None
#: Seconds between two calls of `check` while a program runs.
STEP = 0.2


class HookFailed(Refused):
    """A hook that ended with this exit status."""

    def __init__(self, message, code):
        super().__init__(message)
        self.code = code


_NOTIFY = os.environ.pop("NOTIFY_SOCKET", "")      # ours, not our children's


def extend_stop(seconds):
    """Have systemd allow this much more time from now, if it is stopping us:
    the hooks may have changed since it was told how long that can take."""
    if not _NOTIFY:
        return
    with contextlib.suppress(OSError), socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM
                                                     | socket.SOCK_CLOEXEC) as connection:
        connection.connect("\0" + _NOTIFY[1:] if _NOTIFY[0] == "@" else _NOTIFY)
        connection.send(f"EXTEND_TIMEOUT_USEC={seconds * 1000000}".encode())


def stop(process, signals=(signal.SIGKILL,)):
    """Stop a program that `start` started, and everything in its process group."""
    for number in signals:
        with contextlib.suppress(ProcessLookupError):
            os.killpg(process.pid, number)
        with contextlib.suppress(subprocess.TimeoutExpired):
            process.wait(2)


_PR_SET_PDEATHSIG = 1


def start_time(pid):
    """When a process started, which with its id identifies it; None if gone."""
    try:
        with open(f"/proc/{pid}/stat", encoding="utf-8", errors="replace") as file:
            fields = file.read().rpartition(")")[2].split()
        return None if fields[0] in "ZX" else fields[19]
    except (OSError, IndexError):
        return None


def terminate(pid, started):
    """Ask the process with this id and start time to end. False if it has gone: another
    one that got its id is never told."""
    try:
        fd = os.pidfd_open(pid)
    except OSError:
        return False
    try:
        if start_time(pid) != started:
            return False
        signal.pidfd_send_signal(fd, signal.SIGTERM)
        return True
    except ProcessLookupError:
        return False
    finally:
        os.close(fd)


def start(argv, ending=signal.SIGKILL, terminal=None, **options):
    """Start a program that gets the signal `ending` when we die, so that it
    cannot finish its work (add a key, say) after a cleanup undid it. `terminal`
    becomes the one that it finds as /dev/tty."""
    parent = os.getpid()

    def bind():
        _LIBC.prctl(_PR_SET_PDEATHSIG, ending)
        if os.getppid() != parent:          # we died before that took effect
            os._exit(127)
        if terminal is not None:
            fcntl.ioctl(terminal, termios.TIOCSCTTY, 0)
    try:
        return subprocess.Popen(argv, start_new_session=True, preexec_fn=bind, **options)
    except FileNotFoundError:
        raise Refused(f"{argv[0]} is not installed") from None
    except OSError as exc:
        raise Refused(f"cannot run {argv[0]}: {exc.strerror}") from None


def run(argv, *, data=b"", fds=(), timeout=30, env=None):
    """Run to the end; returns (exit status, stdout, stderr).

    The program gets its own session, so it cannot ask on the terminal and is
    stopped with everything it started when the time is up or `check` raises."""
    process = start(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                     pass_fds=fds, env={**os.environ, "LC_ALL": "C", **(env or {})})
    try:
        out, err = _converse(process, data, time.monotonic() + timeout)
        return process.returncode, out, err
    except _TooLong:
        raise Refused(f"{argv[0]} did not finish in {timeout} seconds") from None
    finally:
        if process.returncode is None:
            stop(process)
        for pipe in (process.stdin, process.stdout, process.stderr):
            pipe.close()                    # also if a helper that left the group has them


class _TooLong(Exception):
    pass


def _converse(process, data, end):
    """Give `data` to a program and take (stdout, stderr) until it has ended; `check` is called
    every STEP seconds. Not Popen.communicate: when that is called again after its timeout, some
    versions of Python never send the rest of the data."""
    left, taken, following = memoryview(data), {process.stdout: [], process.stderr: []}, 0

    def look():
        nonlocal following
        if time.monotonic() > end:
            raise _TooLong
        if check and time.monotonic() >= following:
            check()
            following = time.monotonic() + STEP
    with selectors.DefaultSelector() as ready:
        os.set_blocking(process.stdin.fileno(), False)
        ready.register(process.stdin, selectors.EVENT_WRITE)
        for pipe in taken:
            ready.register(pipe, selectors.EVENT_READ)
        while ready.get_map():
            look()
            for found, _ in ready.select(STEP):
                pipe, part = found.fileobj, b""
                if pipe is process.stdin:
                    with contextlib.suppress(BlockingIOError):
                        try:
                            left = left[os.write(found.fd, left[:65536]):] if left else left
                        except BrokenPipeError:     # it wants no more
                            left = left[:0]
                    part = left
                else:
                    part = os.read(found.fd, 65536)
                    taken[pipe].append(part)
                if not part:
                    ready.unregister(pipe)
                    pipe.close()
    while True:
        look()
        with contextlib.suppress(subprocess.TimeoutExpired):
            process.wait(STEP)
            return tuple(b"".join(parts) for parts in taken.values())


def run_answering(argv, data, answer, timeout=120):
    """Run a program that reads a passphrase only from a terminal, on one of its
    own that nobody else sees, and give `answer` whenever it asks. For small
    input and output. Returns (exit status, stdout, stderr), like `run`."""
    ours, its = os.openpty()
    try:
        modes = termios.tcgetattr(its)
        modes[3] &= ~termios.ECHO               # what we type does not come back
        termios.tcsetattr(its, termios.TCSANOW, modes)
        process = start(argv, terminal=its, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                         stderr=subprocess.PIPE, env={**os.environ, "LC_ALL": "C"})
        end, seen = time.monotonic() + timeout, b""
        try:
            with contextlib.suppress(BrokenPipeError), process.stdin:
                process.stdin.write(data)
            process.stdin = None
            while process.poll() is None:
                if check:
                    check()
                if time.monotonic() > end:
                    raise Refused(f"{argv[0]} did not finish in {timeout} seconds")
                if select.select([ours], [], [], 0.05)[0]:
                    seen += os.read(ours, 4096)
                    if b": " in seen:           # it asks
                        os.write(ours, answer + b"\n")
                        seen = b""
            out, err = process.communicate(timeout=5)
            return process.returncode, out, err
        except subprocess.TimeoutExpired:
            raise Refused(f"{argv[0]} did not finish") from None
        finally:
            if process.returncode is None:
                stop(process)
            for pipe in (process.stdout, process.stderr):
                pipe.close()
    finally:
        os.close(ours)
        os.close(its)


def bounded(function, default, seconds=5):
    """What `function` returns, as JSON would give it back, or `default` if it takes longer. It
    runs in a process of its own, since nothing ends a process that waits for a drive which
    does not answer. That one is left behind then, and holds nothing of ours."""
    ours, its = os.pipe()
    pid = os.fork()
    if not pid:
        try:
            null = os.open("/dev/null", os.O_RDWR)
            for number in range(3):         # whoever reads our output does not wait for it
                os.dup2(null, number)
            for number in map(int, os.listdir("/proc/self/fd")):    # nor for anything else
                if number > 2 and number != its:                    # that we were given
                    with contextlib.suppress(OSError):
                        os.close(number)
            with open(its, "w", encoding="utf-8") as file:
                json.dump(function(), file)
        finally:
            os._exit(0)
    os.close(its)
    answer, end = b"", time.monotonic() + seconds
    try:
        while select.select([ours], [], [], max(0, end - time.monotonic()))[0]:
            part = os.read(ours, 65536)
            if not part:
                os.waitpid(pid, 0)
                return json.loads(answer) if answer else default
            answer += part
        os.kill(pid, signal.SIGKILL)
        os.waitpid(pid, os.WNOHANG)
        return default
    finally:
        os.close(ours)


def run_hook(argv, timeout, grace=10, env=None):
    """Run a host's hook; its output goes to ours. When the drive leaves
    meanwhile it gets `grace` more seconds, then `check`'s exception goes on."""
    process = start(argv, signal.SIGTERM, stdin=subprocess.DEVNULL,
                     env={**os.environ, **(env or {})})
    end, gone = time.monotonic() + timeout, None
    try:
        while True:
            with contextlib.suppress(subprocess.TimeoutExpired):
                status = process.wait(STEP)
                if gone:
                    raise gone
                if status:
                    raise HookFailed(f"{argv[0]} failed with status {status}", status)
                return
            if check and not gone:
                try:
                    check()
                except Exception as exc:
                    gone, end = exc, min(end, time.monotonic() + grace)
            if time.monotonic() > end:
                raise gone or Refused(f"{argv[0]} did not finish in {timeout} seconds")
    finally:
        if process.returncode is None:
            stop(process, (signal.SIGTERM, signal.SIGKILL))
