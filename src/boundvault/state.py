# SPDX-License-Identifier: GPL-3.0-or-later
"""What is published now and by which drive: the cleanup journal (6.4, 7).

One file in the runtime folder, written before each change and after each undo,
says which drive owns every file and variable, and which `withdrawing` hooks
are due. A place stays owned until its undo has succeeded, so nobody else can
use it before that. Keys in an SSH agent can outlive the runtime folder, so
they are in a second file that survives a reboot. No secrets in either."""
import contextlib
import fcntl
import hashlib
import json
import os
import shutil
import stat

from . import Refused, child, files
from .notices import problem

#: File systems that keep nothing on a disk, except in the swap.
MEMORY = ("tmpfs", "ramfs")
#: The format of both files. Those of another format are refused.
FORMAT = 1


def drive_key(identity):
    """A drive's name in file names: nothing from the drive is used as such."""
    return hashlib.sha256(str(identity).encode()).hexdigest()[:16]


def file_system(path):
    """The type of the file system that has `path`, "unknown" if that cannot be told."""
    with contextlib.suppress(OSError):
        number = os.stat(path).st_dev
        with open("/proc/self/mountinfo", encoding="utf-8", errors="surrogateescape") as file:
            for line in file:
                mount, _, rest = line.partition(" - ")
                if mount.split(" ")[2] == f"{os.major(number)}:{os.minor(number)}":
                    return rest.split(" ")[0]
    return "unknown"


class Damaged(Refused):
    """Not what any version of boundvault writes."""


def _load(path, empty):
    try:
        with open(path, encoding="utf-8") as file:
            data = json.load(file)
        if not isinstance(data, dict) or any(type(data.get(k)) is not type(v)
                                             for k, v in empty.items()):
            raise ValueError
    except FileNotFoundError:
        return empty
    except (ValueError, RecursionError):
        raise Damaged(f"cannot read {path}: it is damaged") from None
    except OSError as exc:
        raise Refused(f"cannot read {path}: {exc.strerror}") from None
    if data["format"] != FORMAT:
        raise Refused(f"{path} was written by another version of boundvault")
    return data


def _empty():
    return {"format": FORMAT, "counter": 0, "places": {}, "drives": {}}


class Shared:
    """The two files, loaded while the shared lock is held."""

    def __init__(self, runtime):
        self._runtime = runtime
        self._state = os.path.join(runtime.folder, "state", "shared.json")
        self._keys = os.path.join(runtime.persistent, "keys.json")
        self.state = _load(self._state, _empty())
        self.left = None            # why a half-written file, perhaps a secret, is still there
        self.unreadable = ""        # why the keys are not known; the rest goes on
        try:
            self.keys = _load(self._keys, {"format": FORMAT, "keys": {}})
        except Refused as exc:
            self.keys, self.unreadable = {"format": FORMAT, "keys": {}}, str(exc)

    def save(self):
        """Every change raises the counter that waiting services look at."""
        self.state["counter"] += 1
        self._runtime.write(self._state, json.dumps(self.state, indent=1).encode())

    def need_keys(self):
        """Before anything is decided from the keys: they are then known."""
        if self.unreadable:
            raise Refused(self.unreadable)

    def keys_problem(self):
        """Why the SSH keys are not known and what that means; empty if they are."""
        return self.unreadable and (f"{self.unreadable}. SSH keys that boundvault added may still "
                                    "be in the agent (ssh-add -l); if not, delete that file")

    def report_keys(self):
        """True if they are known; else say what that means."""
        if self.unreadable:
            problem(self.keys_problem())
        return not self.unreadable

    def save_keys(self):
        """Write the record of SSH keys and flush it, before the agent is touched."""
        self.need_keys()            # never an empty one over one that cannot be read
        files.replace(self._keys, json.dumps(self.keys, indent=1).encode())

    def drives(self):
        """Every drive that has something to undo."""
        return set(self.state["drives"]) | set(self.state["places"].values()) | \
            {d for k in self.keys["keys"].values() for d in k["drives"]}


class Runtime:
    """The private folder in memory, its locks and the way to change it.

    `persistent` is the folder for what must survive a reboot. Refused without a private
    `XDG_RUNTIME_DIR`."""
    def __init__(self, persistent):
        base = os.environ.get("XDG_RUNTIME_DIR", "")
        if not os.path.isabs(base):
            raise Refused("XDG_RUNTIME_DIR is not set: there is no private folder in memory")
        self.folder = os.path.join(base, "boundvault")
        self.persistent = persistent
        try:
            for path in (self.folder, os.path.join(self.folder, "state"),
                         os.path.join(self.folder, "locks")):
                with contextlib.suppress(FileExistsError):
                    os.mkdir(path, 0o700)
                info = os.lstat(path)
                if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() \
                        or info.st_mode & 0o077:
                    raise Refused(f"{path} is not a private folder")
            os.makedirs(persistent, mode=0o700, exist_ok=True)
        except OSError as exc:
            raise Refused(f"cannot use {exc.filename}: {exc.strerror}") from None
        self._new = os.path.join(self.folder, "state", "new")

    def need_memory(self):
        """Refused if what is published would be written to a disk."""
        found = file_system(self.folder)
        if found not in MEMORY:
            raise Refused(f"{self.folder} is not in memory (file system: {found}), so nothing is "
                          "published there: XDG_RUNTIME_DIR must be a folder on a tmpfs, as "
                          "systemd makes it")

    def _lock(self, name, flags):
        fd = os.open(os.path.join(self.folder, "locks", name),
                     os.O_RDWR | os.O_CREAT | os.O_CLOEXEC, 0o600)
        try:
            fcntl.flock(fd, flags)
        except BlockingIOError:
            os.close(fd)
            return None
        except BaseException:
            os.close(fd)
            raise
        return fd

    @contextlib.contextmanager
    def shared(self):
        """Short changes only: never hold it while a hook or key source runs."""
        fd = self._lock("shared", fcntl.LOCK_EX)
        try:
            left = None
            try:
                os.unlink(self._new)        # half-written by a process that died
            except FileNotFoundError:
                pass
            except OSError as exc:          # no reason to keep the rest published
                left = exc
            shared = Shared(self)
            shared.left = left
            yield shared
        finally:
            os.close(fd)

    def salvage(self):
        """If the shared state is damaged, nobody knows whose the published files
        are: remove them all and start anew. True if that was so."""
        fd = self._lock("shared", fcntl.LOCK_EX)
        path = os.path.join(self.folder, "state", "shared.json")
        try:
            try:
                _load(path, _empty())
                return False
            except Damaged:
                pass
            for entry in os.scandir(self.folder):
                if entry.name in ("state", "locks"):
                    continue
                if entry.is_dir(follow_symlinks=False):
                    shutil.rmtree(entry.path)
                else:
                    os.unlink(entry.path)
            os.unlink(path)             # last: until then this can be done again
            return True
        finally:
            os.close(fd)

    def try_drive(self, key):
        """The drive's lock as a descriptor, or None while another holds it."""
        return self._lock(key, fcntl.LOCK_EX | fcntl.LOCK_NB)

    def locked_drives(self):
        """The keys of the drives that a service or a cleanup has now, also if the shared
        state does not tell."""
        found = set()
        for name in os.listdir(os.path.join(self.folder, "locks")):
            if name != "shared":
                lock = self.try_drive(name)
                if lock is None:
                    found.add(name)
                else:
                    os.close(lock)
        return found

    def own(self, lock):
        """Write into a drive's lock who has it. Unlike the shared state it tells that from
        the start, before anything is published, and cannot be damaged by what others do."""
        os.ftruncate(lock, 0)
        os.pwrite(lock, f"{os.getpid()} {child.start_time(os.getpid())}".encode(), 0)

    def owner(self, key):
        """(process id, start time) of the service that had this drive's lock last, or None.
        It may have ended: a cleanup does not write itself down."""
        try:
            with open(os.path.join(self.folder, "locks", key), encoding="ascii") as file:
                pid, started = file.read().split()
            return int(pid), started
        except (OSError, ValueError):
            return None

    def write(self, path, data):
        """Replace a file in the runtime folder. Holding the shared lock, all
        go through one temporary name, so a crash leaves at most that one."""
        with contextlib.suppress(FileNotFoundError):
            os.unlink(self._new)        # if it could not be removed before: the true reason
        fd = os.open(self._new, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC, 0o600)
        try:
            with os.fdopen(fd, "wb") as file:
                file.write(data)
            os.replace(self._new, path)
        except OSError:                 # a full memory: the next write must not find it
            with contextlib.suppress(OSError):
                os.unlink(self._new)
            raise
