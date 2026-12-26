# SPDX-License-Identifier: GPL-3.0-or-later
"""Reading a file that may not be what it seems."""
import contextlib
import ctypes
import fcntl
import errno
import grp
import os
import pwd
import stat

from . import Refused


def _own_group(gid):
    """Whether this is the user's private group: named like the user, and
    nobody else's, neither as a member nor as their first group (which only the
    accounts tell). Many systems let it write to new files."""
    try:
        user, group = pwd.getpwuid(os.getuid()), grp.getgrgid(gid)
    except KeyError:
        return False
    return gid == user.pw_gid and group.gr_name == user.pw_name and \
        not set(group.gr_mem) - {user.pw_name} and \
        not any(u.pw_gid == gid and u.pw_name != user.pw_name for u in pwd.getpwall())


def read_regular(path, limit, *, what=None, dir_fd=None, follow=True, private=None):
    """Read one regular file of at most `limit` bytes, once.

    Opened without blocking and checked by its descriptor, so a named pipe or
    device gets nowhere. `private` is a mask of permission bits that must be
    off, and then the owner must be the user or root; where others may read,
    the user's private group may also write. A missing file raises
    FileNotFoundError; everything else is Refused."""
    what = what or str(path)
    flags = os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC | (0 if follow else os.O_NOFOLLOW)
    try:
        fd = os.open(path, flags, dir_fd=dir_fd)
    except FileNotFoundError:
        raise
    except OSError as exc:
        raise Refused(f"cannot open {what}: {exc.strerror}") from None
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise Refused(f"{what} is not a regular file")
        if private == 0o022 and _own_group(info.st_gid):
            private = 0o002
        if private is not None and (info.st_uid not in (os.getuid(), 0)
                                    or info.st_mode & private):
            raise Refused(f"{what} is open to other users: chmod "
                          f"{'600' if private & 0o044 else 'go-w'} it")
        data = bytearray()
        while len(data) <= limit:
            part = os.read(fd, limit + 1 - len(data))
            if not part:
                return bytes(data)
            data += part
    except OSError as exc:
        raise Refused(f"cannot read {what}: {exc.strerror}") from None
    finally:
        os.close(fd)
    raise Refused(f"{what} is too large")


def forget(fd):
    """Ask the kernel to read the open file from its disk the next time, not from memory. It
    may not do so, and what was not flushed before stays in memory."""
    with contextlib.suppress(OSError):
        os.posix_fadvise(fd, 0, 0, os.POSIX_FADV_DONTNEED)


def version(path):
    """Changes whenever the file is written or replaced; None if there is none."""
    try:
        found = os.stat(path)
    except OSError:
        return None
    return found.st_ino, found.st_size, found.st_mtime_ns, found.st_ctime_ns


def sync_filesystem(fd):
    """Write out the whole file system that `fd` is on. On FAT, fsync leaves
    what a rename or a removal changed half written for up to 30 seconds."""
    libc = ctypes.CDLL(None, use_errno=True)
    if not hasattr(libc, "syncfs"):
        os.sync()
    elif libc.syncfs(fd):
        number = ctypes.get_errno()
        raise OSError(number, os.strerror(number))


_RENAME_EXCHANGE = 2


def exchange(folder, one, other):
    """Swap two files of the open folder in one step; False if one is missing or
    this system cannot (FAT can since Linux 6.0)."""
    libc = ctypes.CDLL(None, use_errno=True)
    if not hasattr(libc, "renameat2"):
        return False
    if libc.renameat2(folder, os.fsencode(one), folder, os.fsencode(other),
                      ctypes.c_uint(_RENAME_EXCHANGE)) == 0:
        return True
    number = ctypes.get_errno()
    if number in (errno.ENOENT, errno.EINVAL, errno.ENOSYS, errno.EOPNOTSUPP):
        return False
    raise OSError(number, os.strerror(number))


def replace(path, data, temporary=None, again=False):
    """Write a private file whole: a reader sees the old one or the new one. With
    `again` it is read back before it gets its place."""
    temporary = temporary or f"{path}.new"
    fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW | os.O_CLOEXEC,
                 0o600)
    with os.fdopen(fd, "wb") as file:
        os.fchmod(fd, 0o600)                # it may have been there, open to others
        file.write(data)
        file.flush()
        os.fsync(fd)
    if again:
        with open(temporary, "rb") as file:
            if file.read() != data:
                raise Refused(f"{temporary} does not read back as written")
    os.replace(temporary, path)


@contextlib.contextmanager
def exclusive(folder, name):
    """One process at a time, by a lock file in a folder that is made if needed."""
    os.makedirs(folder, mode=0o700, exist_ok=True)
    lock = os.open(os.path.join(folder, name), os.O_RDWR | os.O_CREAT | os.O_CLOEXEC, 0o600)
    try:
        fcntl.flock(lock, fcntl.LOCK_EX)
        yield
    finally:
        os.close(lock)


def store(path, data, temporary):
    """Like `replace`, for what must not be lost: also flushes the folder, and
    leaves nothing behind if it fails, as on a full disk."""
    try:
        replace(path, data, temporary, again=True)
    except (OSError, Refused):
        with contextlib.suppress(FileNotFoundError):
            os.unlink(temporary)
        raise
    folder = os.open(os.path.dirname(path), os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        os.fsync(folder)
    finally:
        os.close(folder)
