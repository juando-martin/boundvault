# SPDX-License-Identifier: GPL-3.0-or-later
"""The highest sequence number that each drive had on this computer. A lower one means that an
older seal was put back, which is genuine: that is worth a warning, and no reason to refuse."""
import contextlib
import fcntl
import json
import os

from . import files
from .notices import log


def _path(state):
    return os.path.join(state, "seen.json")


def _numbers(state):
    try:
        with open(_path(state), encoding="utf-8") as file:
            found = json.load(file)
        return {k: n for k, n in found.items() if type(n) is int}
    except FileNotFoundError:
        return {}
    except (OSError, ValueError, AttributeError, RecursionError):
        log(f"cannot read {_path(state)}: an older seal may not be noticed")
        return {}


def highest(state, identity):
    """The highest number that the drive had here, 0 if none."""
    return _numbers(state).get(str(identity), 0)


def higher(state, identity, sequence):
    """The number that the drive had here before, if it was higher, else None."""
    known = highest(state, identity)
    return known if known > sequence else None


def note(state, identity, sequence):
    """The same, and remember the number if it is the highest. It never fails: what a drive
    brings does not depend on it."""
    try:
        os.makedirs(state, mode=0o700, exist_ok=True)
        with contextlib.closing(os.fdopen(os.open(
                os.path.join(state, "seen.lock"), os.O_RDWR | os.O_CREAT | os.O_CLOEXEC, 0o600))) as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            known = _numbers(state)
            if sequence > known.get(str(identity), 0):
                files.replace(_path(state), json.dumps({**known, str(identity): sequence}, indent=1).encode())
    except OSError as exc:
        log(f"cannot write {_path(state)}: {exc.strerror}; an older seal may not be noticed")
    return higher(state, identity, sequence)


def warning(number):
    """What to tell about a drive that had `number` before."""
    return (f"this is an OLDER SEAL than the drive had here before (sequence {number}). If you did not "
            "put it back yourself, somebody else may have: seal the drive again. If another "
            "computer seals it now and began at 1, delete ~/.local/state/boundvault/seen.json")
