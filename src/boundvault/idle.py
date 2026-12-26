# SPDX-License-Identifier: GPL-3.0-or-later
"""Drives that are in but not in use, and why: what `status` says about them (8.2)."""
import os
import shlex

from . import (NotSealed, NotTrusted, OtherSigner, Refused, child, drive, opening, rules, signing,
               state, watching)

#: Where a system on a disk that can be unplugged has its own parts.
_SYSTEM = ("/boot", "/efi", "/home", "/opt", "/srv", "/usr", "/var")


def _is_system(place):
    return place == "/" or any(place == s or place.startswith(s + "/") for s in _SYSTEM)


def _look(place, identity, signers):
    """(state, problem, what to do) for a drive that no service serves."""
    command = f"boundvault {shlex.quote(place)}"
    try:
        folder = drive.open_folder(place)
        try:
            drive.read_header(folder)
        finally:
            os.close(folder)
        if not os.path.lexists(signers):
            return "not-trusted", f"this computer trusts nobody yet: there is no {signers}", \
                "write into that file the signing key of the computer that sealed the drive"
        opening.load(place, signing.private_file(signers, "trusted signers",
                                                 others_may_read=True), identity, ())
    except NotSealed as exc:
        return exc.result, "it has nothing of boundvault, so it is ignored", \
            "if it should bring something, seal it on the computer that has the source folder"
    except OtherSigner as exc:
        return exc.result, str(exc), \
            f"if you sealed it, add the signing key of that computer to {signers}"
    except NotTrusted as exc:
        return exc.result, str(exc), "seal it again"
    except Refused as exc:
        return exc.result, str(exc), ""
    except OSError as exc:
        return "failed", f"it cannot be read: {exc.strerror}", ""
    return "not-started", "it is trusted, but no service of boundvault runs for it", \
        f"run '{command}'. If that changes nothing, journalctl --user -u 'boundvault-*' says why"


def _probe(place, identity, wrong, ours, signers):
    """What `_look` says, or None if the drive is none of our business: `ours` is whether it
    could be one that was forgotten. `wrong` is what is wrong with its identity."""
    if watching.mount(place) is None or not os.access(place, os.X_OK):
        return None
    if not ours and not os.path.lexists(os.path.join(place, drive.FOLDER)):
        return None
    found = wrong or _look(place, identity, signers)
    return [*found, _claimed(place) if found[0] == "not-trusted" else None]


def _claimed(place):
    """The fingerprint of the key that an untrusted header names."""
    try:
        folder = drive.open_folder(place)
        try:
            return signing.fingerprint(drive.read_header(folder))
        finally:
            os.close(folder)
    except (Refused, OSError):
        return None


_SILENT = ("failed", "the drive does not answer",
           "unplug it and plug it in again; if that changes nothing, it may be broken", None)


def drives(settings, served, mounted):
    """Those of `mounted` that give nothing, each with its state, problem and what to do.
    `served` has the keys of those that `status` shows anyway. Reads only the headers."""
    runtime, result, seen = state.Runtime(settings.state), [], set()
    for place, serial, uuid, removable, label in mounted:
        identity, wrong, key = None, None, None
        try:
            identity = drive.Identity(rules.serial(serial), rules.fs_uuid(uuid))
            key = state.drive_key(identity)
        except Refused as exc:
            wrong = exc.result, str(exc), ""
        if key in served or key in seen:
            continue
        ours = removable and not _is_system(place)
        found = child.bounded(lambda p=place, i=identity, w=wrong, o=ours:
                              _probe(p, i, w, o, settings.signers), _SILENT if ours else None)
        if found is None:
            continue
        if key:
            seen.add(key)
            lock = runtime.try_drive(key)
            if lock is None:                # a service is just starting or ending
                continue
            os.close(lock)
        result.append({"id": identity and str(identity), "mountpoint": place, "state": found[0],
                       "problem": found[1], "advice": found[2], "signer_key": found[3],
                       "label": label or None})
    return result
