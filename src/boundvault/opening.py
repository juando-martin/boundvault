# SPDX-License-Identifier: GPL-3.0-or-later
"""Opening a sealed drive: verify first, then what is for this computer (6.2)."""
import contextlib
import dataclasses
import hashlib
import os

from . import KeyNotAvailable, Refused, bundle, drive, header, rules


@dataclasses.dataclass
class Found:
    """One bundle of a verified drive: encrypted data, contents or a problem."""
    entry: header.Entry             #: what the header says about it
    addressed: bool                 #: whether it is for this computer
    data: bytes = dataclasses.field(default=b"", repr=False)    #: still encrypted
    content: bundle.Bundle = None   #: once it is opened
    problem: str = ""               #: why it cannot be used, empty if it can


@dataclasses.dataclass
class Opened:
    """A drive whose signature and identity were good."""
    header: header.Header       #: as signed
    signer: str                 #: the signer's name in allowed_signers
    bundles: list               #: a Found for each bundle of the header
    raw: bytes = dataclasses.field(repr=False)      #: the header file, to notice a new seal


def load(mountpoint, signers, identity, recipients=None):
    """Verify a drive and read the bundles for `recipients` (None: all).

    Everything is read into memory, then the drive is closed."""
    folder = drive.open_folder(mountpoint)
    try:
        raw = drive.read_header(folder)
        verified, signer = header.verify(raw, signers, identity)
        result = []
        for entry in verified.bundles:
            found = Found(entry, recipients is None or bool(set(recipients) & set(entry.recipients)))
            result.append(found)
            if not found.addressed:
                continue
            try:
                found.data = drive.read(folder, entry.file, rules.MAX_BUNDLE)
                if len(found.data) != entry.size or \
                        hashlib.sha256(found.data).hexdigest() != entry.sha256:
                    raise Refused("damaged or altered")
            except FileNotFoundError:
                found.problem = "missing from the drive"
            except Refused as exc:
                found.data, found.problem = b"", str(exc)
        return Opened(verified, signer, result, raw)
    finally:
        with contextlib.suppress(OSError):
            os.close(folder)


def decrypt(opened, host_key):
    """Open the bundles for this computer. `host_key` is called at most once, and only if there
    is something to open. It returns what opens one. If the key goes meanwhile, no bundle is
    opened."""
    pending = [f for f in opened.bundles if f.addressed and not f.problem]
    if not pending:
        return
    decrypt_one = host_key()
    for found in pending:
        try:
            found.content = bundle.unpack(decrypt_one(found.data))
        except KeyNotAvailable:
            for one in pending:
                one.content, one.problem = None, ""
            raise
        except Refused as exc:
            found.problem = str(exc)
        found.data = b""
    contents = {f.entry.name: f.content for f in pending if f.content}
    for names, message in bundle.find_conflicts(contents):
        for found in pending:
            if found.entry.name in names:
                found.content, found.problem = None, message


def describe(opened):
    """The bundles by name, for people and for JSON. Never contents."""
    result = []
    for found in opened.bundles:
        state = "other-computer" if not found.addressed else "ok" if found.content else "unusable"
        result.append({"name": found.entry.name, "state": state, "problem": found.problem,
                       "items": [i.describe() for i in found.content.items] if found.content
                       else []})
    return result
