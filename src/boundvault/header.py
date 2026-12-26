# SPDX-License-Identifier: GPL-3.0-or-later
"""The signed header of a drive (3.1)."""
import dataclasses
import datetime

from . import NotTrusted, OtherSigner, Refused, rules, signing, tomlfile
from .drive import Identity

#: The header format that this version reads and writes.
FORMAT = 1


@dataclasses.dataclass(frozen=True)
class Entry:
    """One bundle as the header describes it."""
    name: str               #: readable by anyone who holds the drive
    file: str               #: always made of the name and the hash
    size: int               #: of the encrypted file, in bytes
    sha256: str             #: of the encrypted file, in hexadecimal
    recipients: tuple       #: the age keys that can open it


@dataclasses.dataclass(frozen=True)
class Header:
    """What the owner signed about a drive."""
    sequence: int                   #: goes up with every seal, not enforced yet
    sealed: datetime.datetime       #: when, for information only
    drive: Identity                 #: the only drive on which it is valid
    bundles: tuple                  #: an Entry for each bundle
    actions: tuple = ()             #: names of actions that a computer may have registered


def file_for(name, sha256):
    """The file name of a bundle on the drive. It changes with the contents, so a seal never
    overwrites a file that is in use."""
    return f"{name}-{sha256[:8]}.age"


def to_text(header):
    """The bytes that are signed."""
    data = {"format": FORMAT, "sequence": header.sequence, "sealed": header.sealed,
            "drive": {"serial": header.drive.serial, "fs_uuid": header.drive.fs_uuid}}
    if header.actions:
        data["actions"] = list(header.actions)
    if header.bundles:
        data["bundle"] = [{"name": b.name, "file": b.file, "size": b.size, "sha256": b.sha256,
                           "recipients": list(b.recipients)} for b in header.bundles]
    return tomlfile.dumps(data).encode()


def _entry(data):
    rules.table(data, "bundle", ("name", "file", "size", "sha256", "recipients"))
    name, digest = rules.name(data["name"], "bundle name"), rules.sha256(data["sha256"])
    if data["file"] != file_for(name, digest):
        raise Refused(f"bundle {name}: its file name does not match its name and hash")
    recipients = rules.array(data["recipients"], "recipients", 1, rules.MAX_RECIPIENTS)
    for recipient in recipients:
        rules.recipient(recipient)
    return Entry(name, data["file"], rules.integer(data["size"], 1, rules.MAX_BUNDLE, "size"),
                 digest, tuple(rules.unique(recipients, "recipient")))


def from_text(text):
    """Parse verified text. Call only after signing.verify."""
    data = tomlfile.loads(text, "the header")
    if type(data.get("format")) is not int or data["format"] != FORMAT:
        raise Refused("the header has a format this version does not know")
    rules.table(data, "header", ("format", "sequence", "sealed", "drive"), ("bundle", "actions"))
    drive = rules.table(data["drive"], "drive", ("serial", "fs_uuid"))
    sealed = data["sealed"]
    if not isinstance(sealed, datetime.datetime) or sealed.tzinfo is None:
        raise Refused("sealed must be a date and time with a time zone")
    entries = [_entry(e) for e in
               rules.array(data.get("bundle", []), "bundle", 0, rules.MAX_BUNDLES)]
    rules.unique([e.name for e in entries], "bundle name")
    return Header(rules.integer(data["sequence"], 1, rules.MAX_SEQUENCE, "sequence"), sealed,
                  Identity(rules.serial(drive["serial"]), rules.fs_uuid(drive["fs_uuid"])),
                  tuple(entries), rules.actions(data.get("actions", []), "actions"))


def verify(raw, signers, identity):
    """Header file -> (Header, signer): signature first, then text, then drive."""
    try:
        text, signer = signing.verify(raw, signers)
        header = from_text(text)
    except OtherSigner:
        raise
    except Refused as exc:
        raise NotTrusted(str(exc)) from None
    if header.drive != identity:
        raise NotTrusted("the header was sealed for another drive")
    return header, signer
