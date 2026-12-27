# SPDX-License-Identifier: GPL-3.0-or-later
"""The sealing computer's source folder (9.1)."""
import contextlib
import dataclasses
import hashlib
import os
import stat

from . import Different, NotListed, Refused, agecrypt, bundle, child, files, rules, tomlfile
from .drive import Identity

#: The source key's private half, encrypted with a passphrase. A folder that has it
#: is an encrypted one.
KEY = "source.key"
#: What an encrypted payload has after its name.
ENDING = ".age"
#: Where a payload is written before it gets its name.
UNFINISHED = ".boundvault.new"
#: The largest payload. A bundle needs some room for what age and tar add.
MAX_PAYLOAD = rules.MAX_BUNDLE - 64 * 1024


@dataclasses.dataclass(frozen=True)
class PlannedBundle:
    """A bundle of the source folder, ready to be encrypted."""
    name: str                       #: its folder's name
    hosts: tuple                    #: names of the computers that receive it
    recipients: tuple               #: their age keys
    content: bundle.Bundle          #: items and payloads
    packed: bytes = dataclasses.field(repr=False)   #: the archive, None if not all is known
    #: Changes whenever a file of the bundle is written anew. Empty in an encrypted folder while
    #: a payload is only readable: whoever has the disk could try guesses at its contents.
    stored: str = ""
    encrypted: bool = False         #: whether one of its payloads is
    readable: tuple = ()            #: paths of those that anyone with the disk can read
    #: Whether a readable one was touched after its encrypted copy, so that they may differ.
    edited: bool = False
    keys: tuple = ()                #: (name of a computer, age key) for each that can open it


@dataclasses.dataclass(frozen=True)
class Plan:
    """Everything that sealing one drive needs, already checked."""
    drive_name: str         #: its name in the source folder
    identity: Identity      #: the drive that it is for
    bundles: tuple          #: a PlannedBundle for each
    actions: tuple = ()     #: names of the actions

    @property
    def locked(self):
        """Whether contents are missing that only the passphrase can give."""
        return any(b.packed is None for b in self.bundles)


@contextlib.contextmanager
def changing(state, dry_run=False):
    """One change of the folder at a time. A dry run changes nothing, not even
    this."""
    if dry_run:
        yield
        return
    with files.exclusive(state, "source.lock"):
        yield


def _read(path, limit):
    try:
        return files.read_regular(path, limit)
    except FileNotFoundError:
        raise Refused(f"there is no {path}") from None


def _toml(path):
    return tomlfile.loads(_read(path, rules.MAX_HEADER), path)


def _listing(path):
    try:
        return sorted(os.listdir(path))
    except FileNotFoundError:
        return []
    except OSError as exc:
        raise Refused(f"cannot read {path}: {exc.strerror}") from None


def _tables(folder, what, required, optional=()):
    """NAME.toml files of a folder -> {name: table}."""
    result = {}
    for entry in _listing(folder):
        path = os.path.join(folder, entry)
        if not entry.endswith(".toml"):
            raise Refused(f"{path}: only NAME.toml files belong here")
        name = rules.name(entry[:-5], f"{path}: {what} name")
        result[name] = data = rules.table(_toml(path), path, required, optional)
        for wanted in rules.array(data["bundles"], f"{path}: bundles", 0, rules.MAX_BUNDLES):
            rules.name(wanted, f"{path}: bundle name")
        rules.unique(data["bundles"], f"{path}: bundle")
    return result


def check_ssh_key(path, data):
    """Refused unless it is a private key that an agent can take without asking."""
    with child.memory_file(data) as (name, fd):
        status, _, _ = child.run(["ssh-keygen", "-y", "-P", "", "-f", name], fds=(fd,), timeout=10)
    if status:
        raise Refused(f"{path} is not an SSH private key without a passphrase")


def check_unlocking_key(path, data, recipient):
    """Refused unless `recipient` is this age key's public half."""
    bundle.check_identity(data)
    if agecrypt.public_half(data) != recipient:
        raise Refused(f"{path} does not belong to the recipient that its item has")


def places(folder, items, encrypted):
    """{payload name: {"readable": path, "encrypted": path}} of a bundle's folder,
    each with one of them or both. `items` is its list of item tables."""
    sources = {i["source"] for i in items
               if isinstance(i, dict) and isinstance(i.get("source"), str)} \
        if isinstance(items, list) else set()
    result = {}
    for entry in _listing(folder):
        if entry in ("bundle.toml", UNFINISHED):
            continue
        hidden = encrypted and entry.endswith(ENDING) and entry not in sources
        name = rules.file_name(entry[:-len(ENDING)] if hidden else entry, f"{os.path.join(folder, entry)}: file name")
        result.setdefault(name, {})["encrypted" if hidden else "readable"] = \
            os.path.join(folder, entry)
    if encrypted:
        for name in sources & {f"{s}{ENDING}" for s in sources}:
            raise Refused(f"{folder}: {name} and {name[:-len(ENDING)]} cannot both be payloads of "
                          "an encrypted folder: give one another name")
    return result


def open_payload(path, data, key):
    """The contents of an encrypted payload."""
    try:
        return agecrypt.decrypt(data, key)
    except Refused:
        raise Refused(f"{path} cannot be opened with the source folder's key") from None


def _payload(place, key):
    """(contents, the bytes of the file that counts). Without `key` the contents of
    an encrypted one are None: a readable copy beside it could differ."""
    clear = _read(place["readable"], rules.MAX_BUNDLE) if "readable" in place else None
    if "encrypted" not in place:
        return clear, clear
    raw = _read(place["encrypted"], rules.MAX_BUNDLE)
    if key is None:
        return None, raw
    opened = open_payload(place["encrypted"], raw, key)
    if clear is not None and clear != opened:
        raise Different(f"{place['readable']} and its encrypted copy differ: delete the one that "
                        "is wrong")
    return opened, raw


def _newer(path, other):
    """Whether a file was changed after another one, or that cannot be told."""
    try:
        return os.stat(path).st_ctime_ns > os.stat(other).st_ctime_ns
    except OSError:
        return True


def _bundle(root, name, hosts, encrypted=False, key=None):
    folder = os.path.join(root, "bundles", name)
    recipients = sorted({r for h in hosts.values() for r in h["recipients"]})
    if len(recipients) > rules.MAX_RECIPIENTS:
        raise Refused(f"bundle {name} has more than {rules.MAX_RECIPIENTS} recipients")
    path = os.path.join(folder, "bundle.toml")
    text = _read(path, rules.MAX_HEADER)
    data = rules.table(tomlfile.loads(text, path), f"bundle {name}", ("item",))
    found, payloads = places(folder, data["item"], encrypted), {}
    stored = hashlib.sha256(hashlib.sha256(text).digest())
    for payload, place in found.items():
        payloads[payload], raw = _payload(place, key)
        stored.update(hashlib.sha256(payload.encode()).digest() + hashlib.sha256(raw).digest())
    packed = None
    try:
        if None not in payloads.values():
            packed = bundle.pack(data["item"], payloads)
            content = bundle.unpack(packed)
        else:
            content = bundle.check(data["item"], payloads)
    except Refused as exc:
        lost = [p for p in payloads if p.endswith(ENDING)] if not encrypted else []
        raise Refused(f"bundle {name}: {exc}" + (f" (is {KEY} missing from the source folder?)"
                                                 if lost else "")) from None
    if packed and len(packed) > MAX_PAYLOAD:
        raise Refused(f"bundle {name} is too large")
    for item in content.items:
        if not item.known:
            raise Refused(f"bundle {name}: item type {item.type} is not supported")
        if item.type == "ssh-agent" and payloads[item.source] is not None:
            check_ssh_key(os.path.join(folder, item.source), payloads[item.source])
        if item.type == "unlock-key" and payloads[item.source] is not None:
            check_unlocking_key(os.path.join(folder, item.source), payloads[item.source],
                                item.recipient)
    guessable = encrypted and any("encrypted" not in p for p in found.values())
    return PlannedBundle(name, tuple(sorted(hosts)), tuple(recipients), content, packed,
                         "" if guessable else stored.hexdigest(), any("encrypted" in p for p in found.values()),
                         tuple(p["readable"] for p in found.values() if "readable" in p),
                         any(len(p) == 2 and _newer(p["readable"], p["encrypted"])
                             for p in found.values()),
                         tuple((h, r) for h in sorted(hosts) for r in hosts[h]["recipients"]))


def check_drive(name, data):
    """One drive's table, as it is read or about to be written."""
    what = f"drive {name}"
    rules.table(data, what, ("bundles", "drive"), ("actions",))
    for wanted in rules.array(data["bundles"], f"{what}: bundles", 0, rules.MAX_BUNDLES):
        rules.name(wanted, f"{what}: bundle name")
    rules.unique(data["bundles"], f"{what}: bundle")
    rules.actions(data.get("actions", []), f"{what}: actions")
    table = rules.table(data["drive"], what, ("serial", "fs_uuid"))
    return Identity(rules.serial(table["serial"]), rules.fs_uuid(table["fs_uuid"]))


@dataclasses.dataclass
class Folder:
    """The source folder's hosts and drives, read and checked."""
    root: str           #: its path
    hosts: dict         #: tables of hosts/NAME.toml by name
    drives: dict        #: tables of drives/NAME.toml by name
    #: The opened source key, None while nobody gave the passphrase.
    key: bytes = dataclasses.field(default=None, repr=False)

    @property
    def encrypted(self):
        """Whether its payloads are, or are to be, encrypted."""
        return os.path.lexists(os.path.join(self.root, KEY))

    def identity(self, name):
        """The Identity of a listed drive."""
        return check_drive(name, self.drives[name])

    def listed(self, identity):
        """The name of a drive, or None."""
        found = [name for name in self.drives if self.identity(name) == identity]
        if len(found) > 1:
            raise Refused(f"this drive is listed more than once: {', '.join(found)}")
        return found[0] if found else None

    def bundle_names(self):
        """The names in bundles/, not checked yet."""
        return _listing(os.path.join(self.root, "bundles"))

    def places(self, name, encrypted=True):
        """(the item tables of a bundle, `places` of its folder)."""
        folder = os.path.join(self.root, "bundles", rules.name(name, "bundle name"))
        path = os.path.join(folder, "bundle.toml")
        items = rules.table(_toml(path), f"bundle {name}", ("item",))["item"]
        return items, places(folder, items, encrypted)

    def bundle(self, name):
        """One bundle, read and checked, with the computers that receive it."""
        return _bundle(self.root, name, {h: data for h, data in self.hosts.items()
                                         if name in data["bundles"]},
                       self.encrypted, self.key)

    def check_bundles(self):
        """Refused if a host or drive names a bundle that is not there."""
        existing = set(self.bundle_names())
        for what, tables in (("host", self.hosts), ("drive", self.drives)):
            for name, data in tables.items():
                missing = set(data["bundles"]) - existing
                if missing:
                    raise Refused(f"{what} {name}: there is no bundle "
                                  f"{', '.join(sorted(missing))}")

    def plan(self, name):
        """Read and check everything that sealing this drive needs."""
        bundles = []
        for wanted in self.drives[name]["bundles"]:
            planned = self.bundle(wanted)
            if not planned.hosts:
                raise Refused(f"no host receives bundle {wanted}")
            bundles.append(planned)
        conflicts = bundle.find_conflicts({b.name: b.content for b in bundles})
        if conflicts:
            names, message = conflicts[0]
            raise Refused(f"bundles {' and '.join(sorted(names))}: {message}")
        return Plan(name, self.identity(name), tuple(bundles),
                    tuple(self.drives[name].get("actions", [])))


def read(root):
    """The source folder without its bundles. Writes nothing."""
    try:
        info = os.stat(root)
    except OSError as exc:
        raise Refused(f"cannot read the source folder {root}: {exc.strerror}") from None
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
        raise Refused(f"the source folder {root} must be yours alone (chmod 700)")
    hosts = _tables(os.path.join(root, "hosts"), "host", ("recipients", "bundles"))
    for name, host in hosts.items():
        for recipient in rules.array(host["recipients"], f"host {name}: recipients", 1,
                                     rules.MAX_RECIPIENTS):
            rules.classic_recipient(recipient, f"host {name}: recipient")
    drives = _tables(os.path.join(root, "drives"), "drive", ("bundles", "drive"), ("actions",))
    for name, data in drives.items():
        check_drive(name, data)
    return Folder(root, hosts, drives)


def names(root):
    """{SERIAL:FS_UUID: name} of the drives that a source folder lists; empty if there is none
    or it cannot be read."""
    try:
        folder = read(root) if root else None
        return {str(folder.identity(name)): name for name in folder.drives} if folder else {}
    except Refused:
        return {}


def plan(root, identity, key=None):
    """Read and check everything `identity`'s seal needs. Writes nothing. With
    encrypted payloads and no `key`, the plan is `locked`."""
    folder = read(root)
    folder.key = key
    folder.check_bundles()
    name = folder.listed(identity)
    if name is None:
        raise NotListed(f"this drive is not listed in {root}/drives: serial "
                        f"{identity.serial!r}, fs_uuid {identity.fs_uuid!r}")
    return folder.plan(name)
