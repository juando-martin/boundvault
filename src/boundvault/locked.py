# SPDX-License-Identifier: GPL-3.0-or-later
"""Files that stay encrypted on this computer until a drive brings their key (15):
one registration for each in locked.d. A drive only ever brings a key with a name."""
import contextlib
import dataclasses
import hashlib
import hmac
import os

from . import (Different, Exists, KeyNotOnDrive, NotRegistered, NotWritten, Refused, Unusable,
               agecrypt, files, rules, signing, tomlfile)

#: The largest encrypted file.
MAX_FILE = 1024 * 1024
#: The largest contents. age adds a little.
MAX_CONTENT = MAX_FILE - 64 * 1024
#: How a file of age begins, also as text.
_ENCRYPTED = b"age-encryption.org/", b"-----BEGIN AGE ENCRYPTED FILE-----"


@dataclasses.dataclass(frozen=True)
class Registration:
    """One registered file, or what is wrong with its registration."""
    name: str               #: how this computer calls it
    key: str = ""           #: the unlocking key's name, empty if that is not known
    recipient: str = ""     #: that key's public half, to encrypt with
    file: str = ""          #: the encrypted file, as it was given
    dest: str = ""          #: where it appears, below the runtime folder
    problem: str = ""       #: why it cannot be used, empty if it can

    @property
    def path(self):
        """The encrypted file, absolute."""
        return os.path.expanduser(self.file)

    def table(self):
        """As it is written to its file, and shown."""
        return {k: getattr(self, k) for k in ("key", "recipient", "file", "dest")}


@dataclasses.dataclass
class Unlocked:
    """A registered file whose key the drive brought."""
    name: str               #: of the registration
    dest: str               #: where it is to appear
    stamp: str = ""         #: which encrypted file was read, empty if none could be
    data: bytes = dataclasses.field(default=b"", repr=False)    #: the contents
    problem: str = ""       #: why it cannot be used, empty if it can

    def describe(self):
        """For JSON. Never contents."""
        return {"name": self.name, "dest": self.dest, "problem": self.problem,
                "state": "unusable" if self.problem else "ok"}


def overlap(dest, other):
    """Whether two destinations are the same, or one is inside the other."""
    return f"{dest}/".startswith(f"{other}/") or f"{other}/".startswith(f"{dest}/")


def parse(name, data):
    """A checked Registration from the table of its file or from JSON."""
    what = f"locked file {rules.name(name, 'name of a locked file')}"
    rules.table(data, what, ("key", "recipient", "file", "dest"))
    rules.name(data["key"], f"{what}: key")
    rules.classic_recipient(data["recipient"], f"{what}: recipient")
    if not isinstance(data["file"], str) or "\0" in data["file"] \
            or not os.path.isabs(os.path.expanduser(data["file"])):
        raise Refused(f"{what}: file must be an absolute path or start with ~/")
    if data["file"].endswith((".new", ".previous")):
        raise Refused(f"{what}: the name of file must not end in .new or .previous, which "
                      "boundvault uses itself")
    rules.destination(data["dest"])
    return Registration(name, **data)


def load(folder):
    """{name: Registration}. A file that is wrong spoils only itself; two that want
    the same place are both refused."""
    result = {}
    try:
        entries = sorted(os.listdir(folder))
    except FileNotFoundError:
        return result
    except OSError as exc:
        raise Refused(f"cannot read {folder}: {exc.strerror}") from None
    for entry in entries:
        name, ending = os.path.splitext(entry)
        if ending != ".toml":
            continue
        path = os.path.join(folder, entry)
        try:
            result[name] = parse(name, tomlfile.loads(
                signing.private_file(path, path, others_may_read=True), path))
        except Refused as exc:
            result[name] = Registration(name, problem=str(exc))
    good = [r for r in result.values() if not r.problem]
    for one in good:
        others = [r.name for r in good if r is not one and overlap(r.dest, one.dest)]
        if others:
            result[one.name] = dataclasses.replace(
                one, problem=f"{', '.join(others)} is registered for the same place, {one.dest}")
    return result


def read(registration):
    """The encrypted file, as bytes."""
    return signing.private_file(registration.path, "locked file", others_may_read=True)


def _stamp(raw):
    return hashlib.sha256(raw).hexdigest()


def stamp(registration):
    """Tells one encrypted file from another; empty if it cannot be read."""
    try:
        return _stamp(read(registration)) if not registration.problem else ""
    except Refused:
        return ""


def brought(contents):
    """{name: identity} of the unlocking keys in the opened bundles."""
    return {item.name: content.payloads[item.source] for content in contents.values()
            for item in content.items if item.type == "unlock-key"}


def unlock(registered, contents):
    """Open every registered file whose key is in `contents`, the opened bundles by
    name. One that fails has a `problem` and does not stop the others."""
    keys, result = brought(contents), []
    taken = [item.dest for content in contents.values() for item in content.items if item.dest]
    for one in registered.values() if keys else ():
        if one.key and one.key not in keys:
            continue                        # normal: another drive brings it
        found = Unlocked(one.name, one.dest, problem=one.problem)
        result.append(found)
        if one.problem:
            continue
        try:
            raw = read(one)
            found.stamp = _stamp(raw)
            if any(overlap(one.dest, dest) for dest in taken):
                raise Refused(f"a bundle of the drive publishes {one.dest} itself")
            try:
                found.data = agecrypt.decrypt(raw, keys[one.key])
            except Refused:
                raise Refused(f"{one.path} cannot be opened with the drive's key {one.key}: it is "
                              "damaged or was encrypted to another key") from None
        except Refused as exc:
            found.problem = str(exc)
    return result


def add(folder, name, data, replace=False):
    """Register a file. False if it is registered so already. A different one under
    this name needs `replace`."""
    new, known = parse(name, data), load(folder)
    old = known.pop(name, None)
    if old and old.table() == new.table():
        return False
    if old and not replace:
        raise Exists(f"locked file {name} is registered already, and differently: use --replace")
    for other in known.values():
        if other.dest and overlap(other.dest, new.dest):
            raise Refused(f"locked file {other.name} is registered for the same place, "
                          f"{other.dest}")
    os.makedirs(folder, mode=0o700, exist_ok=True)
    files.replace(os.path.join(folder, f"{name}.toml"), tomlfile.dumps(new.table()).encode())
    return True


def remove(folder, name):
    """Forget a registration; the encrypted file stays. False if there was none."""
    with contextlib.suppress(FileNotFoundError):
        os.unlink(os.path.join(folder, f"{rules.name(name, 'name of a locked file')}.toml"))
        return True
    return False


def previous(path):
    """Where the encrypted file is kept that was replaced."""
    return f"{os.path.realpath(path)}.previous"


def find(registered, name):
    """The registration `name`, if it can be used."""
    one = registered.get(rules.name(name, "name of a locked file"))
    if one is None:
        raise NotRegistered(f"no locked file {name} is registered")
    if one.problem:
        raise Unusable(f"locked file {name}: {one.problem}")
    return one


def write(one, state, data, replace=False):
    """Encrypt `data` as the file of a registration, with the public half alone.
    True if there was one, which is then kept as FILE.previous."""
    if not data:
        raise Refused("there is no content: nothing was written")
    if len(data) > MAX_CONTENT:
        raise Refused("the content is too large")
    encrypted, path = agecrypt.encrypt(data, [one.recipient]), os.path.realpath(one.path)
    kept = previous(path)
    os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
    with files.exclusive(state, "locked.lock"):
        present = os.path.lexists(path)
        if present and not replace:
            raise Exists(f"{path} is there already: use --replace to replace it")
        if present:
            old = read(one)
            if not old.startswith(_ENCRYPTED):      # maybe the very file to encrypt
                raise Refused(f"{path} is not encrypted, and would stay readable as {kept}: move "
                              "it to another place first")
            if not os.path.lexists(kept):
                files.store(kept, old, f"{kept}.new")
            elif signing.private_file(kept, "file", others_may_read=True) != old:
                raise Exists(f"{kept} is still there from an earlier change, and may be the only "
                             "key to something. Delete it when it is not needed any more")
        files.store(path, encrypted, f"{path}.new")
    return present


def check(one, contents, expected=None):
    """Whether the drive's key opens the file of a registration, and whether that is
    `expected`. Returns nothing; every other answer is an exception."""
    keys = brought(contents)
    if one.key not in keys:
        raise KeyNotOnDrive(f"the drive brings no unlocking key {one.key} for this computer. It "
                            f"brings: {', '.join(sorted(keys)) or 'none'}")
    if agecrypt.public_half(keys[one.key]) != one.recipient:
        raise Unusable(f"locked file {one.name}: its recipient is not the public half of the "
                       f"drive's key {one.key}")
    [found] = unlock({one.name: one}, contents)
    if found.problem:
        raise Unusable(f"locked file {one.name}: {found.problem}")
    if expected is not None and not hmac.compare_digest(found.data, expected):
        raise Different(f"{one.path} opens, but has other contents")


def written(one):
    """Refused unless the encrypted file is there."""
    if not os.path.exists(one.path):
        raise NotWritten(f"there is no {one.path} yet")


def describe(registration):
    """For `locked list --json`."""
    base, path = os.environ.get("XDG_RUNTIME_DIR", ""), registration.path
    return {"name": registration.name, **registration.table(),
            "file": path,
            "path": os.path.join(base, "boundvault", registration.dest)
            if base and registration.dest else "",
            "exists": bool(path) and os.path.exists(path),
            "previous": bool(path) and os.path.lexists(previous(path)),
            "problem": registration.problem}
