# SPDX-License-Identifier: GPL-3.0-or-later
"""What is inside a bundle: a tar with a manifest and its payloads (5.1)."""
import dataclasses
import io
import re
import tarfile

from . import Refused, rules, tomlfile

#: The manifest format that this version reads and writes.
FORMAT = 1
#: The first member of every bundle's archive.
MANIFEST = "manifest.toml"
_TYPE = re.compile(r"[a-z][a-z0-9-]{0,30}")
_FIELDS = {"file": (("type", "source", "dest"), ("env",)),
           "env": (("type", "name", "source"), ()),
           "ssh-agent": (("type", "source"), ()),
           "unlock-key": (("type", "name", "source", "recipient"), ())}
_IDENTITY = re.compile(rb"AGE-SECRET-KEY-1[0-9A-Z]+")


@dataclasses.dataclass(frozen=True)
class Item:
    """One thing to publish. `known` is false for a type of a newer version."""
    type: str               #: file, env, ssh-agent or unlock-key
    source: str = ""        #: the payload's name
    dest: str = ""          #: where a file goes, below the runtime folder
    variable: str = ""      #: the variable that is set, if any
    known: bool = True      #: whether this version can publish it
    name: str = ""          #: an unlocking key's name
    recipient: str = ""     #: its public half

    def describe(self):
        """One line for people. Names only, never contents."""
        if self.type == "file":
            return f"file {self.dest}" + (f" (variable {self.variable})" if self.variable else "")
        if self.type == "env":
            return f"variable {self.variable}"
        if self.type == "ssh-agent":
            return f"SSH key {self.source}"
        if self.type == "unlock-key":
            return f"unlocking key {self.name}"
        return f"{self.type} (not known to this version, would be skipped)"


@dataclasses.dataclass(frozen=True)
class Bundle:
    """The opened contents of a bundle."""
    items: tuple        #: every Item, in the manifest's order
    #: Payload name to bytes. These are the secrets, so they are never in a message.
    payloads: dict = dataclasses.field(repr=False)


def _item(data):
    if not isinstance(data, dict) or not isinstance(data.get("type"), str) \
            or not _TYPE.fullmatch(data["type"]):
        raise Refused("an item has no valid type")
    kind = data["type"]
    if kind not in _FIELDS:
        return Item(kind, known=False)
    rules.table(data, f"{kind} item", *_FIELDS[kind])
    source = rules.file_name(data["source"], "source")
    if source == MANIFEST:
        raise Refused(f"{MANIFEST} is not a payload")
    if kind == "file":
        variable = rules.variable(data["env"]) if "env" in data else ""
        return Item(kind, source, rules.destination(data["dest"]), variable)
    if kind == "env":
        return Item(kind, source, variable=rules.variable(data["name"]))
    if kind == "unlock-key":
        return Item(kind, source, name=rules.name(data["name"], "name of an unlocking key"),
                    recipient=rules.classic_recipient(data["recipient"]))
    return Item(kind, source)


def check_identity(payload):
    """Refused unless it is one classic age key: for others age may run a plugin."""
    lines = [line.strip() for line in payload.splitlines()]
    keys = [line for line in lines if line and not line.startswith(b"#")]
    if len(keys) != 1 or not _IDENTITY.fullmatch(keys[0]):
        raise Refused("an unlocking key is not a classic age key")


def variable_value(payload):
    """The value of an env item: the payload less one final newline."""
    try:
        value = payload.decode("utf-8").removesuffix("\n")
    except UnicodeDecodeError:
        raise Refused("a variable's value is not UTF-8 text") from None
    if any(c in value for c in "\0\n\r"):
        raise Refused("a variable's value has a line break or NUL")
    return value


def check(items_data, payloads):
    """Item tables and payloads -> Bundle, or Refused. A payload can be None: it
    is there, but its contents are not known now."""
    items = tuple(_item(i) for i in rules.array(items_data, "item", 1, rules.MAX_MEMBERS))
    for item in items:
        if item.known and item.source not in payloads:
            raise Refused(f"the payload {item.source} is missing")
        if item.type == "env" and payloads[item.source] is not None:
            variable_value(payloads[item.source])
        if item.type == "unlock-key" and payloads[item.source] is not None:
            check_identity(payloads[item.source])
    for name in payloads:
        rules.file_name(name, "payload name")
    unused = set(payloads) - {i.source for i in items if i.known}
    if unused and all(i.known for i in items):
        raise Refused(f"no item uses {', '.join(sorted(unused))}")
    result = Bundle(items, payloads)
    conflicts = find_conflicts({"": result})
    if conflicts:
        raise Refused(conflicts[0][1])
    return result


def find_conflicts(bundles):
    """[(names of the bundles, message)] where two items want the same place or name.

    A file also conflicts with a file inside a folder of the same path."""
    result, places, variables, keys = [], [], {}, {}
    for name, bundle in bundles.items():
        for item in bundle.items:
            if item.dest:
                for other, dest in places:
                    if f"{item.dest}/".startswith(f"{dest}/") or \
                            f"{dest}/".startswith(f"{item.dest}/"):
                        result.append(({name, other}, f"two items publish {item.dest}"))
                places.append((name, item.dest))
            if item.variable:
                if item.variable in variables:
                    result.append(({name, variables[item.variable]},
                                   f"two items set the variable {item.variable}"))
                variables.setdefault(item.variable, name)
            if item.name:
                if item.name in keys:
                    result.append(({name, keys[item.name]},
                                   f"two items are the unlocking key {item.name}"))
                keys.setdefault(item.name, name)
    return result


def pack(items_data, payloads):
    """The bundle's archive, checked first, before age encrypts it."""
    check(items_data, payloads)
    manifest = tomlfile.dumps({"format": FORMAT, "item": items_data}).encode()
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w", format=tarfile.USTAR_FORMAT) as tar:
        for name, data in [(MANIFEST, manifest), *sorted(payloads.items())]:
            info = tarfile.TarInfo(name)
            info.size, info.mode = len(data), 0o600
            tar.addfile(info, io.BytesIO(data))
    return out.getvalue()


def unpack(data):
    """Decrypted bytes -> Bundle. Everything stays in memory."""
    members, total = {}, 0
    try:
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as tar:
            for info in tar:
                if info.type not in (tarfile.REGTYPE, tarfile.AREGTYPE) or info.pax_headers:
                    raise Refused("the bundle holds something other than plain files")
                rules.file_name(info.name, "payload name")
                total += info.size
                if info.name in members or len(members) > rules.MAX_MEMBERS or total > len(data):
                    raise Refused("the bundle's archive is malformed")
                members[info.name] = tar.extractfile(info).read()
    except (tarfile.TarError, EOFError, ValueError, OSError):
        raise Refused("the bundle's archive is malformed") from None
    if next(iter(members), None) != MANIFEST:
        raise Refused("the bundle does not start with its manifest")
    manifest = tomlfile.loads(members.pop(MANIFEST), "the manifest")
    if type(manifest.get("format")) is not int or manifest["format"] != FORMAT:
        raise Refused("the manifest has a format this version does not know")
    rules.table(manifest, "manifest", ("format", "item"))
    return check(manifest["item"], members)
