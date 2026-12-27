# SPDX-License-Identifier: GPL-3.0-or-later
"""Names and limits shared by sealing and opening (DESIGN.md 3.1, 5.1)."""
import re

from . import Refused

#: The largest header, in bytes. Source files and JSON input have the same limit.
MAX_HEADER = 64 * 1024
#: Bundles on one drive.
MAX_BUNDLES = 16
#: The largest encrypted bundle, in bytes.
MAX_BUNDLE = 4 * 1024 * 1024
#: Items, and payloads, in one bundle.
MAX_MEMBERS = 64
#: Age keys that one bundle is encrypted to.
MAX_RECIPIENTS = 64
#: Actions that one drive names.
MAX_ACTIONS = 16
#: The highest sequence number.
MAX_SEQUENCE = 2 ** 53
#: Levels of a destination, the file included.
MAX_DEPTH = 4

_NAME = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,30}[a-z0-9])?")
_FILE = re.compile(r"[A-Za-z0-9_][A-Za-z0-9._-]{0,99}")
_VARIABLE = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,99}")
_SHA256 = re.compile(r"[0-9a-f]{64}")
_UUID = re.compile(r"[A-Za-z0-9-]{1,64}")
_RECIPIENT = re.compile(r"age1[a-z0-9]{1,2200}")
_CLASSIC = re.compile(r"age1[02-9ac-hj-np-z]{58}")
#: The only kind of bundle file name on a drive.
BUNDLE_FILE = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,30}[a-z0-9])?-[0-9a-f]{8}\.age")

#: Names boundvault uses itself in the runtime folder.
RESERVED = frozenset({"env", "journal", "state", "locks"})


def _match(pattern, value, what):
    """`value`, if it is one. It is never quoted: it may be a secret in the wrong place."""
    if not isinstance(value, str) or not pattern.fullmatch(value):
        raise Refused(f"{what} is not valid")
    return value


def name(value, what="name"):
    """A bundle, host or drive name."""
    return _match(_NAME, value, what)


def file_name(value, what="file name"):
    """The name of a payload, or one level of a destination."""
    return _match(_FILE, value, what)


def variable(value, what="variable name"):
    """The name of an environment variable."""
    return _match(_VARIABLE, value, what)


def sha256(value, what="sha256"):
    """A hash in lowercase hexadecimal."""
    return _match(_SHA256, value, what)


def recipient(value, what="recipient"):
    """An age recipient of any kind. What is not one is never quoted: a secret key may have
    been pasted there."""
    if isinstance(value, str) and "AGE-SECRET-KEY-" in value.upper():
        raise Refused(f"{what} is a secret key. The public key, age1..., belongs there "
                      "('age-keygen -y FILE' shows it)")
    if not isinstance(value, str) or not _RECIPIENT.fullmatch(value):
        raise Refused(f"{what} is not valid: it must be a public key, age1...")
    return value


def classic_recipient(value, what="recipient"):
    """A classic X25519 recipient, the only kind sealed to so far (4.1)."""
    recipient(value, what)
    if not _CLASSIC.fullmatch(value):
        raise Refused(f"{what} is not a classic age key (create it with "
                      f"'age-keygen', or 'age-keygen -pq=false' since age 1.4): {value[:20]}...")
    return value


def integer(value, low, high, what):
    """A whole number within the limits, which are included."""
    if type(value) is not int or not low <= value <= high:   # a bool is no number here
        raise Refused(f"{what} must be a number from {low} to {high}")
    return value


def fs_uuid(value):
    """A file system's UUID, in the short form of FAT too."""
    return _match(_UUID, value, "file system UUID")


def serial(value):
    """A drive's serial number, which may be empty."""
    if not isinstance(value, str) or len(value) > 128 or not value.isprintable():
        raise Refused("drive serial is not valid")
    return value


def is_stand_in(value):
    """Whether udev made this serial up (VENDOR_MODEL-0:0) for a drive without."""
    return bool(re.fullmatch(r".+-[0-9]+:[0-9]+", value))


def destination(value):
    """A relative path below the runtime folder."""
    parts = value.split("/") if isinstance(value, str) else []
    if not 1 <= len(parts) <= MAX_DEPTH:
        raise Refused(f"destination must have 1 to {MAX_DEPTH} levels")
    for part in parts:
        file_name(part, "destination")
    if parts[0] in RESERVED:
        raise Refused(f"destination {parts[0]!r} is reserved")
    return value


def table(value, what, required, optional=()):
    """A TOML table with exactly these keys."""
    if not isinstance(value, dict):
        raise Refused(f"{what} must be a table")
    missing = set(required) - set(value)
    unknown = set(value) - set(required) - set(optional)
    if missing:
        raise Refused(f"{what}: missing {', '.join(sorted(missing))}")
    if unknown:
        # Quoted only if it looks like a mistyped name, and not like a secret in the wrong place.
        names = [repr(k) for k in sorted(unknown) if re.fullmatch(r"[a-z_-]{1,20}", k)]
        raise Refused(f"{what}: unknown {', '.join(names) or 'entry'}; it can have "
                      f"{', '.join(sorted({*required, *optional}))}")
    return value


def array(value, what, low, high):
    """A list of `low` to `high` entries."""
    if not isinstance(value, list) or not low <= len(value) <= high:
        raise Refused(f"{what} must be a list of {low} to {high} entries")
    return value


def unique(values, what):
    """The same values, if none is there twice."""
    if len(set(values)) != len(values):
        raise Refused(f"{what} repeated")
    return values


def actions(value, what):
    """The names of actions that a drive asks for."""
    return tuple(unique([name(v, f"{what}: name") for v in array(value, what, 0, MAX_ACTIONS)],
                        f"{what}: name"))
