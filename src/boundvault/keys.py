# SPDX-License-Identifier: GPL-3.0-or-later
"""Where this computer's age identity comes from (4.1)."""
import functools
import json
import socket

from . import KeyNotAvailable, Refused, agecrypt, child, keeper, rules, signing


class NotYet(Refused):
    """Not available now, but maybe in a moment, as at login."""


class Locked(KeyNotAvailable):
    """It is there, but needs its passphrase."""


def _file(name, source, config, drive):
    """A readable key is used as it is. One with a passphrase is kept by the keeper."""
    rules.table(source, f"[source.{name}]", ("type", "path"))
    path = config.path(source["path"], f"[source.{name}] path")
    data = signing.private_file(path, "host key")
    if not agecrypt.is_encrypted(data):
        return _opener(data)
    try:
        if drive is not None:
            keeper.need(path, drive, config.passphrase_wait)
        elif keeper.condition(path) != "unlocked":
            raise KeyNotAvailable("it is locked")
    except KeyNotAvailable as exc:
        raise Locked(f"{exc}: run 'boundvault unlock'") from None
    return functools.partial(keeper.open_bundle, path)


def has_passphrase(path):
    """Whether this file of a host key is encrypted. False too if it cannot be read."""
    try:
        return agecrypt.is_encrypted(signing.private_file(path, "host key"))
    except Refused:
        return False


def _opener(identity):
    return functools.partial(agecrypt.decrypt, identity=identity)


def _secret_service(name, source, _config, _drive):
    """The desktop keyring. Never makes it ask for its password: only looks
    further when the search says the item is there and unlocked."""
    rules.table(source, f"[source.{name}]", ("type", "attributes"))
    attributes = source["attributes"]
    if not isinstance(attributes, dict) or not attributes or \
            not all(isinstance(v, str) and v and "\0" not in v for v in attributes.values()):
        raise Refused(f"[source.{name}] attributes must be a table of texts")
    pairs = [part for key, value in attributes.items()
             for part in (key, value.replace("{hostname}", socket.gethostname()))]
    status, out, _ = child.run(
        ["busctl", "--user", "--auto-start=no", "--json=short", "call", "org.freedesktop.secrets",
         "/org/freedesktop/secrets", "org.freedesktop.Secret.Service", "SearchItems", "a{ss}",
         str(len(attributes)), *pairs], timeout=10)
    if status:
        raise NotYet("the desktop keyring is not running")
    try:
        unlocked, locked = json.loads(out.decode("utf-8", "replace"))["data"]
    except (ValueError, KeyError, TypeError):
        raise Refused("the desktop keyring gave no usable answer") from None
    if not unlocked:
        raise NotYet("the desktop keyring is locked") if locked else \
            Refused("the desktop keyring does not have it")
    status, out, _ = child.run(["secret-tool", "lookup", *pairs])
    if status or not out:
        raise Refused("the desktop keyring did not give it")
    return _opener(out)


_TYPES = {"file": _file, "secretservice": _secret_service}


def condition(config):
    """How this computer's key is, in one word: `none` if no source is set, `open` if it can
    be had, `unlocked` or `locked` if it has a passphrase, else `missing`."""
    if not config.identity:
        return "none"
    try:
        return "unlocked" if host_key(config).func is keeper.open_bundle else "open"
    except Locked:
        return "locked"
    except Refused:
        return "missing"


def host_key(config, wait=None, drive=None):
    """What opens a bundle with the key from the first source that has it. `wait` sleeps a
    little and is false when a source that is not ready is not to be waited for. A passphrase
    is asked for only on behalf of `drive`, as text. The key itself stays with the keeper."""
    problems, error = [], KeyNotAvailable
    for name in config.identity:
        source = config.sources[name]
        kind = source.get("type") if isinstance(source, dict) else None
        if kind not in _TYPES:
            problems.append(f"{name}: its type is not supported, only {' and '.join(_TYPES)}")
            continue
        while True:
            try:
                return _TYPES[kind](name, source, config, drive)
            except NotYet as exc:
                if wait and wait():
                    continue
                problems.append(f"{name}: {exc}")
            except Refused as exc:
                error = Locked if isinstance(exc, Locked) else error
                problems.append(f"{name}: {exc}")
            break
    raise error(
        "this computer's key is not available"
        + (f" ({'; '.join(problems)})" if problems else ": [host] identity is not set"))
