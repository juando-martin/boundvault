# SPDX-License-Identifier: GPL-3.0-or-later
"""Where this computer's age identity comes from (4.1)."""
import json
import socket

from . import Refused, child, rules, signing


class NotYet(Refused):
    """Not available now, but maybe in a moment, as at login."""


def _file(name, source, path):
    rules.table(source, f"[source.{name}]", ("type", "path"))
    return signing.private_file(path(source["path"], f"[source.{name}] path"), "host key")


def _secret_service(name, source, _path):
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
        unlocked, locked = json.loads(out)["data"]
    except (ValueError, KeyError, TypeError):
        raise Refused("the desktop keyring gave no usable answer") from None
    if not unlocked:
        raise NotYet("the desktop keyring is locked") if locked else \
            Refused("the desktop keyring does not have it")
    status, out, _ = child.run(["secret-tool", "lookup", *pairs])
    if status or not out:
        raise Refused("the desktop keyring did not give it")
    return out


_TYPES = {"file": _file, "secretservice": _secret_service}


def condition(config):
    """How this computer's key is, in one word: `none` if no source is set, `open` if it can
    be had, else `missing`."""
    if not config.identity:
        return "none"
    try:
        host_key(config)
        return "open"
    except Refused:
        return "missing"


def host_key(config, wait=None):
    """The identity from the first source that has it. `wait` sleeps a little
    and is false when a source that is not ready is not to be waited for."""
    problems = []
    for name in config.identity:
        source = config.sources[name]
        kind = source.get("type") if isinstance(source, dict) else None
        if kind not in _TYPES:
            problems.append(f"{name}: type {kind!r} is not supported yet")
            continue
        while True:
            try:
                return _TYPES[kind](name, source, config.path)
            except NotYet as exc:
                if wait and wait():
                    continue
                problems.append(f"{name}: {exc}")
            except Refused as exc:
                problems.append(f"{name}: {exc}")
            break
    raise Refused("this computer's key is not available"
                  + (f" ({'; '.join(problems)})" if problems else ": [host] identity is not set"))
