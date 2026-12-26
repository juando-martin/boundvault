# SPDX-License-Identifier: GPL-3.0-or-later
"""Reading TOML, and writing the few shapes boundvault needs."""
import datetime

try:
    import tomllib
except ModuleNotFoundError:                 # Python 3.10
    import tomli as tomllib

from . import Refused


def loads(data, what):
    """Parse bytes. Errors name the place but never quote the text."""
    try:
        return tomllib.loads(data.decode("utf-8"))
    except UnicodeDecodeError:
        raise Refused(f"{what} is not UTF-8 text") from None
    except (ValueError, RecursionError) as exc:     # also a number that is too long
        where = str(exc).rpartition("(at ")[2].rstrip(")") if "(at " in str(exc) else ""
        raise Refused(f"{what} is not valid TOML" + (f" (at {where})" if where else "")) from None


def _value(value):
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, datetime.datetime):
        return value.astimezone(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    if isinstance(value, str):
        out = "".join(f"\\u{ord(c):04x}" if ord(c) < 32 or ord(c) == 127
                      else "\\" + c if c in '"\\' else c for c in value)
        return f'"{out}"'
    if isinstance(value, list):
        return "[" + ", ".join(_value(v) for v in value) + "]"
    raise TypeError(type(value).__name__)


def dumps(data):
    """Plain values first, then tables, then arrays of tables."""
    def tabular(v):
        return isinstance(v, dict) or (isinstance(v, list) and v and isinstance(v[0], dict))
    lines = [f"{k} = {_value(v)}" for k, v in data.items() if not tabular(v)]
    for key, value in data.items():
        if tabular(value):
            many = isinstance(value, list)
            for entry in value if many else [value]:
                lines += ["", f"[[{key}]]" if many else f"[{key}]"]
                lines += [f"{k} = {_value(v)}" for k, v in entry.items()]
    return "\n".join(lines) + "\n"
