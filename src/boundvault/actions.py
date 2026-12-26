# SPDX-License-Identifier: GPL-3.0-or-later
"""What the names of actions mean on this computer (8.1): one file for each
program in actions.d. A drive only ever names an action."""
import contextlib
import dataclasses
import os
import re

from . import Refused, files, rules, signing, tomlfile

#: What a program's arguments may name in braces.
PLACEHOLDERS = ("drive_id", "mountpoint", "runtime", "reason")


def command(value, what):
    """A program and its arguments. Placeholders are filled in when it runs."""
    run = rules.array(value, what, 1, 100)
    if not all(isinstance(part, str) and "\0" not in part for part in run) or not run[0]:
        raise Refused(f"{what} must be a list of texts")
    for name in re.findall(r"\{(\w+)\}", " ".join(run)):
        if name not in PLACEHOLDERS:
            raise Refused(f"{what}: there is no placeholder {{{name}}}")
    return (os.path.expanduser(run[0]), *run[1:])


def expand(run, values):
    """The command with its placeholders filled in from `values`. Each argument stays one
    argument, and no shell sees it."""
    return [re.sub(r"\{(\w+)\}", lambda m: values[m[1]], part) for part in run]


@dataclasses.dataclass(frozen=True)
class Action:
    """One registered action, or what is wrong with its file."""
    name: str                   #: as drives name it
    arrived: tuple = ()         #: program and arguments, empty for none
    withdrawing: tuple = ()     #: the same, before the contents are withdrawn
    timeout: int = 120          #: seconds that each of them may take
    problem: str = ""           #: why it cannot be used, empty if it can

    def table(self):
        """As it is written to its file, and shown."""
        return {k: list(v) if isinstance(v, tuple) else v
                for k, v in dataclasses.asdict(self).items() if v and k not in ("name", "problem")}


def parse(name, data):
    """A checked Action from the table of its file or from JSON. Refused if anything is
    unknown, missing or not an absolute path."""
    what = f"action {rules.name(name, 'action name')}"
    rules.table(data, what, (), ("arrived", "withdrawing", "timeout"))
    runs = {when: command(data[when], f"{what}: {when}")
            for when in ("arrived", "withdrawing") if when in data}
    if not runs:
        raise Refused(f"{what} has neither arrived nor withdrawing")
    for run in runs.values():
        if not os.path.isabs(run[0]):       # the services have a PATH of their own
            raise Refused(f"{what}: {run[0][:60]!r} must be the program's absolute path")
    return Action(name, timeout=rules.integer(data.get("timeout", 120), 1, 3600,
                                              f"{what}: timeout"), **runs)


def load(folder):
    """{name: Action}. A file that is wrong spoils only its own action."""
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
        except (Refused, FileNotFoundError) as exc:
            result[name] = Action(name, problem=str(exc) if isinstance(exc, Refused) else "gone")
    return result


def add(folder, name, data):
    """Register an action, or replace it."""
    action = parse(name, data)
    os.makedirs(folder, mode=0o700, exist_ok=True)
    files.replace(os.path.join(folder, f"{name}.toml"), tomlfile.dumps(action.table()).encode())


def remove(folder, name):
    """False if there was none."""
    with contextlib.suppress(FileNotFoundError):
        os.unlink(os.path.join(folder, f"{rules.name(name, 'action name')}.toml"))
        return True
    return False
