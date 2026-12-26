# SPDX-License-Identifier: GPL-3.0-or-later
"""Services of the user manager that are made with systemd-run."""
import os
import sys

#: Where a service must look too, whatever the user manager has.
_PASSED = {"XDG_CONFIG_HOME": "~/.config", "XDG_STATE_HOME": "~/.local/state"}


def own_command():
    """This very installation, whatever PATH or the current folder hold."""
    return [sys.executable, "-I", os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                               "__main__.py")]


def dollars(argv):
    """systemd expands variables in a service's command, but not `$$`."""
    return [part.replace("$", "$$") for part in argv]


def exec_line(argv):
    """`argv` as the text of a property such as ExecStopPost=."""
    return " ".join('"' + part.replace("\\", "\\\\").replace('"', '\\"') + '"'
                    for part in dollars(argv))


def run(unit, description, properties, argv, *options):
    """systemd-run's arguments for a service that runs boundvault with `argv`."""
    return ["systemd-run", "--user", "--quiet", "--collect", *options,
            f"--unit={unit}", f"--description={description}",
            *(f"--property={p}" for p in properties),
            *(f"--setenv={name}={os.environ.get(name) or os.path.expanduser(default)}"
              for name, default in _PASSED.items()),
            "--", *dollars([*own_command(), *argv])]
