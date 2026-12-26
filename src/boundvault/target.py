# SPDX-License-Identifier: GPL-3.0-or-later
"""boundvault.target: one fixed name for programs to order themselves by (6.1).

Every drive's service starts before it, so a program with After= this target
is stopped by systemd before anything is withdrawn. It has to be a file: systemd
has no transient targets, and ignores the name without a word if there is none."""
import contextlib
import os

from . import Refused, child, files

#: The unit that other programs name in `After=`.
NAME = "boundvault.target"
_MARK = b"# managed by boundvault\n"
#: The whole unit file.
TEXT = _MARK + b"""[Unit]
Description=Credentials of the mounted drives (boundvault)
StopWhenUnneeded=yes
"""


def path():
    """Where the unit file is, or would be."""
    base = os.environ.get("XDG_CONFIG_HOME", "")
    return os.path.join(base if os.path.isabs(base) else os.path.expanduser("~/.config"),
                        "systemd", "user", NAME)


def _present():
    """The file's text, or None. One that is not ours is never touched."""
    try:
        text = files.read_regular(path(), 65536)
    except FileNotFoundError:
        return None
    if not text.startswith(_MARK):
        raise Refused(f"{path()} was not made by boundvault: move it away first")
    return text


def _reload():
    status, _, _ = child.run(["systemctl", "--user", "daemon-reload"], timeout=30)
    if status:
        raise Refused("systemd did not reload: run systemctl --user daemon-reload")


def change(install, dry_run=False):
    """Install or remove the file. Returns what was, or would be, done."""
    present, wanted = _present(), TEXT if install else None
    if present == wanted:
        return f"{path()} is {'up to date' if install else 'not there'}"
    if not dry_run and install:
        os.makedirs(os.path.dirname(path()), exist_ok=True)
        with contextlib.suppress(FileNotFoundError):
            os.unlink(f"{path()}.new")
        fd = os.open(f"{path()}.new", os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC, 0o644)
        with os.fdopen(fd, "wb") as file:
            file.write(wanted)
        os.replace(f"{path()}.new", path())
        _reload()
    elif not dry_run:
        os.unlink(path())
        _reload()
        # Without its file it has lost StopWhenUnneeded=, so while a drive is
        # served it would stay for good. Stopping it stops no service.
        child.run(["systemctl", "--user", "stop", NAME], timeout=30)
    text = f"{'install' if install else 'remove'} {path()}"
    if install and dry_run:
        text += "\n" + "".join(f"+{line}\n" for line in TEXT.decode().splitlines()).rstrip()
    return text


def known():
    """Whether systemd has it, so that programs are really ordered."""
    try:
        status, out, _ = child.run(["systemctl", "--user", "show", "--property=LoadState", NAME],
                                   timeout=10)
    except Refused:
        return False
    return status == 0 and out.strip() == b"LoadState=loaded"
