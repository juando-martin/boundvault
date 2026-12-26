# SPDX-License-Identifier: GPL-3.0-or-later
"""Keys in the user's SSH agent (5)."""
import os
import socket
import struct

from . import Refused, child, desktop


def _boot():
    with open("/proc/sys/kernel/random/boot_id", encoding="ascii") as file:
        return file.read().strip()


def _identify(path):
    """What tells this agent from a later one at the same path, or None."""
    try:
        with socket.socket(socket.AF_UNIX) as connection:
            connection.settimeout(5)
            connection.connect(path)
            pid = struct.unpack("3i", connection.getsockopt(
                socket.SOL_SOCKET, socket.SO_PEERCRED, 12))[0]
        return {"socket": path, "inode": os.stat(path).st_ino, "pid": pid,
                "started": child.start_time(pid), "boot": _boot()}
    except OSError:
        return None


def current():
    """The SSH agent that the desktop uses now, as recorded with each key. Refused if there
    is none."""
    path = desktop.manager_environment().get("SSH_AUTH_SOCK")
    agent = _identify(path) if path else None
    if not agent:
        raise Refused("there is no SSH agent")
    return agent


def exists(agent):
    """Whether the agent recorded earlier still runs. False means its keys are
    gone with it; if it runs but cannot be reached, that is an error, since the
    key is still in it."""
    if agent["boot"] != _boot() or child.start_time(agent["pid"]) != agent["started"]:
        return False
    if _identify(agent["socket"]) != agent:
        raise Refused("its SSH agent cannot be reached")
    return True


def _add(agent, *arguments, data=b""):
    return child.run(["ssh-add", *arguments], data=data, timeout=5,
                     env={"SSH_AUTH_SOCK": agent["socket"]})


def has(agent, public):
    """Whether the agent holds this public key."""
    status, out, _ = _add(agent, "-L")
    if status not in (0, 1):
        raise Refused("the SSH agent does not answer")
    return status == 0 and any(line.split()[1:2] == [public.split()[1]]
                               for line in out.decode("utf-8", "replace").splitlines())


def public_key(private):
    """The public half of a private key, as "type base64". Refused if it has a passphrase."""
    with child.memory_file(private) as (path, fd):
        status, out, _ = child.run(["ssh-keygen", "-y", "-P", "", "-f", path], fds=(fd,),
                                   timeout=10)
    fields = out.decode("utf-8", "replace").split()
    if status or len(fields) < 2:
        raise Refused("not an SSH private key without a passphrase")
    return " ".join(fields[:2])


def add(agent, private):
    """Give the agent a private key, through a pipe."""
    if _add(agent, "-q", "-", data=private)[0]:
        raise Refused("the SSH agent did not take the key")


def remove(agent, public):
    """Done when the key is no longer there, whatever ssh-add says."""
    _add(agent, "-q", "-d", "-", data=f"{public}\n".encode())
    if has(agent, public):
        raise Refused("the SSH agent did not remove the key")
