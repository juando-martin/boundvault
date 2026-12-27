# SPDX-License-Identifier: GPL-3.0-or-later
"""Keys in the user's SSH agent (5)."""
import os
import socket
import struct

from . import Refused, child, desktop


class Declined(Refused):
    """The agent answered that it does not take a key."""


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
    """Give the agent a private key, through a pipe. Declined if it says no; with any other
    failure, such as no answer in time, it may have the key."""
    status, _, error = _add(agent, "-q", "-", data=private)
    if status:
        raise (Declined if b"agent refused operation" in error else Refused)(
            "the SSH agent did not take the key")


def remove(agent, public):
    """Done when the key is no longer there. Refused if that cannot be told: a locked agent shows
    no keys and removes none, but has them all again once it is unlocked."""
    status, _, _ = _add(agent, "-q", "-d", "-", data=f"{public}\n".encode())
    if has(agent, public):
        raise Refused("the SSH agent did not remove the key")
    if status and _add(agent, "-L")[0] and not takes_keys(agent):
        raise Refused("the SSH agent is locked or takes no keys, so the key may still be in it: "
                      "unlock it (ssh-add -X) or end it, then run 'boundvault cleanup'")


# The first test key of RFC 8032, 7.1. Everybody knows it, so it opens nothing.
_SEED = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
_PUBLIC = bytes.fromhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
_REMOVE, _ADD_CONSTRAINED, _SUCCESS, _LIFETIME = 18, 25, 6, 1


def takes_keys(agent):
    """Whether an agent that shows no keys is really empty: only then it takes one. None if it
    does not answer. Not for a key that was just declined: gpg-agent would ask the user for a
    passphrase again, now for this one, and keep it. The key is removed at once, and goes by itself after a second if that fails."""
    path = agent["socket"]
    def text(data):
        return struct.pack(">I", len(data)) + data
    kind = text(b"ssh-ed25519")
    answer = _ask(path, bytes([_ADD_CONSTRAINED]) + kind + text(_PUBLIC) + text(_SEED + _PUBLIC)
            + text(b"boundvault: is the agent locked?") + struct.pack(">BI", _LIFETIME, 1))
    if answer != _SUCCESS:
        return None if answer is None else False
    _ask(path, bytes([_REMOVE]) + text(kind + text(_PUBLIC)))
    return True


def _ask(path, message):
    """The type of the agent's answer, None if there is none."""
    try:
        with socket.socket(socket.AF_UNIX) as connection:
            connection.settimeout(5)
            connection.connect(path)
            connection.sendall(struct.pack(">I", len(message)) + message)
            with connection.makefile("rb") as answer:
                head = answer.read(5)
                return head[4] if len(head) == 5 else None
    except OSError:
        return None
