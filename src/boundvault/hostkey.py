# SPDX-License-Identifier: GPL-3.0-or-later
"""Giving the file of this computer's key a passphrase, or another one.

An interruption at any moment leaves a `host.key` that opens."""
import contextlib
import os

from . import Different, Refused, agecrypt, encrypting, files, signing

#: What the readable key is called once there is an encrypted one.
READABLE = ".readable"


def _path(settings):
    """The file of the first key source that is a file."""
    paths = settings.key_files()
    if not paths:
        raise Refused("[host] identity names no source of type \"file\"")
    if os.path.islink(paths[0]):
        raise Refused(f"{paths[0]} is a link: name the file itself in config.toml")
    return paths[0]


def _open(path, purpose, terminal):
    """The key of an encrypted file, whose passphrase is asked for."""
    passphrase = signing.ask(f"boundvault: passphrase of the host key {path}, {purpose}:",
                             terminal)
    return agecrypt.decrypt_with_passphrase(signing.private_file(path, "host key"), passphrase,
                                            (path, "the host key"))


def _copies(path, identity):
    """The readable copy and what an interruption left of one, as far as they are there.
    Different if one of them has another key, which may be the only copy of that."""
    found = []
    for one, whole in ((path + READABLE, True), (f"{path}{READABLE}.new", False)):
        if os.path.lexists(one):
            data = files.read_regular(one, agecrypt.MAX_WITH_PASSPHRASE, follow=False)
            if data != identity and (whole or not identity.startswith(data)):
                raise Different(f"{one} has another key than {path}: move it away first. Nothing "
                                "was changed")
            found.append(one)
    return found


def encrypt(settings, terminal=True):
    """Encrypt the key, or change its passphrase. Returns {"file", "changed" (it had a
    passphrase before), "readable" (the readable copy that is still there, or "")}."""
    path = _path(settings)
    with files.exclusive(settings.state, "hostkey.lock"):
        data = signing.private_file(path, "host key")
        had_one = agecrypt.is_encrypted(data)
        identity = _open(path, "to change it", terminal) if had_one else data
        if len(identity) > agecrypt.MAX_WITH_PASSPHRASE // 2:
            raise Refused(f"{path} is too large for a key")
        agecrypt.public_half(identity)          # that it is a key
        readable = path + READABLE in _copies(path, identity)
        new = agecrypt.encrypt_with_passphrase(
            identity, encrypting.ask_new(f"the host key {path}", terminal))
        if signing.private_file(path, "host key") != data:
            raise Different(f"{path} was changed just now: nothing was written")
        if not had_one:                         # first, and on the disk: nothing can be lost
            files.store(path + READABLE, identity, f"{path}{READABLE}.new")
            readable = True
        files.store(path, new, f"{path}.new")
    return {"file": path, "changed": had_one, "readable": path + READABLE if readable else ""}


def delete_readable(settings, terminal=True):
    """Delete the readable copy, once the encrypted key was opened and is the same. Returns
    {"file", "deleted"}, a list of paths."""
    path, deleted = _path(settings), []
    with files.exclusive(settings.state, "hostkey.lock"):
        if not agecrypt.is_encrypted(signing.private_file(path, "host key")):
            raise Refused(f"{path} has no passphrase yet: run 'boundvault host-key encrypt' first")
        found = [p for p in (path + READABLE, f"{path}{READABLE}.new") if os.path.lexists(p)]
        if found:
            found = _copies(path, _open(path, "to delete the readable copy", terminal))
        for one in found:
            os.unlink(one)
            deleted.append(one)
        with contextlib.suppress(OSError):
            folder = os.open(os.path.dirname(path), os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
            try:
                os.fsync(folder)
            finally:
                os.close(folder)
    return {"file": path, "deleted": deleted}
