# SPDX-License-Identifier: GPL-3.0-or-later
"""Encryption with the age program. Secrets go through pipes and memory files."""
from . import Refused, child, rules


def encrypt(plain, recipients):
    """`plain` as an age file that each of the recipients can open. Only classic keys are
    accepted (4.1)."""
    argv = ["age", "--encrypt"]
    for recipient in recipients:
        argv += ["--recipient", rules.classic_recipient(recipient)]
    status, out, err = child.run(argv, data=plain)
    if status or not out:
        reason = err.decode("utf-8", "replace").strip().splitlines()[:1]
        raise Refused("age could not encrypt" + (f": {reason[0][:200]}" if reason else ""))
    return out


def public_half(identity):
    """The recipient of an age identity."""
    status, out, _ = child.run(["age-keygen", "-y"], data=identity)
    if status:
        raise Refused("age-keygen cannot read an age key")
    return out.decode("ascii", "replace").strip()


def decrypt(data, identity):
    """`identity` is the text of an age identity file. age's own message is
    not passed on, since it could speak about the identity."""
    with child.memory_file(identity) as (path, fd):
        status, out, _ = child.run(["age", "--decrypt", "--identity", path], data=data, fds=(fd,))
    if status:
        raise Refused("cannot be decrypted with this computer's key")
    return out
