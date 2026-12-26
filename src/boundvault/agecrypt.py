# SPDX-License-Identifier: GPL-3.0-or-later
"""Encryption with the age program. Secrets go through pipes and memory files."""
from . import NoPassphrase, Refused, child, rules

#: The largest file with a passphrase. It goes into a pipe at once, while age waits for that.
MAX_WITH_PASSPHRASE = 4096
_BEGINNINGS = b"age-encryption.org/", b"-----BEGIN AGE ENCRYPTED FILE-----"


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


def is_encrypted(data):
    """Whether this is an age file, and not a readable identity."""
    return data.startswith(_BEGINNINGS)


def encrypt_with_passphrase(plain, passphrase):
    """`plain` as an age file that this passphrase opens, which is tried."""
    status, data, _ = child.run_answering(["age", "--encrypt", "--passphrase"], plain, passphrase)
    if status or not data or len(data) > MAX_WITH_PASSPHRASE:
        raise Refused("age could not encrypt the key")
    status, again, _ = child.run_answering(["age", "--decrypt"], data, passphrase)
    if status or again != plain:
        raise Refused("the new encrypted key does not open again: nothing was changed")
    return data


def decrypt_with_passphrase(data, passphrase, what):
    """`what` is for errors: the file's path, and what has the passphrase."""
    path, thing = what
    status, plain, err = child.run_answering(["age", "--decrypt"], data, passphrase)
    if status:
        if b"incorrect passphrase" in err:
            raise NoPassphrase(f"the passphrase of {thing} is wrong")
        raise Refused(f"{path} cannot be opened: it is damaged")
    return plain


def public_half(identity):
    """The recipient of an age identity."""
    status, out, _ = child.run(["age-keygen", "-y"], data=identity)
    if status or not out.strip():           # age 1.0 is content with a file without a key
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
