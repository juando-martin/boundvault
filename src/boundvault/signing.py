# SPDX-License-Identifier: GPL-3.0-or-later
"""SSH signatures over the header, and which signers are trusted (4)."""
import base64
import binascii
import contextlib
import getpass
import hashlib
import os
import re
import shlex
import shutil
import struct
import subprocess

from . import CannotSeal, NoPassphrase, OtherSigner, Refused, child, files

#: Keeps signatures made for something else from being valid here.
NAMESPACE = "boundvault"
#: The first line of a signature block.
BEGIN = b"-----BEGIN SSH SIGNATURE-----\n"
#: Its last line, which must also be the last of the header.
END = b"-----END SSH SIGNATURE-----\n"
_SIGNER = re.compile(r"[A-Za-z0-9][A-Za-z0-9@._-]{0,99}")


def split(raw):
    """Header file -> (signed text, signature block).

    ssh-keygen ignores what follows the block, so its end is checked here."""
    if raw.count(b"-----BEGIN ") != 1 or raw.count(b"-----END ") != 1:
        raise Refused("the header must have exactly one signature")
    start = raw.find(BEGIN)
    if start <= 0 or raw[start - 1:start] != b"\n" or not raw.endswith(b"\n" + END):
        raise Refused("the header's signature is not at its end")
    return raw[:start], raw[start:]


def signature_key(signature):
    """The public key inside a signature block, as in a .pub file (base64)."""
    try:
        blob = base64.b64decode(b"".join(signature[len(BEGIN):-len(END)].split(b"\n")),
                                validate=True)
        size = struct.unpack(">I", blob[10:14])[0]
        key = blob[14:14 + size]
        if blob[:6] != b"SSHSIG" or len(key) != size or not size:
            raise ValueError
    except (ValueError, struct.error, binascii.Error):
        raise Refused("the header's signature is damaged") from None
    return base64.b64encode(key).decode()


def fingerprint(raw):
    """The fingerprint of the key that a header file says it is signed with, as ssh-keygen
    shows it, or None. Nothing is verified: anyone can write any key there."""
    try:
        blob = base64.b64decode(signature_key(split(raw)[1]))
    except Refused:
        return None
    return "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")


def signer_name(key, signers):
    """The one name `signers` (allowed_signers text) gives this key."""
    names = []
    for line in signers.decode("utf-8", "replace").splitlines():
        fields = line.split()
        if fields and not fields[0].startswith("#") and key in fields[1:]:
            names += fields[0].split(",")
    if not names:
        raise OtherSigner("the drive is signed by a key this computer does not trust")
    if len(names) > 1:
        raise Refused("the signing key has more than one name in allowed_signers")
    if not _SIGNER.fullmatch(names[0]):
        raise Refused("the signing key's name in allowed_signers is not a plain name")
    return names[0]


def verify(raw, signers):
    """Check a header file against allowed_signers text; (text, signer name)."""
    text, signature = split(raw)
    signer = signer_name(signature_key(signature), signers)
    with child.memory_file(signature) as (sig, sig_fd), child.memory_file(signers) as (al, al_fd):
        status, _, _ = child.run(
            ["ssh-keygen", "-Y", "verify", "-n", NAMESPACE, "-I", signer, "-s", sig, "-f", al],
            data=text, fds=(sig_fd, al_fd), timeout=10)
    if status:
        raise Refused("the header's signature does not verify")
    return text, signer


#: Seconds that a passphrase window may stay open.
ASKING = 600


def _has_passphrase(key):
    status, _, err = child.run(["ssh-keygen", "-y", "-P", "", "-f", key], timeout=10)
    return bool(status) and b"incorrect passphrase" in err


#: The program of `[host] askpass`, for when SSH_ASKPASS is not set.
chosen_askpass = ""
#: Where ssh-keygen may look for the askpass program if there is neither.
ASKPASS = ("/usr/bin/ssh-askpass", "/usr/libexec/openssh/ssh-askpass", "/usr/lib/ssh/ssh-askpass")


def _askpass():
    """(the program that ssh-keygen can ask with, what is missing for that).
    Both are "" where it opens no window."""
    required = os.environ.get("SSH_ASKPASS_REQUIRE", "")
    if required == "never" or required != "force" and not (
            os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY")):
        return "", ""
    chosen = os.environ.get("SSH_ASKPASS") or chosen_askpass
    for name in (chosen,) if chosen else ASKPASS:
        if shutil.which(name):
            return name, ""
    where = "SSH_ASKPASS" if os.environ.get("SSH_ASKPASS") else "[host] askpass"
    return "", (f"{chosen} ({where})" if chosen else
                f"{ASKPASS[0]}, as SSH_ASKPASS is not set")


@contextlib.contextmanager
def _in_memory(script):
    """The descriptor of a script that can be run and is on no disk, None if this
    system runs nothing from memory."""
    with child.memory_file(script.encode()) as (path, fd):
        try:
            os.fchmod(fd, 0o700)
            # Read-only: a file open for writing cannot be run.
            fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC)
        except OSError:
            fd = None
    try:
        yield fd
    finally:
        if fd is not None:
            os.close(fd)


def _question(key, purpose):
    return f"boundvault: passphrase of the signing key {key}, {purpose}:"


@contextlib.contextmanager
def _saying(program, key, purpose):
    """(variables, fds) that make ssh-keygen's window say whose passphrase it
    wants and what for: ssh-keygen's own words name at most the key's file.

    A script that runs `program` with other words, in memory only. The wording is
    promised to other programs (integration.rst)."""
    asks = _question(key, purpose)
    script = f"""#!/bin/sh
case $1 in
"Enter passphrase"*) set -- {shlex.quote(asks)} ;;
*) set -- {shlex.quote(f"boundvault, {purpose}: ")}"$1" ;;
esac
SSH_ASKPASS={shlex.quote(program)}
exec {shlex.quote(program)} "$1"
"""
    with _in_memory(script) as fd:
        yield ({"SSH_ASKPASS": f"/proc/self/fd/{fd}"}, (fd,)) if fd is not None else ({}, ())


def _has_terminal():
    try:
        os.close(os.open("/dev/tty", os.O_RDWR | os.O_NOCTTY | os.O_CLOEXEC))
        return True
    except OSError:
        return False


def no_answer(asks, status, wrote):
    """Why the program `asks` gave no passphrase, as far as it can be told: many end with 1
    for a cancel and for a failure. `wrote`: whether it wrote to standard error. Its words are
    not repeated, since nobody can promise that they have no secret."""
    see = f"run {shlex.quote(asks)} test to see what it says"
    if status not in (0, 1):
        how = f"was ended by signal {-status}" if status < 0 else f"failed with status {status}"
        return f"no passphrase was given: {asks} {how}; {see}"
    return "no passphrase was given" + (
        f". If you did not cancel, {asks} may have failed; {see}" if status and wrote else "")


def ask(words, terminal=True):
    """A passphrase from the owner: in a window if there is a program for it, else
    on the terminal, which `terminal` allows."""
    program, missing = _askpass()
    why = "no passphrase was given"
    if program:
        try:
            status, out, err = child.run([program, words], timeout=ASKING,
                                       env={"LC_ALL": os.environ.get("LC_ALL", "")})
        except Refused as exc:
            raise NoPassphrase(f"no passphrase: {exc}") from None
        answer, why = b"" if status else out.rstrip(b"\r\n"), no_answer(program, status, err)
    elif terminal and _has_terminal():
        try:
            answer = os.fsencode(getpass.getpass(f"{words} "))
        except EOFError:
            answer = b""
    else:
        raise NoPassphrase("a passphrase is needed, but " + (
            f"the program that asks for it is missing: {missing}" if missing else
            "there is no graphical session to ask for it in"))
    if not answer:
        raise NoPassphrase(why)
    return check_passphrase(answer)


def check_passphrase(answer):
    """The same, or NoPassphrase for what a terminal would take as a command, or cut off."""
    if len(answer) > 1000 or any(c < 32 or c == 127 for c in answer):
        raise NoPassphrase("a passphrase cannot have control characters or more than 1000 bytes")
    return answer


def _sign_with(argv, text, key, passphrase):
    """The signature if `passphrase` is also the signing key's, else None. Says
    nothing, and answers no other question, such as for a token's PIN. Without the
    SSH agent: one that offers the key but refuses to sign would end it all."""
    if b" sk-" in own_signers(key) or not _has_passphrase(key):
        return None
    with child.memory_file(passphrase) as (path, fd), _in_memory(
            f"#!/bin/sh\ncase $1 in\n\"Enter passphrase\"*) exec cat {path} ;;\nesac\nexit 1\n") \
            as script:
        if script is None:
            return None
        status, out, _ = child.run(argv, data=text, fds=(fd, script), env={
            "SSH_ASKPASS": f"/proc/self/fd/{script}", "SSH_ASKPASS_REQUIRE": "force",
            "SSH_AUTH_SOCK": ""})
    return out if not status and out.startswith(BEGIN) else None


def _command(key):
    return ["ssh-keygen", "-q", "-Y", "sign", "-n", NAMESPACE, "-f", key]


def may_ask(key):
    """Whether signing may need a passphrase or a token's PIN, unless an SSH agent has it."""
    return b" sk-" in own_signers(key) or _has_passphrase(key)


def passphrase_once(key, purpose, terminal=True, typed=None, asking=lambda: None):
    """What to give `sign` for several signatures, so that it is asked for once. `typed`, which
    was typed for something else, if that is the key's too, or if there is nothing to ask for:
    no passphrase, an SSH agent that signs, or a token, which must ask by itself. `asking` is
    called before the question."""
    if b" sk-" in own_signers(key) or not _has_passphrase(key) or \
            typed and _sign_with(_command(key), b"try", key, typed):
        return typed
    with _in_memory("#!/bin/sh\nexit 1\n") as refuse:
        if refuse is None:                  # nor could a passphrase be handed on
            return typed
        status, _, _ = child.run(_command(key), data=b"try", fds=(refuse,), env={
            "SSH_ASKPASS": f"/proc/self/fd/{refuse}", "SSH_ASKPASS_REQUIRE": "force"})
    if not status:
        return typed
    asking()
    answer = ask(_question(key, purpose), terminal)
    if not _sign_with(_command(key), b"try", key, answer):
        raise NoPassphrase("the passphrase of the signing key is wrong")
    return answer


def sign(text, key, terminal=True, purpose="to sign", passphrase=None):
    """The signature block for `text`. ssh-keygen asks for a passphrase itself,
    so it keeps the terminal and has no time limit. Without `terminal`, for
    programs, it can only use the SSH agent or the askpass program. `passphrase`,
    typed for something else, is tried first."""
    argv = _command(key)
    if passphrase:
        done = _sign_with(argv, text, key, passphrase)
        if done:
            return done
    program, missing = _askpass()
    failure, environment = "signing failed", dict(os.environ)
    if terminal and missing and _has_terminal():
        # Its standard input is `text`, so on a desktop ssh-keygen would only try
        # the missing program. Without a desktop it asks on the terminal.
        missing = ""
        for name in ("DISPLAY", "WAYLAND_DISPLAY", "SSH_ASKPASS_REQUIRE"):
            environment.pop(name, None)
    with _saying(program, key, purpose) if program else contextlib.nullcontext(({}, ())) \
            as (variables, fds):
        if terminal:
            try:
                done = subprocess.run(argv, input=text, stdout=subprocess.PIPE, check=False,
                                      env={**environment, **variables}, pass_fds=fds)
            except FileNotFoundError:
                raise Refused("ssh-keygen is not installed") from None
            status, out = done.returncode, done.stdout
        else:
            try:
                status, out, _ = child.run(
                    argv, data=text, timeout=ASKING, fds=fds,
                    env={"LC_ALL": os.environ.get("LC_ALL", ""), **variables})
            except Refused as exc:
                status, out, failure = 1, b"", str(exc)
    if status or not out.startswith(BEGIN):
        if _has_passphrase(key):
            why = (f"the program that asks for it is missing: {missing}" if missing else
                   "it was wrong or not given" if program or terminal else
                   "there is no graphical session to ask for it in")
            raise NoPassphrase(f"signing failed: the signing key needs its passphrase, but {why}")
        raise Refused(failure)
    return out


def own_signers(key):
    """allowed_signers text that trusts only our own signing key."""
    try:
        with open(f"{key}.pub", encoding="utf-8") as file:
            fields = file.readline().split()
    except (OSError, UnicodeDecodeError):
        raise CannotSeal(f"cannot read the signing key's public half, {key}.pub") from None
    if len(fields) < 2:
        raise CannotSeal(f"{key}.pub is not a public key")
    return f'self namespaces="{NAMESPACE}" {fields[0]} {fields[1]}\n'.encode()


def private_file(path, what, *, others_may_read=False):
    """Read a file that only the user may change (and, by default, read)."""
    what = f"{what} {path}"
    try:
        return files.read_regular(path, 1024 * 1024, what=what,
                                  private=0o022 if others_may_read else 0o077)
    except FileNotFoundError:
        raise Refused(f"there is no {what}") from None
