# SPDX-License-Identifier: GPL-3.0-or-later
"""Sealing a drive (9): the only code here that writes to one."""
import contextlib
import datetime
import fcntl
import hashlib
import hmac
import json
import os

from . import NotSealed, Refused, agecrypt, child, drive, files, header, opening, rules, seen, signing


@contextlib.contextmanager
def _sequences(state):
    """The last sequence number used per drive, locked while sealing."""
    os.makedirs(state, mode=0o700, exist_ok=True)
    lock = os.open(os.path.join(state, "seal.lock"), os.O_RDWR | os.O_CREAT | os.O_CLOEXEC, 0o600)
    try:
        fcntl.flock(lock, fcntl.LOCK_EX)
        path = os.path.join(state, "sequences.json")
        try:
            with open(path, encoding="utf-8") as file:
                numbers = json.load(file)
            if not isinstance(numbers, dict):
                raise ValueError
        except FileNotFoundError:
            numbers = {}
        except (OSError, ValueError):
            raise Refused(f"cannot read {path}") from None

        yield numbers, lambda: files.replace(path, json.dumps(numbers, indent=1).encode())
    finally:
        os.close(lock)


def digest(salt, packed):
    """Tells whether what was `packed` changed. Whoever has the salt too can try guesses, so
    never keep one of contents that are encrypted elsewhere."""
    return hmac.new(bytes.fromhex(salt), packed, hashlib.sha256).hexdigest()


def _records(state):
    return os.path.join(state, "sealed.json")


def records(state):
    """What was last sealed here, by drive. Unreadable counts as unknown."""
    try:
        with open(_records(state), encoding="utf-8") as file:
            found = json.load(file)
        return found if isinstance(found, dict) else {}
    except (OSError, ValueError):
        return {}


def _record(state, plan, sequence):
    """Remember this seal; without a sequence, that what is on the drive is unknown. The
    computers of its last seal are still known ones then (`new_keys`)."""
    known = records(state)
    old = known.pop(str(plan.identity), None)
    if old and not sequence:
        with contextlib.suppress(KeyError, TypeError, AttributeError):
            known[str(plan.identity)] = {"bundles": {
                name: {"recipients": one["recipients"]} for name, one in old["bundles"].items()}}
    if any(b.encrypted or not b.stored for b in plan.bundles):  # earlier versions kept them
        _forget_digests(known)
    if sequence:
        salt = os.urandom(16).hex()
        known[str(plan.identity)] = {
            "sequence": sequence, "salt": salt, "safe": True, "actions": list(plan.actions),
            "bundles": {b.name: {"recipients": list(b.recipients),
                                 "stored": b.stored and digest(salt, b.stored.encode()),
                                 **({} if b.encrypted or not b.stored else {"digest": digest(salt, b.packed)})}
                        for b in plan.bundles}}
    files.replace(_records(state), json.dumps(known, indent=1).encode())


def _forget_digests(known):
    """No digest of contents stays beside an encrypted source folder: with it a weak secret
    could be guessed without the folder's passphrase. Where there is one, the files were
    readable, so `stored` is one too. A record without `safe` is of an earlier version, which
    did not see to that."""
    for record in known.values():
        with contextlib.suppress(KeyError, TypeError, AttributeError):
            for one in record["bundles"].values():
                if (one.pop("digest", None) is not None or not record.get("safe")) and "stored" in one:
                    one["stored"] = ""
            record["safe"] = True


def carry_over(state, bundles):
    """After the source folder was encrypted: the files are others, but where the
    contents are those of a drive's last seal, it need not be sealed for that. This is the last
    use of the digests of the contents. Without one, `stored` stays only if it is of the files as
    they are now, all encrypted: any other may be of a file that was readable then."""
    with _sequences(state):
        known = records(state)
        for record in known.values():
            try:
                for name, old in record["bundles"].items():
                    now = digest(record["salt"], bundles[name].stored.encode()) \
                        if name in bundles else None
                    same = now and (old["digest"] == digest(record["salt"], bundles[name].packed)
                                    if "digest" in old else old["stored"] == now)
                    old.pop("digest", None)
                    old["stored"] = now if same else ""
                record["safe"] = True
            except (KeyError, TypeError, ValueError, AttributeError):
                continue                        # unknown stays unknown
        _forget_digests(known)
        if known:
            files.replace(_records(state), json.dumps(known, indent=1).encode())


def new_keys(state, plan, own, listed):
    """[(name of a computer, age key)] of the plan that are in no record of a seal here of
    a drive that is still `listed`, nor among `own`, this computer's. Whoever can write to the source folder can add one."""
    known = set(own)
    for identity, record in records(state).items():
        if identity not in listed:
            continue
        with contextlib.suppress(KeyError, TypeError, AttributeError):
            for one in record["bundles"].values():
                known.update(one["recipients"])
    return sorted({pair for b in plan.bundles for pair in b.keys if pair[1] not in known})


def _present_sequence(top, own, trusted, identity):
    """The sequence of the drive's present header, if we or a signer that this
    computer trusts signed it: another one may have sealed it before (9.1)."""
    for signers in (own, trusted):      # apart: together our key could have two names
        with contextlib.suppress(Refused):
            return opening.load(top, signers, identity, ()).header.sequence
    return 0


def _create(folder, name, data):
    """A new file, never over an existing one, flushed to the drive."""
    fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                 0o644, dir_fd=folder)
    try:
        with os.fdopen(fd, "wb") as file:
            file.write(data)
            file.flush()
            os.fsync(fd)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(name, dir_fd=folder)
        raise


def _check(folder, name, data):
    """Refused if the drive does not have what was just written and flushed, as far as the
    kernel lets us see the drive and not its own memory."""
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=folder)
    with os.fdopen(fd, "rb") as file:
        files.forget(fd)
        if file.read(len(data) + 1) != data:
            raise Refused("the drive does not give back what was written: do not trust it. What "
                          "it had before was not changed")


def _create_all(folder, new):
    """Write the new files and look at them. If one fails, none of them stays: each try would
    leave the drive less room for the next."""
    done = []
    try:
        for name, data in new.items():
            _create(folder, name, data)
            done.append(name)
        _flush(folder)
        for name, data in new.items():
            _check(folder, name, data)
    except BaseException:
        for name in done:
            with contextlib.suppress(OSError):
                os.unlink(name, dir_fd=folder)
        raise


def _flush(folder):
    os.fsync(folder)
    files.sync_filesystem(folder)


def _write(top, raw, bundles):
    """Old or new, never a mix: the header is replaced only when the bundles it
    names are safely on the drive, and old ones go only after that."""
    with contextlib.suppress(FileExistsError):
        os.mkdir(drive.FOLDER, 0o755, dir_fd=top)
    folder = drive.open_folder(top)
    try:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(drive.HEADER_NEW, dir_fd=folder)
        _create_all(folder, {**bundles, drive.HEADER_NEW: raw})
        # From here on nothing of ours is deleted if it fails: an error of the exchange does not
        # tell for certain which header is there now. The next seal that works tidies up.
        # Swapped, not replaced: FAT would free the old header's space while the
        # device still names it, and a pull before the flush leaves no header.
        if not files.exchange(folder, drive.HEADER_NEW, drive.HEADER):
            os.replace(drive.HEADER_NEW, drive.HEADER, src_dir_fd=folder, dst_dir_fd=folder)
        _flush(folder)
        for name in os.listdir(folder):
            if name == drive.HEADER_NEW or \
                    rules.BUNDLE_FILE.fullmatch(name) and name not in bundles:
                os.unlink(name, dir_fd=folder)
        _flush(folder)
    finally:
        os.close(folder)


def _names_in_use(top):
    try:
        folder = drive.open_folder(top)
    except NotSealed:
        return set()
    try:
        return set(os.listdir(folder))
    finally:
        os.close(folder)


def seal(top, plan, key, state, terminal=True, trusted=b"", passphrase=None,
         announce=lambda step: None):
    """Encrypt, sign and write `plan`; returns the new header. `top` is
    the drive as `drive.held` gives it, since asking for the passphrase can take
    long and another drive may be mounted there afterwards. `trusted`
    (allowed_signers text) serves only to read the present sequence number. `announce` is
    called before each step: `passphrase` if one may be asked for, `writing`, after which
    nothing may interrupt this, and `reading-back`. What it raises ends the seal."""
    with child.memory_file(b""):
        pass                # refuse now if there is none, not after asking for a passphrase
    signers = signing.own_signers(key)
    with _sequences(state) as (numbers, save):
        known = numbers.get(str(plan.identity), 0)
        if type(known) is not int:
            raise Refused("the recorded sequence number is not valid")
        present = _present_sequence(top, signers, trusted, plan.identity)
        before = seen.highest(state, plan.identity)     # so that no computer warns of this seal
        sequence = max(known, present, before if before < rules.MAX_SEQUENCE // 2 else 0) + 1
        used, bundles, entries = _names_in_use(top), {}, []
        for planned in plan.bundles:
            while True:                     # a name clash is one in 4 billion
                data = agecrypt.encrypt(planned.packed, planned.recipients)
                checksum = hashlib.sha256(data).hexdigest()
                name = header.file_for(planned.name, checksum)
                if name not in used:
                    break
            if len(data) > rules.MAX_BUNDLE:
                raise Refused(f"bundle {planned.name} is too large")
            bundles[name] = data
            entries.append(header.Entry(planned.name, name, len(data), checksum,
                                        planned.recipients))
        now = datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0)
        text = header.to_text(header.Header(sequence, now, plan.identity, tuple(entries),
                                            plan.actions))
        if passphrase is None and signing.may_ask(key):
            announce("passphrase")
        raw = text + signing.sign(text, key, terminal, f"to seal drive {plan.drive_name}",
                                  passphrase)
        if len(raw) > rules.MAX_HEADER:
            raise Refused("the header is too large")
        new, _ = header.verify(raw, signers, plan.identity)
        announce("writing")
        numbers[str(plan.identity)] = sequence
        save()
        _record(state, plan, None)
        try:
            _write(top, raw, bundles)
        except OSError as exc:
            raise Refused(f"cannot write to the drive: {exc.strerror}") from None
        announce("reading-back")
        opened = opening.load(top, signers, plan.identity)
        bad = [f.entry.name for f in opened.bundles if f.problem]
        if opened.header != new or bad:
            raise Refused("the drive does not read back as written: do not use it, seal it again")
        _record(state, plan, sequence)
        seen.note(state, plan.identity, sequence)
        return new
