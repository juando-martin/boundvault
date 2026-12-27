# SPDX-License-Identifier: GPL-3.0-or-later
"""The source folder encrypted at rest (15.3): its key, and storing payloads.

Every payload is an age file for the source key. Its public half is enough to
store one, and the passphrase opens the private half."""
import collections
import json
import os

from . import (Different, Exists, NoPassphrase, Refused, agecrypt, bundle, child, files, rules,
               sealing, signing, source, tomlfile)

#: The source key's public half.
PUBLIC = "source.pub"
#: In the state folder: the public halves that a passphrase was seen to belong to, by folder.
CHECKED = "source-keys.json"


def _path(root, name):
    return os.path.join(root, name)


def _read(path, limit=rules.MAX_BUNDLE):
    try:
        return files.read_regular(path, limit)
    except FileNotFoundError:
        raise Refused(f"there is no {path}") from None


def _store(folder, name, data):
    """Write a file of the source folder whole, and see that it is there."""
    path = os.path.join(folder, name)
    files.store(path, data, os.path.join(folder, source.UNFINISHED))
    return path


def recipient(root):
    """The public half, to store payloads with."""
    text = _read(_path(root, PUBLIC), rules.MAX_HEADER).decode("ascii", "replace").strip()
    return rules.classic_recipient(text, _path(root, PUBLIC))


def ask(root, purpose, terminal=True):
    """The passphrase of the source folder. `purpose` begins with "to ". The wording is
    promised to other programs (integration.rst), as is the signing key's."""
    return signing.ask(f"boundvault: passphrase of the source folder {root}, {purpose}:", terminal)


def ask_new(what, terminal=True):
    """A new passphrase for `what`, asked for twice."""
    first = signing.ask(f"boundvault: new passphrase for {what}. Keep a copy "
                        "that needs neither this computer nor a drive:", terminal)
    if signing.ask("boundvault: the same new passphrase again:", terminal) != first:
        raise NoPassphrase("the two passphrases are not the same")
    return first


def _checked(state):
    try:
        with open(os.path.join(state, CHECKED), encoding="utf-8") as file:
            found = json.load(file)
        return found if isinstance(found, dict) else {}
    except (OSError, ValueError, RecursionError):
        return {}


def _remember(root, state, public):
    place = os.path.realpath(root)
    with files.exclusive(state, "source-keys.lock"):    # `seal` does not hold source.lock
        known = _checked(state)
        if known.get(place) == public:
            return
        files.replace(os.path.join(state, CHECKED), json.dumps({**known, place: public}, indent=1).encode())


def _checked_recipient(root, state, terminal):
    """`recipient`, if it is known to belong to the passphrase: whoever can write to the folder,
    or to a copy that was brought back, could have put another one there and read what is stored
    from then on. The passphrase is asked for if this folder is new here."""
    public, known = recipient(root), _checked(state).get(os.path.realpath(root))
    if known is None:
        public = _opened(root, state, ask(root, "to check its public key", terminal))[1]
    elif known != public:
        raise Refused(f"{_path(root, PUBLIC)} is not the key that was there before, so nothing was "
                      "stored. If you changed it yourself, delete "
                      f"{os.path.join(state, CHECKED)}: the passphrase then shows whether it is right")
    return public


def _encrypted_payload(folder, name):
    """The path of an encrypted payload of a bundle, in a folder that is not `encrypted`, or None."""
    try:
        items, found = folder.places(name, False)
    except (Refused, OSError):
        return None                     # its own fault, which does not stop the others
    sources = {i["source"] for i in items if isinstance(i, dict) and isinstance(i.get("source"), str)} \
        if isinstance(items, list) else set()
    return next((found[f"{one}{source.ENDING}"]["readable"] for one in sorted(sources)
                 if f"{one}{source.ENDING}" in found and f"{one}{source.ENDING}" not in sources), None)


def _need_key(root, state, folder):
    """Refused if the folder was encrypted and its key has gone: a secret would be readable."""
    known = os.path.lexists(_path(root, PUBLIC)) or os.path.realpath(root) in _checked(state)
    for name in () if known else folder.bundle_names():
        sign = _encrypted_payload(folder, name)
        if sign:
            raise Refused(f"{sign} looks like a secret of an encrypted folder, but {source.KEY} is "
                          "missing, so the secret would be stored readable: bring that file back. If "
                          f"{os.path.basename(sign)} is a file of your own, move it out of bundles/")
    if known:
        raise Refused(f"{_path(root, source.KEY)} is missing, so the secret would be stored "
                      "readable: bring that file back. To begin again without it, delete "
                      f"{PUBLIC}, all files *{source.ENDING} in bundles/ and "
                      f"{os.path.join(state, CHECKED)}")


def unlock(root, state, passphrase):
    """The private half of the source key, as an age identity."""
    return _opened(root, state, passphrase)[0]


def _opened(root, state, passphrase):
    """(the private half, the public half that belongs to it), and remember the latter."""
    path = _path(root, source.KEY)
    identity = agecrypt.decrypt_with_passphrase(
        _read(path, agecrypt.MAX_WITH_PASSPHRASE), passphrase, (path, "the source folder"))
    public = agecrypt.public_half(identity)
    if public != recipient(root):
        raise Refused(f"{_path(root, PUBLIC)} does not belong to {path}")
    _remember(root, state, public)
    return identity, public


def _make(root, state, passphrase):
    """A source key. Its private half gets its name last, and only if it opens."""
    status, identity, _ = child.run(["age-keygen"])
    if status:
        raise Refused("age-keygen could not make a key")
    data = agecrypt.encrypt_with_passphrase(identity, passphrase)
    _store(root, PUBLIC, agecrypt.public_half(identity).encode() + b"\n")
    _store(root, source.KEY, data)
    _remember(root, state, recipient(root))
    return identity


def _encrypt_one(folder, name, place, to, key):
    data = _read(place["readable"])
    encrypted = agecrypt.encrypt(data, [to])
    if len(encrypted) > rules.MAX_BUNDLE:
        raise Refused(f"{place['readable']} is too large")
    if agecrypt.decrypt(encrypted, key) != data:
        raise Different(f"{place['readable']} does not open as it was: nothing was written")
    return _store(folder, name + source.ENDING, encrypted)


def _compare(place, key):
    """The contents, if both copies have the same."""
    path, data = place["encrypted"], _read(place["readable"])
    if source.open_payload(path, _read(path), key) != data:
        raise Different(f"{place['readable']} and its encrypted copy differ: delete the one that "
                        "is wrong. Nothing was deleted")
    return data


def _check_name(payload, found):
    """Refused if the encrypted `payload` would replace another one, or look like it."""
    if payload + source.ENDING in found:
        raise Refused(f"the bundle has a payload {payload}{source.ENDING}: use another name than "
                      f"{payload}")


def encrypt(root, state, terminal=True, delete=False):
    """Encrypt what is readable, beside it and compared; or, with `delete`, compare
    once more and delete the readable ones. Can be repeated after an interruption."""
    with source.changing(state):
        folder = source.read(root)
        created = not folder.encrypted
        if created and delete:
            raise Refused("nothing is encrypted yet: run 'boundvault source encrypt' first")
        # Whatever is wrong with the folder is better said before asking.
        found = {}
        for name in folder.bundle_names():
            folder.bundle(name)
            found[name] = folder.places(name)[1]
        missing = [p["readable"] for all_ in found.values() for p in all_.values()
                   if "encrypted" not in p]
        if delete and missing:
            raise Refused(f"not encrypted yet: {', '.join(missing)}. Run 'boundvault source "
                          "encrypt' first")
        if created:
            key = _make(root, state, ask_new(f"the source folder {root}", terminal))
        else:
            key = unlock(root, state, ask(root, "to delete the readable copies" if delete else
                                   "to encrypt what is readable", terminal))
        to, new, deleted, remaining, linked = recipient(root), [], [], [], []
        both = [p for all_ in found.values() for p in all_.values() if len(p) == 2]
        compared = [_compare(place, key) for place in both]
        for name, payloads in found.items():
            for payload, place in payloads.items():
                if "encrypted" not in place:
                    new.append(_encrypt_one(_path(root, os.path.join("bundles", name)), payload,
                                            place, to, key))
        folder.key = key
        sealing.carry_over(state, {n: folder.bundle(n) for n in found})
        if delete:
            info = {p["readable"]: os.lstat(p["readable"]) for p in both}
            names = collections.Counter((one.st_dev, one.st_ino) for one in info.values())
            for place, data in zip(both, compared):
                path = place["readable"]
                if _read(path) != data:
                    raise Different(f"{path} was changed just now, so it was not deleted")
                if os.path.islink(path):
                    remaining.append(os.path.realpath(path))
                elif info[path].st_nlink > names[info[path].st_dev, info[path].st_ino]:
                    linked.append(path)
                os.unlink(path)
                deleted.append(path)
            for name in found:              # what a call that was interrupted left, readable
                path = _path(root, os.path.join("bundles", name, source.UNFINISHED))
                if os.path.lexists(path):
                    os.unlink(path)
                    deleted.append(path)
        readable = [p["readable"] for all_ in found.values() for p in all_.values()
                    if "readable" in p and not delete]

    def shown(paths):
        return [os.path.relpath(p, root) for p in paths]
    return {"created": created, "encrypted": shown(new), "deleted": shown(deleted),
            "readable": shown(readable), "remaining": remaining, "linked": shown(linked)}


def put(root, state, name, payload, data, replace=False, terminal=True):
    """Store `data` as a payload of bundle `name`; encrypted if the folder is."""
    payload = rules.file_name(payload, "payload name")
    if payload in ("bundle.toml", source.UNFINISHED):
        raise Refused(f"a payload cannot be called {payload}")
    if not data:
        raise Refused("there is no content: nothing was stored")
    if len(data) > source.MAX_PAYLOAD:
        raise Refused("the content is too large")
    with source.changing(state):
        folder = source.read(root)
        items, found = folder.places(name, folder.encrypted)
        if not folder.encrypted:
            _need_key(root, state, folder)
        where = _path(root, os.path.join("bundles", name))
        place = found.get(payload, {})
        if place and not replace:
            raise Exists(f"bundle {name} has {payload} already: use --replace to replace it")
        if folder.encrypted and "readable" in place:
            raise Refused(f"{place['readable']} is still readable: run 'boundvault source encrypt' "
                          "and then 'boundvault source encrypt --delete-readable' first")
        if folder.encrypted:
            _check_name(payload, found)
        uses = [i for i in items if isinstance(i, dict) and i.get("source") == payload]
        if any(i.get("type") == "env" for i in uses):
            bundle.variable_value(data)
        if any(i.get("type") == "ssh-agent" for i in uses):
            source.check_ssh_key(payload, data)
        for item in uses:
            if item.get("type") == "unlock-key":
                source.check_unlocking_key(payload, data, item.get("recipient"))
        if folder.encrypted:
            stored = _store(where, payload + source.ENDING,
                            agecrypt.encrypt(data, [_checked_recipient(root, state, terminal)]))
        else:
            stored = _store(where, payload, data)
    return {"stored": os.path.relpath(stored, root), "encrypted": folder.encrypted,
            "replaced": bool(place), "used": bool(uses)}


def new_key(root, state, name, bundle_name, terminal=True):
    """Make the unlocking key `name` in a bundle, which is made too if there is none.
    Its private half goes from age-keygen's pipe into the encryption."""
    rules.name(name, "name of the key")
    rules.name(bundle_name, "bundle name")
    payload = f"{name}.key"
    with source.changing(state):
        folder = source.read(root)
        if not folder.encrypted:
            _need_key(root, state, folder)
            raise Refused("the key would be readable: run 'boundvault source encrypt' first")
        where = _path(root, os.path.join("bundles", bundle_name))
        path, text = os.path.join(where, "bundle.toml"), b""
        created = not os.path.lexists(path)
        for other in folder.bundle_names():
            if other == bundle_name and created:
                continue
            if any(isinstance(i, dict) and i.get("type") == "unlock-key" and i.get("name") == name
                   for i in folder.places(other)[0]):
                raise Exists(f"bundle {other} has an unlocking key {name} already")
        items, found = ([], source.places(where, [], True)) if created else \
            folder.places(bundle_name)
        if payload in found:
            raise Exists(f"bundle {bundle_name} has {payload} already. If an earlier call was "
                         "interrupted, delete that file")
        _check_name(payload, found)
        to = _checked_recipient(root, state, terminal)
        status, identity, _ = child.run(["age-keygen"])
        if status:
            raise Refused("age-keygen could not make a key")
        public = agecrypt.public_half(identity)
        item = {"type": "unlock-key", "name": name, "source": payload, "recipient": public}
        if not created:
            text = _read(path, rules.MAX_HEADER)
        text += (b"" if not text or text.endswith(b"\n") else b"\n") + \
            tomlfile.dumps({"item": [item]}).encode()
        try:
            whole = tomlfile.loads(text, path) == {"item": [*items, item]}
        except Refused:
            whole = False
        if not whole or len(text) > rules.MAX_HEADER:
            raise Refused(f"cannot add an item to {path}: write its items as [[item]] tables")
        bundle.check([*items, item], {**dict.fromkeys(found), payload: identity})
        os.makedirs(where, mode=0o700, exist_ok=True)
        stored = _store(where, payload + source.ENDING,
                        agecrypt.encrypt(identity, [to]))
        _store(where, "bundle.toml", text)      # last: only now the key is one of the bundle
    return {"name": name, "bundle": bundle_name, "recipient": public,
            "stored": os.path.relpath(stored, root), "created": created}
