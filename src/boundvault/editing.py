# SPDX-License-Identifier: GPL-3.0-or-later
"""Showing and changing the source folder by command (9.1)."""
import copy
import dataclasses
import os

from . import (CannotSeal, NotListed, NotSealed, OtherDrive, OtherSigner, Refused, drive, files,
               opening, rules, sealing, signing, source, tomlfile)

#: The most steps that `source apply` takes at once.
MAX_STEPS = 100


@dataclasses.dataclass(frozen=True)
class Carried:
    """What a drive has, from its header or from the record of its last seal."""
    bundles: dict               #: recipients by bundle name
    actions: tuple              #: the names of the actions
    record: dict = None         #: with the digests, if it is of this very seal


def _from_record(record):
    try:
        return Carried({name: tuple(b["recipients"]) for name, b in record["bundles"].items()},
                       tuple(record["actions"]), record)
    except (KeyError, TypeError, AttributeError):
        return None


def _from_drive(mountpoint, identity, signers, record):
    """(Carried or None, why a seal is needed anyway)."""
    try:
        header = opening.load(mountpoint, signers, identity, ()).header
    except NotSealed:
        return None, "not sealed yet"
    except OtherSigner:         # perhaps trusted here, but we compare with our own key only
        return None, "not sealed with this computer's signing key"
    except Refused as exc:
        return None, str(exc)
    same = _from_record(record) and record.get("sequence") == header.sequence
    return Carried({b.name: b.recipients for b in header.bundles}, header.actions,
                   record if same else None), ""


def _changed(record, planned):
    """Whether the contents are not those of that seal, None if not known. By the
    contents if all can be read, else by the files as they are stored."""
    try:
        old, salt = record["bundles"][planned.name], record["salt"]
        if planned.packed is not None and "digest" in old:
            return old["digest"] != sealing.digest(salt, planned.packed)
        if not planned.stored:
            return None
        changed = old["stored"] != sealing.digest(salt, planned.stored.encode())
        return None if planned.edited and not changed else changed
    except (KeyError, TypeError, ValueError):
        return None


def _differences(plan, now):
    """(why `plan` is not what the drive has, whether that is all we know)."""
    reasons, certain = [], True
    after = {b.name: b for b in plan.bundles}
    for what, old, new in (("bundle", list(now.bundles), list(after)),
                           ("action", now.actions, plan.actions)):
        reasons += [f"{what} {n} added" for n in new if n not in old]
        reasons += [f"{what} {n} removed" for n in old if n not in new]
    if not reasons and now.actions != plan.actions:
        reasons.append("order of the actions changed")
    for name, planned in after.items():
        if name not in now.bundles:
            continue
        if set(now.bundles[name]) != set(planned.recipients):
            reasons.append(f"bundle {name} is for other computers")
        changed = _changed(now.record, planned)
        if changed is None:
            certain = False
        elif changed:
            reasons.append(f"contents of bundle {name} changed")
    return reasons, certain


class _Drives:
    """How each drive of the folder compares with what it has now."""

    def __init__(self, folder, key, state):
        self.folder, self.key = folder, key
        self.records = sealing.records(state)
        self.mounted = {}               # identity -> mountpoint
        self.unknown = False            # whether contents could not be checked

    def _hosts(self, recipients):
        hosts = {name: set(data["recipients"]) for name, data in self.folder.hosts.items()}
        known = set().union(*hosts.values())
        return {"hosts": sorted(n for n, keys in hosts.items() if keys & set(recipients)),
                "other_keys": len(set(recipients) - known)}

    def _shown(self, bundles, actions):
        return {"bundles": [{"name": n, **self._hosts(r)} for n, r in bundles.items()],
                "actions": list(actions)}

    def report(self, name):
        """Raises Refused if the drive could not be sealed from the folder."""
        plan = self.folder.plan(name)
        identity, why = plan.identity, ""
        self.unknown |= plan.locked
        record = self.records.get(str(identity))
        if identity in self.mounted and self.key:
            now, why = _from_drive(self.mounted[identity], identity,
                                   signing.own_signers(self.key), record)
        else:
            now = _from_record(record)
        reasons, certain = _differences(plan, now) if now else ([why] if why else [], False)
        return {"name": name, "serial": identity.serial, "fs_uuid": identity.fs_uuid,
                "now": self._shown(now.bundles, now.actions) if now else None,
                "after": self._shown({b.name: b.recipients for b in plan.bundles}, plan.actions),
                "seal_needed": True if reasons else False if certain else None,
                "reasons": reasons, "problem": ""}

    def report_or_problem(self, name):
        try:
            return self.report(name)
        except CannotSeal:
            raise
        except Refused as exc:
            identity = self.folder.identity(name)
            return {"name": name, "serial": identity.serial, "fs_uuid": identity.fs_uuid,
                    "now": None, "after": None, "seal_needed": None, "reasons": [],
                    "problem": str(exc)}


def _bundle(folder, name, totals):
    """A bundle by its items' kinds and places, never contents. What is readable
    or not known in it is noted in `totals`."""
    result = {"name": name, "hosts": sorted(h for h, data in folder.hosts.items()
                                            if name in data["bundles"]),
              "items": [], "problem": ""}
    try:
        planned = folder.bundle(name)
        totals["contents_checked"] &= planned.packed is not None
        if folder.encrypted:
            totals["readable"] += [os.path.relpath(p, folder.root) for p in planned.readable]
        for item in planned.content.items:
            result["items"].append({k: v for k, v in (
                ("type", item.type), ("dest", item.dest), ("env", item.variable),
                ("name", item.name), ("recipient", item.recipient)) if v})
    except Refused as exc:
        totals["contents_checked"], result["problem"] = False, str(exc)
    return result


def show(root, key, state, mountpoint=None, recipients=()):
    """What `source show` tells. A computer that does not seal is no error.
    `recipients` are this computer's own keys, which tell its entry in hosts."""
    identity = drive.identity(mountpoint) if mountpoint else None
    result = {"can_seal": False, "problem": "", "source": root, "hosts": [], "bundles": [],
              "drives": [], "encrypted": False, "contents_checked": True, "readable": [],
              "drive": identity and {
                  "serial": identity.serial, "fs_uuid": identity.fs_uuid, "name": None}}
    if not root:
        result["problem"] = "no source folder is set"
        return result
    try:
        if not key:
            raise CannotSeal("no signing key is set")
        signing.own_signers(key)
        result["can_seal"] = True
    except CannotSeal as exc:
        key, result["problem"] = "", str(exc)
    folder = source.read(root)
    result["encrypted"] = folder.encrypted
    drives = _Drives(folder, key, state)
    if identity:
        drives.mounted[identity] = mountpoint
        result["drive"]["name"] = folder.listed(identity)
    result["hosts"] = [{"name": n, "bundles": data["bundles"],
                        "self": bool(set(recipients) & set(data["recipients"]))}
                       for n, data in folder.hosts.items()]
    result["bundles"] = [_bundle(folder, name, result) for name in folder.bundle_names()]
    result["drives"] = [drives.report_or_problem(name) for name in folder.drives]
    return result


def _drive_add(drives, step):
    rules.table(step, "drive-add", ("do", "name", "mountpoint"), ("expect",))
    folder, name = drives.folder, rules.name(step["name"], "drive name")
    if not isinstance(step["mountpoint"], str) or not os.path.isabs(step["mountpoint"]):
        raise Refused("drive-add: mountpoint must be an absolute path")
    identity = drive.identity(step["mountpoint"])
    drive.expect(identity, step.get("expect"))
    listed = folder.listed(identity)
    if listed not in (None, name):
        raise Refused(f"this drive is already listed as {listed}")
    if listed is None and name in folder.drives:
        raise Refused(f"{name} is another drive: choose another name")
    drives.mounted[identity] = step["mountpoint"]
    if listed:
        return []
    folder.drives[name] = {"bundles": [], "drive": dataclasses.asdict(identity)}
    return ["list it"]


def _drive_set(drives, step):
    lists = ("add_actions", "remove_actions", "add_bundles", "remove_bundles")
    rules.table(step, "drive-set", ("do", "name"), lists)
    name = rules.name(step["name"], "drive name")
    if name not in drives.folder.drives:
        raise NotListed(f"there is no drive {name} in the source folder")
    if not any(key in step for key in lists):
        raise Refused("drive-set has nothing to add or remove")
    data, done = drives.folder.drives[name], []
    for what, most in (("action", rules.MAX_ACTIONS), ("bundle", rules.MAX_BUNDLES)):
        add, remove = ([rules.name(n, f"{what} name") for n in rules.array(
            step.get(f"{verb}_{what}s", []), f"drive-set: {verb}_{what}s", 0, most)]
            for verb in ("add", "remove"))
        if set(add) & set(remove):
            raise Refused(f"drive-set both adds and removes {what} "
                          f"{', '.join(sorted(set(add) & set(remove)))}")
        old = data.get(f"{what}s", [])
        new = [n for n in dict.fromkeys(add) if n not in old]
        gone = [n for n in old if n in remove]
        done += [f"add {what} {n}" for n in new] + [f"remove {what} {n}" for n in gone]
        if new or gone:
            data[f"{what}s"] = [n for n in old if n not in gone] + new
    return done


def _drive_remove(drives, step):
    rules.table(step, "drive-remove", ("do", "name"), ("expect",))
    folder, name = drives.folder, rules.name(step["name"], "drive name")
    if name not in folder.drives:
        return []
    if step.get("expect") not in (None, str(folder.identity(name))):
        raise OtherDrive(f"{name} is another drive by now: {folder.identity(name)}, not "
                         f"{step['expect']}")
    del folder.drives[name]
    return ["take it off the list"]


_STEPS = {"drive-add": _drive_add, "drive-set": _drive_set, "drive-remove": _drive_remove}


def _own_file(root, name):
    path = os.path.join(root, "drives", f"{name}.toml")
    if os.path.islink(path):
        raise Refused(f"{path} is a link: change the file that it names by hand")
    return path


def _write(root, name, data):
    """Each file whole; the temporary one is outside drives/, where only
    NAME.toml files belong."""
    path = _own_file(root, name)
    os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
    ordered = {k: data[k] for k in ("bundles", "actions", "drive") if k in data}
    files.replace(path, tomlfile.dumps(ordered).encode(), os.path.join(root, ".drive.new"))


def apply(root, key, state, steps, dry_run=False):
    """Make the changes that `steps` ask for, or none if the result could not
    be sealed. What is so already is left alone."""
    if not root:
        raise CannotSeal("no source folder: use --source or set [seal] source")
    rules.array(steps, "the list of steps", 1, MAX_STEPS)
    with source.changing(state, dry_run):
        folder = source.read(root)
        before, changes = copy.deepcopy(folder.drives), []
        drives = _Drives(folder, key, state)
        for step in steps:
            do = step.get("do") if isinstance(step, dict) else None
            if not isinstance(do, str) or do not in _STEPS:
                raise Refused(f"a step must be a table with \"do\": one of {', '.join(_STEPS)}")
            done = _STEPS[do](drives, step)
            changes.append({"do": do, "name": step["name"], "changed": bool(done),
                            "text": f"drive {step['name']}: "
                                    + (", ".join(done) or "nothing to change")})
        folder.check_bundles()
        reports = [drives.report(name) for name in dict.fromkeys(c["name"] for c in changes)
                   if name in folder.drives]
        gone = [_own_file(root, name) for name in before if name not in folder.drives]
        changed = [name for name in folder.drives if folder.drives[name] != before.get(name)]
        for name in changed:
            _own_file(root, name)               # nothing is written if one of them is refused
        if not dry_run:
            for name in changed:
                _write(root, name, folder.drives[name])
            # Last: an interruption then leaves a drive under two names rather than none. The
            # same steps again put that right, also if two names exchange their drives.
            for path in gone:
                os.unlink(path)
    return {"dry_run": dry_run, "contents_checked": not drives.unknown, "changes": changes, "drives": reports,
            "seal_again": [r["name"] for r in reports if r["seal_needed"]]}
