# SPDX-License-Identifier: GPL-3.0-or-later
"""The boundvault command."""
import argparse
import contextlib
import io
import json
import os
import re
import resource
import shlex
import shutil
import sys

from . import (CannotSeal, Incomplete, KeyNotAvailable, NoPassphrase, NotDone, NotSealed, Refused,
               __version__, actions, batch, child, config, drive, editing, encrypting, files,
               hostkey, idle, keeper, keys, launching, locked, notices, observing, opening,
               reporting, rules, sealing, seen, serving, signing, source, state, target, watching)
from .desktop import manager_environment


def _counted(number, word):
    return f"{number} {word}{'' if number == 1 else 's'}"


def _seal_paths(args, settings):
    """The source folder and the signing key, "" if there is none."""
    paths = args.source or settings.seal_source, args.key or settings.seal_key
    return [path and os.path.abspath(path) for path in paths]


def _seal(args, settings):
    root, key = _seal_paths(args, settings)
    expected = args.expect or [None] * len(args.mountpoint)
    outcomes = batch.seal(args.mountpoint, expected, root, key, settings, dry_run=args.dry_run,
                          steps=batch.Steps(args.progress), terminal=not args.json,
                          show=lambda one: None if args.json else _show_plan(args, one))
    if len(outcomes) == 1:
        [one] = outcomes
        if one.error:
            raise one.error
        if args.json:
            reporting.show(_sealed(args, one))
        else:
            _show_sealed(args, one)
        return 0
    errors = [one.error for one in outcomes if one.error]
    # The one that says most: a cancellation, else what went wrong first.
    first = next((e for e in errors if isinstance(e, batch.Cancelled)), None) or next(
        (e for e in errors if not isinstance(e, NotDone)), None)
    result, message = _failure(first) if first else ("ok", "")
    if args.json:
        reporting.show({
            "result": result, "error": message, "dry_run": args.dry_run,
            "drives": [{"mountpoint": one.mountpoint, **(
                dict(zip(("result", "error"), _failure(one.error))) if one.error
                else _sealed(args, one))} for one in outcomes]})
        return reporting.STATUS[result]
    for one in outcomes:
        print(f"{one.mountpoint}: ", end="")
        if one.error:
            print(f"NOT sealed: {_failure(one.error)[1]}" if not args.dry_run else
                  _failure(one.error)[1])
        else:
            _show_sealed(args, one)
    return reporting.STATUS[result]


def _failure(exc):
    """(`result`, message) of what ended a command."""
    if isinstance(exc, batch.Cancelled):
        return exc.result, "cancelled: nothing was changed on this drive"
    if isinstance(exc, OSError):
        return "failed", f"{exc.filename or 'system error'}: {exc.strerror}"
    return exc.result, str(exc)


def _sealed(args, one):
    """The JSON answer for a drive that was sealed, or could be."""
    plan, new = one.plan, one.new
    return {"result": "ok", "error": "", "dry_run": args.dry_run, "in_use": one.in_use,
            "contents_checked": not plan.locked,
            "drive": {**_drive(one.identity), "name": plan.drive_name},
            "bundles": [{"name": b.name, "hosts": list(b.hosts),
                         "items": [i.describe() for i in b.content.items]} for b in plan.bundles],
            "new_keys": [{"name": n, "recipient": r} for n, r in one.new_keys],
            "actions": list(plan.actions), "sequence": new.sequence if new else None,
            "sealed": f"{new.sealed:%Y-%m-%dT%H:%M:%SZ}" if new else None}


def _show_sealed(args, one):
    if one.new:
        print(f"sealed and read back: {_counted(len(one.new.bundles), 'bundle')}, "
              f"sequence {one.new.sequence}")
        if one.in_use:
            print("this computer still uses what it had before. To use the new contents: "
                  f"boundvault {shlex.quote(os.path.abspath(one.mountpoint))}")
        elif one.in_use is None:
            print("whether this computer uses what the drive had before is not known: "
                  "see 'boundvault status'")
    else:
        print("dry run: nothing was written" + (
            "\nnot checked: contents of encrypted files, which need the passphrase"
            if one.plan.locked else ""))


def _show_plan(args, one):
    plan, identity = one.plan, one.identity
    print(f"drive {plan.drive_name} (serial {identity.serial or 'none'}, "
          f"file system {identity.fs_uuid})")
    if not identity.serial:
        print("  note: the drive reports no serial number, so only its file system "
              "UUID ties it to this seal")
    elif rules.is_stand_in(identity.serial):
        print("  note: that serial is made up from the drive's model, so other drives of "
              "the same\n  model have it too: only its file system UUID ties it to this seal")
    for planned in plan.bundles:
        print(f"  bundle {planned.name} for {', '.join(planned.hosts)}")
        for item in planned.content.items:
            print(f"    {item.describe()}")
    for name in plan.actions:
        print(f"  action {name}")
    if one.new_keys:
        print("  NEW KEYS, which this computer has not sealed for before. If one is not known to "
              "you, stop\n  now: whoever has it could open these bundles")
        for name, recipient in one.new_keys:
            print(f"    {name}: {recipient}")
    if not plan.bundles:
        print("  no bundles: sealed only to be recognised")
    if (plan.bundles or plan.actions) and not args.dry_run:
        print("  note: names of bundles and actions can be read by anyone who holds the drive")


def _source(args, settings):
    root, key = _seal_paths(args, settings)
    if args.what == "show":
        found = editing.show(root, key, settings.state, args.drive, settings.recipients)
    elif args.what in ("encrypt", "put", "new-key"):
        if not root:
            raise CannotSeal("no source folder: use --source or set [seal] source")
        return {"encrypt": _encrypt, "put": _put, "new-key": _new_key}[args.what](
            args, root, settings)
    else:
        steps = [{"do": "drive-remove", "name": args.name}] if args.what == "remove" else \
            _json_input()
        found = editing.apply(root, key, settings.state, steps, args.dry_run)
    if args.json:
        reporting.show({"result": "ok", "error": "", **found})
        return 0
    if args.what == "show":
        print(f"source folder {root}" if root else "this computer does not seal")
        if root and found["problem"]:
            print(f"  cannot seal: {found['problem']}")
        for host in found["hosts"]:
            print(f"  host {host['name']}{' (this computer)' if host['self'] else ''}: "
                  f"{', '.join(host['bundles']) or 'no bundles'}")
        for bundle in found["bundles"]:
            print(f"  bundle {bundle['name']}: " + (bundle["problem"] or (
                f"for {', '.join(bundle['hosts'])}" if bundle["hosts"] else "for no host")))
        if found["drive"] and not found["drive"]["name"]:
            print("  the drive mounted there is not listed")
        for path in found["readable"]:
            print(f"  readable, although the folder is encrypted: {path}")
    for change in found.get("changes", ()):
        print(change["text"])
    for one in found["drives"]:
        _show_drive(one)
    if args.what == "remove" and found["changes"][0]["changed"]:
        print("nothing on the drive itself changes, and your computers still accept it. If you "
              "have it,\ndelete its folder 'boundvault', or format it")
    if args.what in ("apply", "remove"):
        print("dry run: nothing was written" if args.dry_run else
              f"seal again: {', '.join(found['seal_again'])}" if found["seal_again"] else "done")
    return 0


def _encrypt(args, root, settings):
    found = encrypting.encrypt(root, settings.state, not args.json, args.delete_readable)
    if args.json:
        reporting.show({"result": "ok", "error": "", **found})
        return 0
    if found["created"]:
        print("the source folder has a key now. Without its passphrase nothing in the folder can "
              "be read:\nkeep a copy of it that needs neither this computer nor a drive")
    for word in ("encrypted", "deleted"):
        for path in found[word]:
            print(f"{word} {path}")
    if found["readable"]:
        print("the readable files are still there. Delete them with "
              "'boundvault source encrypt --delete-readable'")
    for path in found["remaining"]:
        print(f"only the link was deleted, this file is still readable: {path}")
    for path in found["linked"]:
        print(f"{path} had another name on the disk (a hard link), where it is still readable")
    if found["deleted"]:
        print("backups, snapshots and free space of the disk can still have the old contents")
    if not found["encrypted"] and not found["deleted"]:
        print("nothing to do")
    return 0


def _host_key(args, settings):
    if args.delete_readable:
        found = hostkey.delete_readable(settings, not args.json)
    else:
        found = hostkey.encrypt(settings, not args.json)
    if args.json:
        reporting.show({"result": "ok", "error": "", **found})
        return 0
    if args.delete_readable:
        for path in found["deleted"]:
            print(f"deleted {path}")
        print("backups, snapshots and free space of the disk can still have it: each copy opens "
              "your drives\nwithout a passphrase" if found["deleted"] else "nothing to do")
        return 0
    print(f"{found['file']} has " + (
        "a new passphrase. A copy of the file from before still opens with the old one"
        if found["changed"] else "a passphrase now"))
    if found["readable"]:
        print("the readable key is still there. Try 'boundvault unlock' first, then delete it "
              "with\n'boundvault host-key encrypt --delete-readable'")
    return 0


def _content(path, limit):
    """What FILE has, or standard input. One byte more than `limit` is too much."""
    if path in (None, "-"):
        if sys.stdin.isatty():
            raise Refused("give a FILE, or the content on standard input")
        return sys.stdin.buffer.read(limit + 1)
    try:
        return files.read_regular(path, limit)
    except FileNotFoundError:
        raise Refused(f"there is no {path}") from None


def _put(args, root, settings):
    data = _content(args.file, source.MAX_PAYLOAD)
    found = encrypting.put(root, settings.state, args.bundle, args.name, data, args.replace,
                           not args.json)
    if args.json:
        reporting.show({"result": "ok", "error": "", **found})
        return 0
    print(f"stored {found['stored']}" + ("" if found["encrypted"] else
                                         ", readable: this source folder is not encrypted"))
    if not found["used"]:
        print(f"no item of bundle {args.bundle} uses it yet: add one to its bundle.toml")
    if args.file not in (None, "-"):
        print(f"{args.file} is still there")
    return 0


def _new_key(args, root, settings):
    found = encrypting.new_key(root, settings.state, args.name, args.bundle, not args.json)
    if args.json:
        reporting.show({"result": "ok", "error": "", **found})
        return 0
    print(f"unlocking key {args.name} is in bundle {args.bundle}"
          + (", which is new: give it to a computer in hosts/, and to the drives"
             if found["created"] else "")
          + f"\nits public half: {found['recipient']}\nseal the drives that are to bring it")
    return 0


def _show_drive(found):
    print(f"  drive {found['name']}: " + (found["problem"] or {
        True: f"must be sealed ({', '.join(found['reasons'])})", False: "sealed as it is here",
        None: "not known whether it must be sealed"}[found["seal_needed"]]))
    for when in ("now", "after"):
        if found[when]:
            names = [f"action {a}" for a in found[when]["actions"]] + [
                f"bundle {b['name']} for " + ", ".join(b["hosts"] + (
                    [_counted(b["other_keys"], "unknown key")] if b["other_keys"] else []))
                for b in found[when]["bundles"]]
            print(f"    {when}: {'; '.join(names) or 'nothing'}")


def _json_input():
    try:
        return json.loads(sys.stdin.buffer.read(rules.MAX_HEADER))
    except (ValueError, RecursionError):
        raise Refused("standard input is not JSON") from None


def _open_drive(mountpoint, settings, signers=None):
    """(its identity, the drive with its bundles opened, why the host key is missing)."""
    signers = signing.private_file(signers or settings.signers, "trusted signers",
                                   others_may_read=True)
    identity = drive.identity(mountpoint)
    opened = opening.load(mountpoint, signers, identity, settings.recipients)
    try:
        opening.decrypt(opened, lambda: keys.host_key(settings))
        return identity, opened, ""
    except Refused as exc:
        for found in opened.bundles:
            if found.addressed and not found.problem:
                found.problem = "key not available"
        return identity, opened, str(exc)


def _contents(opened):
    return {f.entry.name: f.content for f in opened.bundles if f.content}


def _inspect(args, settings):
    identity, opened, failure = _open_drive(args.mountpoint, settings, args.signers)
    bundles = opening.describe(opened)
    for shown, found in zip(bundles, opened.bundles):
        shown["files"] = [i.dest for i in found.content.items if i.type == "file"] \
            if found.content else []
    wanted = [{"name": n, "registered": n in settings.actions,
               "error": settings.actions[n].problem if n in settings.actions else ""}
              for n in opened.header.actions]
    unlocked = [one.describe() for one in locked.unlock(settings.locked,
                                                           _contents(opened))]
    result = reporting.result(bundles, locked=unlocked)
    older = seen.higher(settings.state, identity, opened.header.sequence)
    if args.json:
        reporting.show({"result": result, "error": failure, "drive": _drive(identity),
                        "signer": opened.signer, "sequence": opened.header.sequence, "older_than": older,
                        "sealed": f"{opened.header.sealed:%Y-%m-%dT%H:%M:%SZ}",
                        "bundles": bundles, "locked": unlocked, "actions": wanted})
        return reporting.STATUS[result]
    print(f"trusted: signed by {opened.signer}, sealed {opened.header.sealed:%Y-%m-%d %H:%M} UTC, "
          f"sequence {opened.header.sequence}")
    if older:
        print(f"  WARNING: {seen.warning(older)}")
    _show_bundles(bundles, "can be opened", failure)
    _show_locked(unlocked, "can be opened")
    for action in wanted:
        print(f"  action {action['name']}: "
              + (action["error"] or ("registered here" if action["registered"]
                                     else "not registered here")))
    return reporting.STATUS[result]


def _drive(identity):
    return {"id": str(identity), "serial": identity.serial, "fs_uuid": identity.fs_uuid}


def _show_bundles(bundles, good, failure=""):
    for found in bundles:
        if found["state"] == "other-computer":
            print(f"  bundle {found['name']}: not for this computer")
        elif found["state"] == "ok":
            print(f"  bundle {found['name']}: {good}")
            for item in found["items"]:
                print(f"    {item}")
        elif found["state"] == "partly":
            print(f"  bundle {found['name']}: published in part, {found['problem']}")
        else:
            print(f"  bundle {found['name']}: NOT usable, {found['problem']}"
                  + (f" ({failure})" if failure and found["problem"] == "key not available" else ""))
    if not bundles:
        print("  no bundles")


def _show_locked(unlocked, good):
    for one in unlocked:
        print(f"  locked file {one['name']}: " + (f"NOT usable, {one['problem']}" if one["problem"]
                                                  else f"{good}, {one['dest']}"))


def _show_kept(kept):
    for one in kept:
        print(f"  {'file' if one['type'] == 'file' else 'variable'} {one['name']}: not from here, "
              + (f"drive {one['drive']}" if one["drive"] else "a drive that has gone")
              + " has it already" + (", with OTHER contents" if one["differs"] else ""))


def _serve(args, settings):
    try:
        os.close(drive.open_folder(args.mountpoint))
    except NotSealed:
        return 0                            # any drive may be offered (6.2)
    notices.desktop = args.notify
    return 0 if serving.Service(args.mountpoint, settings, args.drive).run() else 1


def _keeper(_args, settings):
    return 0 if keeper.Keeper(settings.state).run() else 1


def _unlock(args, settings):
    """Asks by itself, so that it works on a terminal too; the keeper only keeps."""
    before = condition = keys.condition(settings)
    if condition in ("none", "missing"):
        keys.host_key(settings)                 # says why
    if condition == "locked":
        if not watching.Sessions().open():
            raise KeyNotAvailable("nobody is logged in, so the key stays locked")
        path = next(p for p in settings.key_files() if keys.has_passphrase(p))
        for attempt in range(keeper.ATTEMPTS):
            passphrase = signing.ask(f"boundvault: passphrase of the host key {path}, to unlock "
                                     "it:", not args.json)
            try:
                keeper.unlock(path, passphrase)
                break
            except NoPassphrase as exc:
                if attempt + 1 == keeper.ATTEMPTS:
                    raise
                print(f"boundvault: {exc}", file=sys.stderr)
        condition = "unlocked"
    if args.json:
        reporting.show({"result": "ok", "error": "", "key": condition,
                        "changed": condition != before})
    else:
        print({"open": "this computer's key has no passphrase, so it is always open",
               "unlocked": "this computer's key is unlocked until you log out or run "
                           "'boundvault lock'"}[condition])
    return 0


def _lock(args, settings):
    changed = keeper.lock(settings.state)
    if args.json:
        reporting.show({"result": "ok", "error": "", "changed": changed})
    else:
        print("this computer's key is locked. What is published stays until its drive goes"
              if changed else "this computer's key was not unlocked")
    return 0


def _launch(args, settings):
    if not args.wait:
        try:
            launching.launch(args.mountpoint, settings, args.expect)
        except NotSealed:
            pass                            # any drive may be offered (6.2)
        return 0
    record = launching.launch_and_wait(args.mountpoint, settings, args.timeout, args.expect)
    report = record["report"]
    result = reporting.result(report["bundles"], report["actions"] + report["hooks"],
                              report.get("locked", []))
    if args.json:
        reporting.show({"result": result, "error": "", "target": target.known(),
                        "id": record["identity"],
                        "mountpoint": record["mountpoint"],
                        **{k: report[k] for k in ("signer", "sequence", "bundles", "actions",
                                                  "hooks")}, "locked": report.get("locked", []),
                        "older_than": report.get("older_than"),
                        "kept": report.get("kept", [])})
        return reporting.STATUS[result]
    print(f"drive {record['identity']}: signed by {report['signer']}")
    if report.get("older_than"):
        print(f"  WARNING: {seen.warning(report['older_than'])}")
    _show_bundles(report["bundles"], "published")
    _show_locked(report.get("locked", []), "opened")
    _show_kept(report.get("kept", []))
    for action in report["actions"]:
        print(f"  action {action['name']}: " + (action["error"] or (
            "done" if action["status"] == 0 else "nothing to run at arrival"
            if action["registered"] else "not registered here")))
    for hook in report["hooks"]:
        if hook["error"]:
            print(f"  hook: {hook['error']}")
    _warn_of_target()
    return reporting.STATUS[result]


def _action(args, settings):
    if args.what == "list":
        if args.json:
            reporting.show([{"name": a.name, "problem": a.problem, **a.table()}
                            for a in settings.actions.values()])
        else:
            for action in settings.actions.values():
                print(f"{action.name}: {action.problem or 'registered'}")
        return 0
    if args.what == "remove":
        found = actions.remove(settings.action_folder, args.name)
        print(f"action {args.name} {'removed' if found else 'was not registered'}")
        return 0
    actions.add(settings.action_folder, args.name, _json_input())
    print(f"action {args.name} registered")
    return 0


def _locked(args, settings):
    folder = settings.locked_folder
    if args.what == "list":
        if args.json:
            reporting.show([locked.describe(one) for one in settings.locked.values()])
        else:
            for one in settings.locked.values():
                print(f"{one.name}: " + (one.problem or f"{one.path}, opened with key {one.key} "
                                         f"as {one.dest}" + ("" if os.path.exists(one.path) else
                                                             "; the encrypted file is missing")))
        return 0
    if args.what == "remove":
        found = locked.remove(folder, args.name)
        print(f"locked file {args.name} " + (
            f"removed; {settings.locked[args.name].path or 'its encrypted file'} is still there"
            if found else "was not registered"))
        return 0
    if args.what in ("write", "check"):
        return (_locked_write if args.what == "write" else _locked_check)(args, settings)
    changed = locked.add(folder, args.name, _json_input(), args.replace)
    if args.json:
        reporting.show({"result": "ok", "error": "", "name": args.name, "changed": changed})
    else:
        print(f"locked file {args.name} " + ("registered" if changed else "was registered so"))
    return 0


def _locked_write(args, settings):
    one = locked.find(settings.locked, args.name)
    replaced = locked.write(one, settings.state, _content(args.file, locked.MAX_CONTENT),
                            args.replace)
    if args.json:
        reporting.show({"result": "ok", "error": "", "name": one.name, "file": one.path,
                        "replaced": replaced,
                        "previous": locked.previous(one.path) if replaced else ""})
        return 0
    print(f"encrypted as {one.path}")
    if replaced:
        print(f"the one before is {locked.previous(one.path)}. Delete it when the new one is in "
              "use, above all if the old one leaked")
    if args.file not in (None, "-"):
        print(f"{args.file} is still there, readable. Before you delete it, try the encrypted one:"
              f"\nboundvault locked check {one.name} --against {args.file} MOUNTPOINT")
    return 0


def _locked_check(args, settings):
    one = locked.find(settings.locked, args.name)
    locked.written(one)
    expected = None if args.against is None else _content(args.against, locked.MAX_FILE)
    _, opened, failure = _open_drive(args.mountpoint, settings)
    contents = _contents(opened)
    if one.key not in locked.brought(contents):
        if failure:
            raise KeyNotAvailable(failure)
        bad = [f.entry.name for f in opened.bundles if f.addressed and f.problem]
        if bad:
            raise Incomplete(f"not known: bundle {', '.join(bad)} cannot be opened")
    locked.check(one, contents, expected)
    if args.json:
        reporting.show({"result": "ok", "error": "", "name": one.name,
                        "compared": expected is not None})
    else:
        print(f"locked file {one.name} opens with this drive"
              + (", and has the same contents" if expected is not None else ""))
    return 0


def _version(args, _settings):
    if args.json:
        reporting.show({"version": __version__, "features": list(reporting.FEATURES)})
    else:
        print(f"boundvault {__version__}\nfeatures: {' '.join(reporting.FEATURES)}")
    return 0


def _udevmon(args, _settings):
    install = args.what == "install"
    done = [lambda: target.change(install, args.dry_run),
            lambda: launching.udevmon_action(install, config=args.config, dry_run=args.dry_run)]
    if not install and not shutil.which("udevmon"):
        print("udevmon is not installed: its action, if there is one, stays")
        done.pop()
    if install:
        launching.check_udevmon(args.config)
    for step in done if install else reversed(done):    # never the action without the target
        print(step())
    return 0


def _cleanup(args, settings):
    if args.drive:
        return 0 if serving.cleanup_drive(settings, args.drive) else 1
    clean = serving.cleanup(settings)
    came = state.Runtime(settings.state).locked_drives()
    print("some things could not be withdrawn" if not clean else
          "withdrawn. A drive that came in meanwhile is in use" if came else "nothing is published")
    return 0 if clean else 1


def _stop(args, settings):
    meant = serving.stop(settings, args.mountpoint, args.expect)
    present, shown = _published(settings)[0], []
    for identity, key in meant.items():
        left = present.get(key)
        shown.append({"id": identity, "left": left and {
            k: left[k] for k in ("files", "variables", "ssh_keys")}})
    left = any(found["left"] is not None for found in shown)
    result = "incomplete" if left else "ok"
    if args.json:
        reporting.show({"result": result, "error": "some things could not be withdrawn"
                        if left else "", "drives": shown})
        return reporting.STATUS[result]
    for found in shown:
        print(f"drive {found['id']}: " + ("some things could not be withdrawn, see 'boundvault "
                                          "status'" if found["left"] is not None else "not in use"))
    return reporting.STATUS[result]


def _seal_now(record):
    """What the drive has instead of the header in use: "same", "other", "gone" if nothing is
    sealed on it any more, None if not known."""
    return child.bounded(lambda: _compare_header(record), None)


def _compare_header(record):
    used = record.get("report", {}).get("header")
    if not used or not serving.alive(record) or \
            (watching.mount(record["mountpoint"]) or [])[:2] != record["mount"][:2]:
        return None
    try:
        folder = drive.open_folder(record["mountpoint"])
        try:
            return "same" if serving.digest(drive.read_header(folder)) == used else "other"
        finally:
            os.close(folder)
    except NotSealed:
        return "gone"
    except (Refused, OSError):
        return None


def _published(settings):
    """({key: drive} of all that have something to undo, as `status --json` shows them; why
    the SSH keys are not known)."""
    runtime = state.Runtime(settings.state)
    with runtime.shared() as shared:
        places, drives = shared.state["places"], shared.state["drives"]
        shared.report_keys()
        unknown = shared.keys_problem()
        ssh_keys, everything = shared.keys["keys"].values(), sorted(shared.drives())
    result = {}
    for key in everything:
        lock = runtime.try_drive(key)
        if lock is not None:
            os.close(lock)
        record = drives.get(key, {})
        report = record.get("report", {})
        mine = [p.partition(":")[::2] for p, owner in places.items() if owner == key]
        seal = _seal_now(record) if record and lock is None else None
        result[key] = {
            "id": record.get("identity"), "mountpoint": record.get("mountpoint"),
            "running": lock is None, "ready": report.get("done", False),
            "signer": report.get("signer"), "sequence": report.get("sequence"),
            "older_than": report.get("older_than"),
            "sealed_again": seal and seal == "other", "seal_gone": seal and seal == "gone",
            "problem": report.get("problem", ""), "bundles": report.get("bundles", []),
            "actions": report.get("actions", []), "hooks": report.get("hooks", []),
            "locked": report.get("locked", []),
            "files": [n for kind, n in mine if kind == "file"],
            "variables": [n for kind, n in mine if kind == "env"],
            "kept": report.get("kept", []) if lock is None else [],
            "ssh_keys": [e["public"] for e in ssh_keys if key in e["drives"]]}
    return result, unknown


def _warn_of_target():
    if not target.known():
        print(f"  note: systemd does not know {target.NAME}, so at shutdown programs may lose "
              "their\n  credentials too early: run 'boundvault udevmon install'")


def _watch():
    """A line of JSON at once and at every change, until nobody reads them."""
    observer, changed = observing.Observer(sys.stdout.fileno()), ["start"]
    try:
        while changed:
            print(json.dumps({"changed": changed}), flush=True)
            changed = observer.changes()
    except BrokenPipeError:
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())  # for the last flush
    finally:
        observer.close()
    return 0


def _status(args, settings):
    if args.watch:
        return _watch()
    (drives, unknown), wrong = _published(settings), ""
    drives, loaded = list(drives.values()), None
    try:
        loaded = config.load()
    except (Refused, OSError) as exc:
        wrong = str(exc)
    try:
        mounted = drive.mounted()
        others = idle.drives(settings, {state.drive_key(d["id"]) for d in drives if d["id"]},
                             mounted)
    except Refused:
        mounted, others = (), None
    labels = {f"{one.serial}:{one.fs_uuid}": one.label for one in mounted}
    names = source.names(loaded.seal_source) if loaded else {}
    for found in drives:
        found["label"] = labels.get(found["id"]) or None
    for found in (*drives, *(others or ())):
        found["name"] = names.get(found["id"])
    key = keys.condition(loaded) if loaded else None
    asks = keeper.program(loaded, manager_environment()) if loaded else ""
    if args.json:
        reporting.show({"drives": drives, "others": others, "configuration": wrong,
                        "ssh_keys_problem": unknown, "target": target.known(),
                        "key": key, "askpass": asks or None,
                        "automatic": launching.automatic()})
        return 0
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        _show_status(drives, others, wrong)
        if key in ("locked", "unlocked"):
            print(f"this computer's key is {key}" + (": 'boundvault unlock' asks for its "
                                                     "passphrase" if key == "locked" else ""))
            if not asks:
                print("  note: no program was found that asks for it when a drive comes: set "
                      "[host] askpass in config.toml")
    print(reporting.plain(out.getvalue()), end="")
    return 0


def _called(found):
    name = f"{found['name']}, " if found["name"] else ""
    return name + (found["id"] or "without an identity")


def _show_status(drives, others, wrong):
    if wrong:
        print(f"the configuration cannot be used, so no drive can start: {wrong}")
    if not drives:
        print("nothing is published")
    for found in drives:
        print((f"drive {_called(found)} at {found['mountpoint']}" if found["id"]
               else "a drive that has gone")
              + ("" if found["running"] else ": LEFT BEHIND, run 'boundvault cleanup'"))
        if found["signer"]:
            print(f"  signed by {found['signer']}, sequence {found['sequence']}")
        if found["older_than"]:
            print(f"  WARNING: {seen.warning(found['older_than'])}")
        if found["sealed_again"]:
            print("  SEALED AGAIN since then. To use the new contents: "
                  f"boundvault {shlex.quote(found['mountpoint'])}")
        if found["seal_gone"]:
            print("  NOTHING IS SEALED ON IT any more. What it brought stays until it is unplugged, "
                  f"or until:\n  boundvault stop {shlex.quote(found['mountpoint'])}")
        if found["running"] and not found["ready"]:
            print("  not ready yet")
        for name in found["files"]:
            print(f"  file {name}")
        for name in found["variables"]:
            print(f"  variable {name}")
        _show_kept(found["kept"])
        for public in found["ssh_keys"]:
            print(f"  SSH key {public[:30]}...")
        for bundle in found["bundles"]:
            if bundle["problem"]:
                print(f"  bundle {bundle['name']}: {bundle['problem']}")
            elif bundle["state"] == "other-computer":
                print(f"  bundle {bundle['name']}: not for this computer")
        if found["problem"]:
            print(f"  {found['problem']}: it is looked for again while the drive is in")
        for one in found["locked"]:
            if one["problem"]:
                print(f"  locked file {one['name']}: {one['problem']}")
        for action in found["actions"]:
            print(f"  action {action['name']}: " + (action["error"] or (
                "registered" if action["registered"] else "not registered here")))
        for hook in found["hooks"]:
            if hook["error"]:
                print(f"  hook: {hook['error']}")
    for found in others or ():
        print(f"drive {_called(found)} at {found['mountpoint']} is not in "
              f"use: {found['problem']}" + (f"\n  {found['advice']}" if found["advice"] else ""))
    if others is None:
        print("which other drives are in is not known: lsblk gave no usable list")
    if drives:
        _warn_of_target()


def _gui(args, _):
    from .gui import launcher
    if args.menu_entry:
        path = launcher.desktop_path()
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as file:
            file.write(launcher.desktop_file())
        print(f"written: {path}")
        return 0
    if problem := launcher.problem():
        raise Refused(problem)
    return launcher.run()


def _drive_key(text):
    if not re.fullmatch(r"[0-9a-f]{16}", text):
        raise argparse.ArgumentTypeError("not a drive key")
    return text


def _command(commands, name, summary, description):
    """A subcommand: `summary` is its line in the list, `description` its own help."""
    return commands.add_parser(name, help=summary, description=description)


def build_parser():
    """The whole command line. Building it reads and changes nothing."""
    parser = argparse.ArgumentParser(prog="boundvault", description=(
        "Credentials on a removable drive, signed by you and opened only by chosen hosts."))
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}",
                        help="show the version and exit")
    commands = parser.add_subparsers(dest="command", required=True, metavar="COMMAND")
    seal = _command(commands, "seal", "write a drive's bundles and sign them", (
        "Encrypt what the source folder lists for this drive, sign it, write it and read it back. "
        "Do not pull the drive before the command says that it is sealed."))
    seal.set_defaults(run=_seal)
    folder = _command(commands, "source", "show or change what the drives are sealed from",
                      "Show or change the source folder. No secret is shown.")
    does = folder.add_subparsers(dest="what", required=True, metavar="WHAT")
    showing = _command(does, "show", "hosts, bundles and drives, and which must be sealed", (
        "Show the computers, bundles and drives of the source folder, and which drives must be "
        "sealed again and why."))
    showing.add_argument("--drive", metavar="MOUNTPOINT",
                         help="also look at the drive mounted there")
    applying = _command(does, "apply", "list drives and choose what they carry, read as a "
                        "JSON list of steps from standard input: drive-add, drive-set, "
                        "drive-remove", (
                            "Change the drives of the source folder. The steps are a JSON list on "
                            "standard input, and all of them are made or none. No drive is "
                            "written: seal it afterwards."))
    dropping = _command(does, "remove", "take a drive off the list, which changes nothing on it", (
        "Take a drive off the list of the source folder, such as one that is lost or not to be "
        "used any more. Nothing on the drive changes, and your computers still accept it. If you "
        "have it, delete its folder 'boundvault', or format it."))
    dropping.add_argument("name", metavar="NAME", help="name of the drive, as 'source show' says")
    encrypts = _command(does, "encrypt", "encrypt the secrets of the source folder with a "
                        "passphrase", (
                            "Write an encrypted file beside each readable secret of the source "
                            "folder and compare the two. The first time it makes the folder's key "
                            "and asks for a new passphrase. Nothing is deleted, unless you say so "
                            "in a second call."))
    encrypts.add_argument("--delete-readable", action="store_true",
                          help="compare once more, then delete the readable files")
    putting = _command(does, "put", "store a secret in a bundle, without the passphrase", (
        "Store a file or standard input as a secret of a bundle. In an encrypted source folder it "
        "is encrypted, and no passphrase is needed."))
    putting.add_argument("bundle", metavar="BUNDLE", help="name of the bundle")
    putting.add_argument("name", metavar="NAME", help="what 'source' in its bundle.toml says")
    putting.add_argument("file", metavar="FILE", nargs="?",
                         help="what to store (default: standard input)")
    putting.add_argument("--replace", action="store_true", help="replace the one that is there")
    making = _command(does, "new-key", "make a key that unlocks files on a computer", (
        "Make an unlocking key and put it into a bundle of the encrypted source folder. It shows "
        "the public half, which files are encrypted with. The private half is never readable on "
        "the disk."))
    making.add_argument("name", metavar="NAME", help="name of the key")
    making.add_argument("bundle", metavar="BUNDLE",
                        help="the bundle that brings it, made if there is none")
    for command in (encrypts, putting, making):
        command.add_argument("--source", metavar="DIR",
                             help="source folder (default: [seal] source)")
        command.set_defaults(key=None)
    for command in (seal, showing, applying, dropping):
        command.add_argument("--source", metavar="DIR",
                             help="source folder (default: [seal] source)")
        command.add_argument("--key", metavar="FILE",
                             help="SSH signing key (default: [seal] key)")
    for command in (seal, applying, dropping):
        command.add_argument("--dry-run", action="store_true",
                             help="check everything, write nothing")
    folder.set_defaults(run=_source)
    inspect = _command(
        commands, "inspect", "verify a drive and list what this computer could open", (
            "Verify a drive's signature and list by name what this computer could open. Nothing "
            "is published and nothing is written."))
    inspect.add_argument("--signers", metavar="FILE", help="trusted signers "
                         "(default: allowed_signers in the configuration folder)")
    inspect.set_defaults(run=_inspect)
    serve = _command(
        commands, "serve", "publish a drive's contents until it goes (stays running)", (
            "Publish a drive's contents, run the programs that wait for it, and withdraw "
            "everything when it goes. This is the service that 'start' starts."))
    serve.add_argument("--notify", action="store_true", help="show problems on the desktop too")
    serve.add_argument("--drive", metavar="KEY", type=_drive_key,
                       help="refuse any other drive (used by systemd)")
    serve.set_defaults(run=_serve)
    unlock = _command(commands, "unlock", "ask for the host key's passphrase now", (
        "Ask for the passphrase of this computer's key, and keep the key open until the logout "
        "or 'boundvault lock'. Drives that wait for it are opened. Without this command the "
        "first drive that needs the key asks."))
    unlock.add_argument("--json", action="store_true", help="print JSON; ask only in a window")
    unlock.set_defaults(run=_unlock)
    lock = _command(commands, "lock", "forget the unlocked host key", (
        "Forget this computer's key until its passphrase is given again. What is published "
        "stays until its drive goes."))
    lock.add_argument("--json", action="store_true", help="print JSON")
    lock.set_defaults(run=_lock)
    own = _command(commands, "host-key", "give this computer's key a passphrase",
                   "Give the file of this computer's key a passphrase, or another one.")
    does = own.add_subparsers(dest="what", required=True, metavar="WHAT")
    protects = _command(does, "encrypt", "give the host key a passphrase, or change it", (
        "Encrypt the file of the host key with a new passphrase. If it has one, that is asked "
        "for first. The readable key stays beside it until you delete it in a second call. "
        "Drives need no new seal."))
    protects.add_argument("--delete-readable", action="store_true",
                          help="compare, then delete the readable copy of the key")
    protects.add_argument("--json", action="store_true", help="print JSON; ask only in a window")
    protects.set_defaults(run=_host_key)
    keep = _command(commands, "keeper", "keep the unlocked host key (stays running)", (
        "Ask for the passphrase of this computer's key when a drive needs it, and open bundles "
        "until the logout. This is the service that drives and 'unlock' start."))
    keep.set_defaults(run=_keeper)
    launch = _command(commands, "start", "start a drive's service and return; "
                      "'boundvault /MOUNTPOINT' does the same", (
                          "Start the service of a drive and return. A drive that boundvault did "
                          "not seal is ignored without a message. If the drive is served "
                          "already, its service looks at it again."))
    launch.add_argument("--wait", action="store_true",
                        help="until it has published everything and run the actions")
    launch.add_argument("--timeout", type=int, default=180, metavar="SECONDS",
                        help="how long to wait (default 180)")
    launch.set_defaults(run=_launch)
    stop = _command(commands, "stop", "withdraw what one drive has published", (
        "Stop the service of the drive that is mounted there and withdraw what it has "
        "published. The drive stays mounted, and is used again after 'start' or the next time "
        "it is mounted. It works with a broken configuration too."))
    stop.set_defaults(run=_stop)
    status = _command(commands, "status", "show what is published",
                      "Show by name what each drive has published on this computer now.")
    status.add_argument("--watch", action="store_true", help=(
        "instead, print a line of JSON whenever something may have changed, until nobody reads "
        "it any more"))
    status.set_defaults(run=_status)
    action = _command(commands, "action", "what the actions named by drives run here",
                      "Register the programs that the actions named by drives run here.")
    whats = action.add_subparsers(dest="what", required=True, metavar="WHAT")
    add = _command(whats, "add", "register or replace one, read as JSON from standard "
                   "input: arrived, withdrawing, timeout", (
                       "Register an action, or replace it. Standard input has a JSON table with "
                       "'arrived', 'withdrawing' or both, each a list with a program's absolute "
                       "path and its arguments, and optionally 'timeout' in seconds."))
    listing = _command(whats, "list", "show the registered ones", "Show the registered actions.")
    removing = _command(whats, "remove", "forget one",
                        "Forget an action. It is no error if there is none.")
    for command in (add, removing):
        command.add_argument("name", metavar="NAME", help="the action, as drives name it")
    action.set_defaults(run=_action)
    lockeds = _command(commands, "locked", "files that stay encrypted here until a drive "
                       "brings their key", (
                           "Files that stay encrypted on this computer and can be read only while "
                           "a drive is in that brings their unlocking key."))
    whats = lockeds.add_subparsers(dest="what", required=True, metavar="WHAT")
    registering = _command(whats, "add", "register one, read as JSON from standard input: key, "
                           "recipient, file, dest", (
                               "Register a file. Standard input has a JSON table: 'key', the "
                               "unlocking key's name; 'recipient', its public half; 'file', where "
                               "the encrypted file is; 'dest', where it is to appear below "
                               "$XDG_RUNTIME_DIR/boundvault. The same again changes nothing."))
    registering.add_argument("--replace", action="store_true",
                             help="replace a different registration of this name")
    known = _command(whats, "list", "show the registered ones", "Show the registered files.")
    forgetting = _command(whats, "remove", "forget one; its encrypted file stays", (
        "Forget a registration. The encrypted file stays. It is no error if there is none."))
    writing = _command(whats, "write", "encrypt a file or standard input, without a drive", (
        "Encrypt a file or standard input as a registered file. Needs no drive and no passphrase. "
        "The original is not changed."))
    checking = _command(whats, "check", "try the encrypted file with the drive that is in", (
        "Open the encrypted file with the drive's key, as when the drive arrives, and say "
        "whether that works. Nothing is published."))
    for command in (registering, forgetting, writing, checking):
        command.add_argument("name", metavar="NAME", help="how this computer calls the file")
    writing.add_argument("file", metavar="FILE", nargs="?",
                         help="what to encrypt (default: standard input)")
    writing.add_argument("--replace", action="store_true",
                         help="replace the encrypted file, and keep the old one as FILE.previous")
    checking.add_argument("--against", metavar="FILE",
                          help="also compare with this file, or with standard input: -")
    checking.add_argument("mountpoint", metavar="MOUNTPOINT", help="where the drive is mounted")
    lockeds.set_defaults(run=_locked)
    version = _command(commands, "version", "show the version and the feature names", (
        "Show the version and the names of its features, for programs to test."))
    version.set_defaults(run=_version)
    for command in (seal, showing, applying, dropping, encrypts, putting, making, registering, known,
                    writing, checking, inspect, launch, stop, status, listing, version):
        command.add_argument("--json", action="store_true", help="print JSON for programs")
    cleanup = _command(commands, "cleanup", "withdraw everything now", (
        "Stop the services of all drives and withdraw everything that is published. It works "
        "with a broken configuration too."))
    cleanup.add_argument("--drive", metavar="KEY", type=_drive_key,
                         help="only what an ended service of this drive left (used by systemd)")
    cleanup.set_defaults(run=_cleanup)
    window = _command(commands, "gui", "open the window", (
        "Open a window that shows the state of your sticks and seals them. It needs GTK 3 and "
        "PyGObject; nothing else does."))
    window.add_argument("--menu-entry", action="store_true",
                        help="only add it to the applications menu of the desktop")
    window.set_defaults(run=_gui)
    udevmon = _command(commands, "udevmon", "let udevmon start the services; also installs "
                       f"or removes {target.NAME}", (
                           "Have udevmon run boundvault for every drive that is mounted, and "
                           f"install {target.NAME}, or take both away."))
    udevmon.add_argument("what", choices=("install", "remove"), help="what to do")
    udevmon.add_argument("--dry-run", action="store_true", help="show the change, make none")
    udevmon.add_argument("--config", metavar="FILE", help="udevmon's configuration file")
    udevmon.set_defaults(run=_udevmon)
    seal.add_argument("--progress", action="store_true",
                      help="tell each step as a line of JSON on standard error; needs --json")
    seal.add_argument("--expect", metavar="SERIAL:UUID", action="append",
                      help="do nothing if another drive is mounted there; one for each MOUNTPOINT")
    seal.add_argument("mountpoint", metavar="MOUNTPOINT", nargs="+",
                      help="where the drive is mounted; several are sealed in one go")
    for command in (launch, stop):
        command.add_argument("--expect", metavar="SERIAL:UUID",
                             help="do nothing if another drive is mounted there")
    for command in (inspect, serve, launch, stop):
        command.add_argument("mountpoint", metavar="MOUNTPOINT", help="where the drive is mounted")
    return parser


_ANYWAY = "cleanup", "gui", "keeper", "lock", "status", "stop", "version"


def main(argv=None):
    """Run one command and return its exit status: 0 done, 2 wrong usage, 130 interrupted,
    others as in `reporting.STATUS`."""
    argv = sys.argv[1:] if argv is None else argv
    if argv and argv[0].startswith("/"):    # as udevmon and others call it
        argv = ["start", *argv]
    parser = build_parser()
    args = parser.parse_args(argv)
    as_json = getattr(args, "json", False)
    if args.command == "start" and as_json and not args.wait:
        parser.error("start --json needs --wait")
    if args.command == "seal":
        if args.progress and not as_json:
            parser.error("seal --progress needs --json")
        if args.expect and len(args.expect) != len(args.mountpoint):
            parser.error("seal --expect must be given once for each MOUNTPOINT")
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))    # no secrets in core dumps
    try:
        # What undoes and shows must work whatever is wrong with the configuration.
        settings = config.folders() if args.command in _ANYWAY else config.load()
        signing.chosen_askpass = settings.askpass
        return args.run(args, settings)
    except Refused as exc:
        sys.stdout.flush()
        if as_json:
            reporting.show({"result": exc.result, "error": str(exc)})
        print(f"boundvault: {exc}", file=sys.stderr)
        return exc.status
    except OSError as exc:
        message = f"{exc.filename or 'system error'}: {exc.strerror}"
        if as_json:
            reporting.show({"result": "failed", "error": message})
        print(f"boundvault: {message}", file=sys.stderr)
        return 1
    except batch.Cancelled as exc:
        word, message = _failure(exc)
        if as_json:
            reporting.show({"result": word, "error": message})
        print(f"boundvault: {message}", file=sys.stderr)
        return exc.status
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    sys.exit(main())
