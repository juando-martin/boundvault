# SPDX-License-Identifier: GPL-3.0-or-later
"""One drive's service, from its arrival to its departure (6)."""
import contextlib
import hashlib
import os
import signal
import time

from . import (NotSealed, OtherDrive, Refused, actions, child, config, drive, files, header, keeper, keys,
               locked, notices, opening, seen, signing, state, watching)
from .desktop import Desktop, for_programs, is_stopping
from .notices import log, problem
from .publishing import Publisher
from .watching import Departed, LoggedOut, Watch


def alive(record):
    """Whether the service that wrote this record still runs. The drive's lock
    may also be held by a cleanup, or by a service that has not recorded itself."""
    return child.start_time(record["pid"]) == record["started"]


#: Seconds between two looks for a host key that was not available, or tries to undo.
RETRY = 15
#: Seconds that a file of trusted signers may be without ours: an editor may just be
#: writing it.
DOUBT = 2
#: Seconds after an arrival in which the desktop may still change its SSH agent.
FOLLOW = 60


def fingerprint(raw, settings):
    """What an arrival was made from: the header and this computer's settings."""
    known = repr(settings) + (repr(settings.locked) if settings.locked else "")
    return hashlib.sha256(raw + known.encode()).hexdigest()


def up_to_date(report, settings):
    """Whether the locked files are still those that this report speaks of."""
    return all(name in settings.locked and locked.stamp(settings.locked[name]) == stamp
               for name, stamp in report.get("stamps", {}).items())


def unfinished(report):
    """Whether something could not be published that another try may publish."""
    return bool(report.get("problem")) or any(
        one.get("state") == "partly" for one in report.get("bundles", ())) or any(
        one.get("problem") for one in report.get("locked", ()))


def digest(raw):
    """Of a drive's header, to tell later whether it was sealed again."""
    return hashlib.sha256(raw).hexdigest()


def in_use(persistent, identity):
    """Whether a service of this computer serves the drive now, None if not known."""
    try:
        with state.Runtime(persistent).shared() as shared:
            record = shared.state["drives"].get(state.drive_key(identity))
    except (Refused, OSError):
        return None
    return bool(record) and alive(record) and not record["leaving"]


def _why_left(record, back="recovered"):
    """The reason to give for a drive whose service died: only now can anyone
    be told that it has gone."""
    if record and watching.mount(record["mountpoint"]) != record["mount"]:
        return "unmounted"
    return back


class _SignerGone(Exception):
    """Found while a program runs, whose own failures are Refused."""


class Service:
    """One drive from its arrival to its departure, in this process.

    `expected` is the drive's key as the launcher saw it. Another drive is refused, since
    systemd would clean up for the wrong one."""
    def __init__(self, mountpoint, settings, expected=None):
        self.settings = settings
        self.runtime = state.Runtime(settings.state)
        self.runtime.need_memory()
        self.watch = Watch(mountpoint, os.path.join(self.runtime.folder, "state"))
        self.mountpoint = self.watch.mountpoint
        os.chdir("/")                       # never keep the drive from being unmounted
        self.identity = drive.identity(self.mountpoint)
        self.key = state.drive_key(self.identity)
        if expected not in (None, self.key):    # our ExecStopPost= is for the other one
            self.watch.close()
            raise Refused(f"another drive is mounted at {self.mountpoint} by now")
        self.watch.recognise = lambda: drive.identity(self.mountpoint) == self.identity
        self.desktop = Desktop(self.watch, settings.wait)
        self.publisher = self._publisher()
        self.raw = None
        self.signers = None                 # which version of allowed_signers trusted it
        self.doubt = None                   # since when another version does not
        self.key_problem = ""               # why the host key is missing
        self.wanted = ()                    # the actions that the header names
        self.again = 0
        self.reason = "mounted"
        self.report = {}
        self.retry = None                   # when to look for the host key again; None: it is here
        self.undo_at = None                 # when to try again to undo old things
        self.follow_until = 0               # how long to look for another SSH agent
        self.old = None                     # the desktop's variables before a logout

    def _publisher(self):
        return Publisher(self.runtime, self.key, lambda: self.desktop.wait())

    # -- one service per drive ---------------------------------------------------
    def _lock(self):
        """The drive's lock, or None when the service that has it already
        serves this same mount; it is then told to look again (6.1)."""
        while True:
            lock = self.runtime.try_drive(self.key)
            if lock is not None:
                self.runtime.own(lock)
                return lock
            with self.runtime.shared() as shared:
                record = shared.state["drives"].get(self.key)
                if record and record["mount"] == self.watch.mount and alive(record) \
                        and not record["leaving"]:
                    record["again"] += 1
                    shared.save()
                    return None
            self.watch.wait(0.5, session=False)

    # -- arrival -------------------------------------------------------------------
    def _open(self, ask=False):
        """The drive with its bundles opened, or with `key_problem` set. `ask`: for something
        that the user did, so a window for the key's passphrase is no surprise."""
        self.signers, self.doubt = files.version(self.settings.signers), None
        signers = signing.private_file(self.settings.signers, "trusted signers",
                                       others_may_read=True)
        opened = opening.load(self.mountpoint, signers, self.identity, self.settings.recipients)
        self.wanted = opened.header.actions
        if any(f.addressed and not f.problem for f in opened.bundles) or self._hooks("arrived"):
            self.desktop.settle()
        try:
            opening.decrypt(opened, lambda: keys.host_key(
                self.settings, self.desktop.wait, str(self.identity) if ask else None))
            self.retry, self.key_problem = None, ""
        except Refused as exc:
            self.key_problem = str(exc)
            for found in opened.bundles:
                if found.addressed and not found.problem:
                    found.problem = "key not available"
            if self.retry is None and not self._has_all():
                problem(f"{exc}; its bundles are opened when it is")
            self.retry = time.monotonic() + RETRY
        for found in opened.bundles:
            if found.problem and found.problem != "key not available":
                problem(f"bundle {found.entry.name}: {found.problem}")
        return opened

    def _has_all(self):
        """Whether the host key was there when this arrival's contents were published."""
        return bool(self.report) and not self.report["problem"]

    def _hooks(self, when):
        """The computer's own hooks, then the actions that the drive names."""
        result = [("hook", h.run, h.timeout) for h in self.settings.hooks
                  if h.when == when and (not h.drives or str(self.identity) in h.drives)]
        for name in self.wanted:
            action = self.settings.actions.get(name)
            if action and getattr(action, when):
                result.append((f"action {name}", getattr(action, when), action.timeout))
        values = {"drive_id": str(self.identity), "mountpoint": self.mountpoint,
                  "runtime": self.runtime.folder}
        return [{"name": name, "run": list(run), "timeout": timeout, "values": values,
                 "told": False} for name, run, timeout in result]

    def _look_up_actions(self, names):
        results = []
        for name in names:
            action = self.settings.actions.get(name)
            if action is None:                      # normal: it is for another computer
                log(f"action {name} is not registered here")
            elif action.problem:
                problem(f"action {name}: {action.problem}")
            results.append({"name": name, "registered": action is not None, "status": None,
                            "error": action.problem if action else ""})
        return results

    def _arrive(self):
        self.report = {}
        with self.runtime.shared() as shared:
            before = shared.state["drives"].get(self.key, {})
            old, self.again = before.get("hooks", []), before.get("again", 0)
            shared.state["drives"][self.key] = {
                "identity": str(self.identity), "mountpoint": self.mountpoint,
                "mount": self.watch.mount, "pid": os.getpid(),
                "started": child.start_time(os.getpid()), "again": self.again,
                "leaving": False,
                "hooks": old, "report": {}}
            shared.save()
        opened = self._open(ask=True)
        self.raw = opened.raw
        log(f"drive {self.identity}: signed by {opened.signer}, sequence {opened.header.sequence}")
        older = seen.note(self.settings.state, self.identity, opened.header.sequence)
        if older:
            problem(f"drive {self.identity}: {seen.warning(older)}")
        self.report = {"from": fingerprint(opened.raw, self.settings), "signer": opened.signer,
                       "sequence": opened.header.sequence, "older_than": older,
                       "bundles": opening.describe(opened),
                       "actions": self._look_up_actions(opened.header.actions), "hooks": [],
                       "header": digest(opened.raw), "problem": self.key_problem,
                       "kept": [], "locked": [], "stamps": {}, "done": False, "again": self.again}
        self._publish(opened)
        with self.runtime.shared() as shared:       # due from now on, also after a crash
            self.watch.check()
            if self.key not in shared.state["drives"]:
                return                              # as `_changed` finds too
            new = self._hooks("withdrawing")
            dropped = [h for h in old if {**h, "told": False} not in new]
            self.report["kept"] = self.publisher.kept(shared)
            shared.state["drives"][self.key].update(hooks=dropped + new, report=self.report)
            shared.save()
        if dropped:                                 # this seal does not name them any more
            self.publisher.run_withdrawing("stopped", only=len(dropped))
        self.follow_until = time.monotonic() + FOLLOW
        self._run_arrived()
        self.report["done"] = True
        self._save_report()

    def _save_report(self):
        with self.runtime.shared() as shared:
            if self.key not in shared.state["drives"]:
                return                      # a cleanup removed a damaged record: see `_changed`
            self.report["kept"] = self.publisher.kept(shared)
            shared.state["drives"][self.key]["report"] = self.report
            shared.save()

    def _note_kept(self, shared):
        """Another drive took or changed what we have too, or stopped doing so."""
        kept = self.publisher.kept(shared)
        if kept != self.report["kept"] and self.key in shared.state["drives"]:      # saving wakes every service
            self.report["kept"] = kept
            shared.state["drives"][self.key]["report"] = self.report
            shared.save()

    def _check_all(self):
        """For `child.check` while a program runs that may take long."""
        child.check = self.watch.check          # for the programs that check the signer
        try:
            self.watch.check()
            self._check_signer(False)
        except Refused as exc:
            raise _SignerGone(str(exc)) from None
        finally:
            child.check = self._check_all

    def _run_arrived(self):
        hooks = self._hooks("arrived")
        environment = for_programs() if hooks else None
        for hook in hooks:
            self.watch.check()
            entry = next((a for a in self.report["actions"] if hook["name"] == f"action {a['name']}"),
                         None)
            if entry is None:
                entry = {"program": hook["run"][0], "status": None, "error": ""}
                self.report["hooks"].append(entry)
            child.check = self._check_all
            try:
                child.run_hook(actions.expand(hook["run"], {**hook["values"],
                                                            "reason": self.reason}),
                               hook["timeout"], env=environment)
                entry["status"] = 0
            except Refused as exc:
                entry.update(status=getattr(exc, "code", None), error=str(exc))
                problem(f"arrived {hook['name']}: {exc}")
            except _SignerGone as exc:
                raise Refused(str(exc)) from None
            finally:
                child.check = self.watch.check

    def _publish(self, opened):
        contents = {f.entry.name: f.content for f in opened.bundles if f.content}
        self.publisher.publish(contents)
        for bundle in self.report["bundles"]:
            if bundle["name"] in self.publisher.problems:
                bundle.update(state="partly",
                              problem="; ".join(self.publisher.problems[bundle["name"]]))
        unlocked = locked.unlock(self.settings.locked, contents)
        self.publisher.unlocked(unlocked)
        self.report["locked"] = [one.describe() for one in unlocked]
        self.report["stamps"] = {one.name: one.stamp for one in unlocked}
        self._undo_old()
        for found in opened.bundles:
            found.content = None                    # no secrets are kept for later

    def _undo_old(self):
        """What cannot be undone now is tried again every RETRY seconds."""
        self.undo_at = None if self.publisher.undo_old() else time.monotonic() + RETRY

    # -- while it is here ------------------------------------------------------------
    def _changed(self):
        """Look at the shared state; True when the drive must be processed
        anew: it was sealed again, or the configuration changed."""
        written = False
        with self.runtime.shared() as shared:
            if self.key not in shared.state["drives"]:
                return True                 # a cleanup removed a damaged record
            record = shared.state["drives"][self.key]
            again, slept = record["again"], record["mount"] != self.watch.mount
            if slept:                       # a new service must find that we serve it
                record["mount"] = self.watch.mount
                shared.save()
            freed = self.publisher.freed(shared.state["places"])
            if not freed:
                self._note_kept(shared)
        called = again != self.again        # somebody ran `start`
        asked = called or slept
        if asked:                           # it may have been sealed elsewhere meanwhile
            self.again = again
            folder = drive.open_folder(self.mountpoint)
            try:
                if drive.read_header(folder) != self.raw:
                    return True
            finally:
                os.close(folder)
            try:
                if config.load() != self.settings:
                    return True
            except Refused as exc:          # no reason to withdraw what works
                problem(f"{exc}; the earlier configuration stays in use")
            written = not up_to_date(self.report, self.settings)
        self._check_signer(asked)
        if self.undo_at is not None and time.monotonic() >= self.undo_at:
            self._undo_old()
        if self.doubt is not None:          # nothing is opened until that is settled
            return False
        moved = time.monotonic() < self.follow_until and self.publisher.agent_moved()
        waiting = self.retry is not None
        failed = called and unfinished(self.report)
        if (freed or moved or written or failed) and not waiting or waiting and (
                called or self._key_is_there()):
            opened = self._open(ask=called)
            if opened.raw != self.raw:
                return True
            if self.key_problem and self._has_all():
                # Locked since then: what is published stays, and this waits for the key.
                with self.runtime.shared() as shared:
                    self._note_kept(shared)
                self._answered()
                return False
            shown = "bundles", "locked", "stamps", "problem"
            before = [self.report[k] for k in shown]
            self.report.update(bundles=opening.describe(opened), problem=self.key_problem)
            self._publish(opened)
            if [self.report[k] for k in shown] != before:       # saving wakes every service
                self._save_report()
            else:
                with self.runtime.shared() as shared:
                    self._note_kept(shared)
        self._answered()
        return False

    def _answered(self):
        """Tell those who ran `start` that the drive was looked at since."""
        if self.report["again"] != self.again:
            self.report["again"] = self.again
            self._save_report()

    def _check_signer(self, asked):
        """Refused if this computer does not trust the drive's signer any more. The file is
        looked at whenever it changed, so that taking a key out of it is enough."""
        version = files.version(self.settings.signers)
        if version is not None and version == self.signers and self.doubt is None and not asked:
            return
        try:
            signer = header.verify(self.raw, signing.private_file(
                self.settings.signers, "trusted signers", others_may_read=True),
                                   self.identity)[1]
        except Refused:
            self.doubt = self.doubt or time.monotonic()
            if asked or time.monotonic() - self.doubt >= DOUBT:
                raise
            return
        self.signers, self.doubt = version, None
        if signer != self.report["signer"]:
            self.report["signer"] = signer
            self._save_report()

    def _key_is_there(self):
        """Look again, now and then, for a host key that was not available."""
        if self.retry is None or time.monotonic() < self.retry and not any(
                keeper.condition(path) == "unlocked" for path in self.settings.key_files()):
            return False
        self.retry = time.monotonic() + RETRY
        try:
            keys.host_key(self.settings)
            return True
        except Refused:
            return False

    def _serve(self):
        """Returns when the drive must be processed from the start."""
        self._arrive()
        # Interrupted if our own drive goes; what is not done stays recorded.
        withdraw_leftovers(self.runtime, except_for=self.key)
        while not self._changed():
            notices.flush()
            self.watch.wait()

    def run(self):
        """True when everything went well and nothing is left behind."""
        try:
            if self.watch.mount is None:
                raise Refused(f"no drive is mounted at {self.mountpoint}")
            try:
                lock = self._lock()
            except Departed:
                return True
            if lock is None:
                return True
            try:
                return self._run_locked()
            finally:
                notices.flush()
                os.close(lock)
        finally:
            self.watch.close()

    def _leave(self):
        """From now on a new service waits for our lock instead of asking us.
        True if one asked us before that, and we have not looked yet."""
        with self.runtime.shared() as shared:
            record = shared.state["drives"].get(self.key)
            if not record:
                return False
            record["leaving"] = True
            shared.save()
            return record["again"] != self.again

    def _wait_for_our_turn(self):
        """A shutdown ends the session first, which looks like a logout. The
        programs that stop before us (boundvault.target) still need everything
        then, so keep it until systemd stops us or the drive goes. Or until
        the shutdown is known to be off, but not just for want of an answer."""
        if not is_stopping():
            return
        log("shutting down: the contents stay until it is our turn")
        with contextlib.suppress(Departed):
            while is_stopping() is not False:
                self.watch.wait(session=False)
            log("the shutdown did not happen")

    def _variables(self):
        """The desktop's variables, also while nobody is logged in."""
        check, child.check = child.check, None
        try:
            return for_programs()
        finally:
            child.check = check

    def _run_locked(self):
        with self.runtime.shared() as shared:
            left = shared.state["drives"].get(self.key)
            crashed = shared.state.get("crashed", {}).pop(self.key, None)
            if crashed:
                _save_note(shared)
        why = _why_left(left)
        if (left and why == "recovered") or crashed == self.watch.mount:
            self.reason = "recovered"
        clean, good = self.publisher.withdraw(why), True
        while True:
            child.check = self.watch.check
            again, why = False, "stopped"
            try:
                if not self.watch.sessions.open():
                    self.publisher.withdraw("logout")
                    self.old = self.old or self._variables()
                    self.watch.wait_for_session()
                    self.reason = "login"
                self.desktop = Desktop(self.watch, self.settings.wait, self.old)
                self.old = None
                self.retry = None
                self.watch.check()
                self._serve()
                log("the drive was sealed again, or the configuration changed")
                again, why = True, "resealed"
            except LoggedOut as exc:        # stay, and start over at the next login
                log(str(exc))
                again, why = True, exc.reason
            except Departed as exc:
                log(str(exc))
                why = exc.reason
            except NotSealed:
                pass
            except (Refused, OSError) as exc:
                good = not self.watch.present()     # else the drive went while being read
                if good:
                    why = "unmounted"
                else:
                    problem(str(exc))
            finally:
                child.check = None
                if not again:
                    try:
                        asked = self._leave()
                    except (Refused, OSError):
                        asked = False           # the withdrawal matters more
                    if asked and not good:      # sealed anew while we failed
                        again, good, why = True, True, "resealed"
                clean = self.publisher.withdraw(why, self._wait_for_our_turn
                                                if why == "logout" else None)
            if not again:
                return clean and good and not self.publisher.failed
            self.reason = "resealed" if why == "resealed" else "login"
            if why == "logout":             # only now: the withdrawal does not wait for it
                self.old = self._variables()
            try:
                self.settings = config.load()
            except Refused as exc:
                problem(f"{exc}; the earlier configuration stays in use")
            self.publisher = self._publisher()


def _salvage(runtime):
    """When the record of what is published is damaged: remove all of it."""
    if not runtime.salvage():
        return False
    problem("the record of what is published was damaged: every published file was removed, "
            "programs were not told")
    return True


def withdraw_leftovers(runtime, except_for=None):
    """Undo what services that no longer run left behind."""
    with runtime.shared() as shared:
        drives = shared.drives() - {except_for}
    return all([_withdraw_left(runtime, key) for key in drives])


def _take(runtime, key, patience=1):
    """The lock of a drive whose service has ended, or None if another service has it, or a
    cleanup for longer than a moment. `status` and others hold it only to look."""
    end = time.monotonic() + patience
    while (lock := runtime.try_drive(key)) is None:
        owner = runtime.owner(key)
        if owner and child.start_time(owner[0]) == owner[1] or time.monotonic() > end:
            return None
        time.sleep(0.05)
    return lock


def _save_note(shared):
    """Save what is only about a crash. With a full memory that fails, and the withdrawal
    matters more."""
    try:
        shared.save()
    except OSError as exc:
        problem(f"cannot change the note of a crash: {exc.strerror}")


def _withdraw_left(runtime, key):
    """What one drive's service left. True too if another one has the drive now."""
    lock = _take(runtime, key)
    if lock is None:
        return True
    try:
        with runtime.shared() as shared:
            record = shared.state["drives"].get(key)
        return Publisher(runtime, key).withdraw(_why_left(record, "stopped"))
    finally:
        os.close(lock)


def cleanup_drive(settings, key):
    """After a drive's service ended: undo what it left. If another service or
    cleanup of that drive has the lock already, it does this itself (6.1)."""
    runtime = state.Runtime(settings.state)
    lock = _take(runtime, key)
    if lock is None:
        return True
    try:
        clean = not _salvage(runtime)
        with runtime.shared() as shared:
            record = shared.state["drives"].get(key)
        # All told already: the restarted service ended too, before an arrival.
        # systemd may give up now, so this is the last word.
        told = bool(record and record["hooks"]) and all(h["told"] for h in record["hooks"])
        why = _why_left(record, "stopped" if told else "recovered")
        if record and why == "recovered":       # the record may go; the next arrival asks
            with runtime.shared() as shared:
                shared.state.setdefault("crashed", {})[key] = record["mount"]
                _save_note(shared)
        return Publisher(runtime, key).withdraw(why) and clean
    finally:
        os.close(lock)


def _stop_services(runtime, wanted, wait):
    """Tell the services that have the locks of these drives to stop, all at once, and wait
    until each has withdrawn. Returns the drives whose service did not in time."""
    end, told, left = time.monotonic() + wait, {}, set(wanted)
    while True:
        for key in sorted(left):
            if _has_stopped(runtime, key, told):
                left.discard(key)
        if not left or time.monotonic() > end:
            return left
        time.sleep(0.1)


def _has_stopped(runtime, key, told):
    """Whether this drive's service has ended; it is told to, once (`told`). A service of an
    earlier version is only in the shared state, not in its lock."""
    lock = runtime.try_drive(key)
    if lock is not None:
        os.close(lock)
        return True
    owner, record = runtime.owner(key), None
    if not told.get(key):
        with contextlib.suppress(state.Damaged), runtime.shared() as shared:
            record = shared.state["drives"].get(key)
        told[key] = next((who for who in (owner, record and (record["pid"], record["started"]))
                          if who and child.terminate(*who)), None)
        return False
    # Another one: it has ended, and the drive came in again.
    return bool(owner) and owner != told[key] and child.start_time(owner[0]) == owner[1]


def stop(settings, mountpoint, expected=None, wait=600):
    """Withdraw what the drive mounted there has published, or one that was mounted there and
    left something behind. Returns {SERIAL:FS_UUID: key} of those that were meant."""
    runtime, place = state.Runtime(settings.state), os.path.realpath(mountpoint)
    with runtime.shared() as shared:
        meant = {r["identity"]: k for k, r in shared.state["drives"].items()
                 if r["mountpoint"] == place}
    try:
        identity = drive.identity(place)
        meant[str(identity)] = state.drive_key(identity)
    except Refused:
        if not meant:
            raise
    if expected is not None:
        if expected not in meant:
            raise OtherDrive(f"another drive is mounted there: {', '.join(meant)}, not {expected}")
        meant = {expected: meant[expected]}
    slow = _stop_services(runtime, meant.values(), wait)
    for key in set(meant.values()) - slow:
        _withdraw_left(runtime, key)
    if slow:
        raise Refused("a service does not stop")
    return meant


def cleanup(settings, wait=600):
    """Withdraw everything now: stop the running services, then undo what is
    left. True when nothing is."""
    runtime = state.Runtime(settings.state)
    whole = not _salvage(runtime)
    with runtime.shared() as shared:
        whole = whole and shared.report_keys()
        if shared.state.pop("crashed", None):
            _save_note(shared)
        drives = shared.drives()
    for _ in _stop_services(runtime, drives | runtime.locked_drives(), wait):
        problem("a service does not stop")
        whole = False
    clean = withdraw_leftovers(runtime) and whole
    with runtime.shared() as shared:
        left = shared.drives()
    for key in left:                        # what a new service published is not left behind
        lock = runtime.try_drive(key)
        if lock is not None:
            os.close(lock)
            clean = False
    return clean
