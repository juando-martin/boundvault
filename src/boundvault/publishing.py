# SPDX-License-Identifier: GPL-3.0-or-later
"""Publishing a drive's items and undoing them (5, 6.4, 7)."""
import contextlib
import hashlib
import hmac
import os
import re

from . import Refused, actions, agent, bundle, child, desktop
from .notices import log, problem

#: The file of published variables in the runtime folder.
ENV = "env"
#: Reasons after which the drive is expected back at once. Whoever is told one
#: of these is still owed the last word, in case it does not come back.
TEMPORARY = ("resealed", "recovered")


def _quoted(name, value):
    """One line that shells and systemd's EnvironmentFile= read alike."""
    return f'{name}="' + re.sub(r'([\\"$`])', r"\\\1", value) + '"\n'


def _line(name, value):
    return _quoted(name, value).encode("utf-8", "surrogateescape")


def _overlaps(place, other):
    """The same variable or path, or one path inside the other."""
    kind, _, name = place.partition(":")
    kind2, _, name2 = other.partition(":")
    if kind != kind2:
        return False
    if kind == "env":
        return name == name2
    return f"{name}/".startswith(f"{name2}/") or f"{name2}/".startswith(f"{name}/")


class Publisher:
    """Publishes for one drive. Every step is recorded before it is done."""

    def __init__(self, runtime, key, wait=None):
        self.runtime = runtime
        self.wait = wait            # sleeps a little while the desktop starts
        self.key = key
        # Places another drive has, as last seen, with the length and a digest of
        # what we would put there: contents are not kept, and this never leaves us.
        self.blocked = {}
        self.salt = os.urandom(32)
        self.told = set()           # those of them that were logged
        self.done = set()           # places filled since this arrival
        self.told_old = set()       # SSH keys whose failed undo was told
        self.told_keys = False      # that the record of the SSH keys is unreadable
        self.failed = False
        self.problems = {}          # bundle -> what could not be published
        self.keys = set()           # SSH keys of this arrival, by their record
        self.refused = None         # the agent that declined one of our keys
        self.stamps = {}            # place -> which locked file it was published from

    # -- the env file and published files (holding the shared lock) -------------
    def _set_variable(self, name, value):
        path = os.path.join(self.runtime.folder, ENV)
        try:
            with open(path, encoding="utf-8", errors="surrogateescape", newline="\n") as file:
                lines = [line for line in file.read().split("\n")
                         if line and not line.startswith(f"{name}=")]
        except FileNotFoundError:
            lines = []
        text = "".join(f"{line}\n" for line in lines)
        if value is not None:
            text += _quoted(name, value)
        data = text.encode("utf-8", "surrogateescape")
        if data:
            try:
                self.runtime.write(path, data)
            except OSError:
                if value is not None or not lines:
                    raise
                # No room for a second file. To withdraw matters more than to do it whole, and
                # a shorter text in the same place needs no room.
                with open(path, "r+b", buffering=0) as file:
                    # Over all of the old text: if we are killed after it, only empty lines stay.
                    file.write(data.ljust(os.fstat(file.fileno()).st_size, b"\n"))
                    file.truncate(len(data))
        else:
            with contextlib.suppress(FileNotFoundError):
                os.unlink(path)

    def _path(self, dest):
        return os.path.join(self.runtime.folder, *dest.split("/"))

    def _write_file(self, dest, data):
        path = self.runtime.folder
        for part in dest.split("/")[:-1]:
            path = os.path.join(path, part)
            with contextlib.suppress(FileExistsError):
                os.mkdir(path, 0o700)
        self._check_folders(dest)
        self.runtime.write(self._path(dest), data)

    def _check_folders(self, dest):
        """Nothing outside the runtime folder is touched through a link."""
        parts = dest.split("/")[:-1]
        for count in range(1, len(parts) + 1):
            if os.path.islink(self._path("/".join(parts[:count]))):
                raise Refused(f"{'/'.join(parts[:count])} is a link")

    def _remove_file(self, dest):
        self._check_folders(dest)
        with contextlib.suppress(FileNotFoundError, NotADirectoryError):
            os.unlink(self._path(dest))
        parts = dest.split("/")[:-1]
        while parts:                            # folders made for it, if now empty
            with contextlib.suppress(OSError):
                os.rmdir(self._path("/".join(parts)))
            parts.pop()

    # -- publishing ----------------------------------------------------------------
    def _place(self, place, data, write):
        """Take a free place and fill it, or note that another drive has it."""
        with self.runtime.shared() as shared:
            if child.check:
                child.check()                   # the last moment before it is public
            places = shared.state["places"]
            if place in self.done:
                return
            if any(owner != self.key and _overlaps(place, other)
                   for other, owner in places.items()):
                self.blocked[place] = len(data), self._digest(data)
                if place not in self.told:
                    self.told.add(place)
                    log(f"{place.partition(':')[2]} is kept from another drive"
                        + (", with other contents" if self._differs(place, places) else ""))
                return
            self.told.discard(place)
            places[place] = self.key
            shared.save()
            write()
            self.done.add(place)

    def _digest(self, data):
        return hmac.new(self.salt, data, hashlib.sha256).digest()

    def _differs(self, place, places):
        """Whether what is published at a blocked place is not what we have for
        it. None if that cannot be told: the other drive has a file where we have
        a folder or the reverse, or what it published cannot be read."""
        if place not in places:
            return None
        length, digest = self.blocked[place]
        kind, _, name = place.partition(":")
        try:
            if kind == "file":
                self._check_folders(name)
                fd = os.open(self._path(name), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
                             | os.O_CLOEXEC)
                with os.fdopen(fd, "rb") as file:
                    found = file.read(length + 1)
            else:
                with open(os.path.join(self.runtime.folder, ENV), "rb") as file:
                    found = next(line for line in file if line.startswith(f"{name}=".encode()))
        except (Refused, OSError, StopIteration):
            return None
        return not hmac.compare_digest(self._digest(found), digest)

    def kept(self, shared):
        """What this drive would publish, but another one does already (8.2)."""
        places, result = shared.state["places"], []
        for place in self.blocked:
            holder = next((owner for other, owner in places.items()
                           if owner != self.key and _overlaps(place, other)), None)
            if holder:
                kind, _, name = place.partition(":")
                result.append({"type": kind, "name": name, "differs": self._differs(place, places),
                               "drive": shared.state["drives"].get(holder, {}).get("identity")})
        return result

    def _ssh_key(self, private):
        public = agent.public_key(private)
        while True:
            try:
                target = agent.current()
                break
            except Refused:
                if not (self.wait and self.wait()):
                    raise
        name = hashlib.sha256(f"{public}\n{sorted(target.items())}".encode()).hexdigest()
        with self.runtime.shared() as shared:
            if child.check:
                child.check()
            shared.need_keys()
            keys = shared.keys["keys"]
            self.keys.add(name)
            loaded, known = agent.has(target, public), name in keys
            if known:
                if self.key not in keys[name]["drives"]:
                    keys[name]["drives"].append(self.key)
                    shared.save_keys()
            elif loaded:
                log("an SSH key was in the agent already and is left alone")
                return
            else:
                keys[name] = {"public": public, "agent": target, "drives": [self.key]}
                shared.save_keys()
            if not loaded:
                try:
                    agent.add(target, private)
                except Refused as exc:
                    # An agent that is locked, or takes no keys, does not have it from us. The
                    # user's own may be there, so no later cleanup may look for it.
                    if not known and isinstance(exc, agent.Declined):
                        del keys[name]
                        self.keys.discard(name)
                        self.refused = target
                        shared.save_keys()
                    raise

    def publish(self, contents):
        """Apply all items of the opened bundles. One that fails is reported
        and does not stop the others; its record stays for the undo. Called again, it tries
        again what failed, so only the last try decides about `failed`."""
        self.problems, self.failed = {}, False
        self.blocked = {}           # also what cannot be opened now: it is not wanted
        for name, content in contents.items():
            for item in content.items:
                data = content.payloads.get(item.source, b"")
                try:
                    if item.type == "file":
                        self._place(f"file:{item.dest}", data,
                                    lambda i=item, d=data: self._write_file(i.dest, d))
                        if item.variable:
                            path = self._path(item.dest)
                            self._place(f"env:{item.variable}", _line(item.variable, path),
                                        lambda i=item, p=path: self._set_variable(i.variable, p))
                    elif item.type == "env":
                        value = bundle.variable_value(data)
                        self._place(f"env:{item.variable}", _line(item.variable, value),
                                    lambda i=item, v=value: self._set_variable(i.variable, v))
                    elif item.type == "ssh-agent":
                        self._ssh_key(data)
                    elif item.type == "unlock-key":
                        pass                        # only used, by `unlocked`
                    else:
                        raise Refused("not known to this version")
                except (Refused, OSError) as exc:
                    self.failed = True
                    text = f"{item.describe()}: " \
                           f"{exc.strerror if isinstance(exc, OSError) else exc}"
                    self.problems.setdefault(name, []).append(text)
                    problem(f"bundle {name}, {text}")

    def unlocked(self, found):
        """Publish locked files that were opened. One that changed since replaces what
        we published; one that cannot be opened now leaves it as it is."""
        for one in found:
            place = f"file:{one.dest}"
            if not one.problem:
                try:
                    if place in self.done and self.stamps.get(place) != one.stamp:
                        with self.runtime.shared():
                            if child.check:
                                child.check()
                            self._write_file(one.dest, one.data)
                    else:
                        self._place(place, one.data,
                                    lambda o=one: self._write_file(o.dest, o.data))
                    if place in self.done:
                        self.stamps[place] = one.stamp
                except (Refused, OSError) as exc:
                    self.failed = True
                    one.problem = str(exc.strerror if isinstance(exc, OSError) else exc)
            if one.problem:
                problem(f"locked file {one.name}: {one.problem}")
            one.data = b""

    def agent_moved(self):
        """Whether the desktop now uses another SSH agent than the one that has
        our keys, or that declined one. They are then forgotten here, so that publishing again adds
        them there, and undoing old things removes them from the other."""
        if not self.keys and not self.refused:
            return False
        try:
            now = agent.current()
        except Refused:
            return False
        with self.runtime.shared() as shared:
            keys = shared.keys["keys"]
            if self.refused in (None, now) and \
                    all(keys[name]["agent"] == now for name in self.keys if name in keys):
                return False
        self.refused = None
        self.keys = set()
        return True

    def freed(self, places):
        """Whether a place we want has become free."""
        return any(not any(owner != self.key and _overlaps(place, other)
                           for other, owner in places.items()) for place in self.blocked)

    # -- undoing -------------------------------------------------------------------
    def run_withdrawing(self, reason, only=None):
        """Run the due hooks. After a temporary reason they stay due, marked as
        told, until the drive has arrived again or has left for good. `only`
        runs that many from the start of the list."""
        environment = None
        while True:
            with self.runtime.shared() as shared:
                hooks = shared.state["drives"].get(self.key, {}).get("hooks", [])
            due = [i for i, h in enumerate(hooks) if reason not in TEMPORARY or not h["told"]]
            if not due or only == 0:
                return
            only = only and only - 1
            hook = hooks[due[0]]
            if environment is None:
                environment = desktop.for_programs()
            child.extend_stop(hook["timeout"] + 60)
            try:
                child.run_hook(actions.expand(hook["run"], {**hook["values"], "reason": reason}),
                               hook["timeout"], grace=0, env=environment)
            except Refused as exc:
                problem(f"withdrawing {hook['name']}: {exc}")
            with self.runtime.shared() as shared:
                if self.key not in shared.state["drives"]:
                    return                  # a cleanup removed a damaged record meanwhile
                hooks = shared.state["drives"][self.key]["hooks"]
                if reason in TEMPORARY:
                    hooks[due[0]]["told"] = True
                else:
                    del hooks[due[0]]
                shared.save()

    def _undo_key(self, shared, name):
        entry = shared.keys["keys"][name]
        if entry["drives"] == [self.key]:
            if agent.exists(entry["agent"]):
                agent.remove(entry["agent"], entry["public"])
            del shared.keys["keys"][name]
        else:
            entry["drives"].remove(self.key)
        shared.save_keys()

    def _undo(self, shared, keep=(), keys=(), again=False):
        """Undo everything of this drive but what is named. `again`: this is tried every few
        seconds, so do not repeat what was told."""
        clean = True
        places = shared.state["places"]
        for place in reversed([p for p, owner in places.items() if owner == self.key
                                   and p not in keep]):
            kind, _, name = place.partition(":")
            try:
                if kind == "env":
                    self._set_variable(name, None)
                else:
                    self._remove_file(name)
                del places[place]
                shared.save()
            except (Refused, OSError) as exc:
                clean = False
                problem(f"cannot withdraw {name}: "
                    f"{exc.strerror if isinstance(exc, OSError) else exc}")
        for name in [n for n, k in shared.keys["keys"].items() if self.key in k["drives"]
                      and n not in keys]:
            try:
                self._undo_key(shared, name)
            except (Refused, OSError) as exc:
                clean = False
                if not (again and name in self.told_old):
                    problem(f"cannot withdraw an SSH key: {exc}")
                self.told_old.add(name)
        if shared.unreadable:
            if not self.told_keys:              # this is tried again and again
                shared.report_keys()
            self.told_keys, clean = True, False
        return clean

    def undo_old(self):
        """Undo what an earlier arrival left because its undo failed, or what
        this one could not finish. True when nothing is left of that."""
        with self.runtime.shared() as shared:
            return self._undo(shared, self.done, self.keys, again=True)

    def withdraw(self, reason="stopped", hold=None):
        """Run the due hooks, call `hold`, then undo everything of this drive.
        True when nothing is left; what failed stays recorded for another try."""
        clean = True
        try:
            self.run_withdrawing(reason)
        except OSError as exc:
            clean = False
            problem(f"cannot record that a hook ran: {exc.strerror}")
        if hold:
            hold()
        with self.runtime.shared() as shared:
            clean = self._undo(shared) and clean
            if shared.left:
                clean = False
                problem(f"cannot remove {shared.left.filename}, which may have a secret: "
                        f"{shared.left.strerror}")
            record = shared.state["drives"].get(self.key)
            if record and not record["hooks"]:
                del shared.state["drives"][self.key]
                try:
                    shared.save()
                except OSError as exc:
                    clean = False
                    problem(f"cannot record the departure: {exc.strerror}")
        return clean
