# SPDX-License-Identifier: GPL-3.0-or-later
"""Sealing one drive or several in one go: all are checked first, each passphrase is asked
for once, and nothing stops a drive half written."""
import contextlib
import dataclasses
import json
import os
import signal
import sys

from . import CannotSeal, NotDone, Refused, drive, encrypting, sealing, serving, signing, source


class Cancelled(KeyboardInterrupt):
    """Asked to stop before anything was written to the drive. Not Refused, which some
    places take for an answer and go on."""
    result, status = "cancelled", 130


class Steps:
    """Where a seal is, told on standard error if `show`, and the signals that end it. A signal
    raises Cancelled at once, except from `writing` until the drive is read back."""

    def __init__(self, show=False):
        self._show = show
        self._held = self._asked = False
        self._previous = {}

    def __enter__(self):
        self._previous = {n: signal.signal(n, self._signal)
                          for n in (signal.SIGINT, signal.SIGTERM)}
        return self

    def __exit__(self, *_):
        for number, handler in self._previous.items():
            signal.signal(number, handler)

    def _signal(self, *_):
        self._asked = True
        if not self._held:
            raise Cancelled

    def at(self, step, mountpoint=None):
        """Tell a step; without a mount point it is one for all drives. Before `writing` the
        signals are held back. If nobody can be told of that one, nothing is written."""
        if step == "writing":
            self._held = True
            if self._asked:                 # it came just before, or somebody swallowed it
                self._held = False
                raise Cancelled
        if not self._show:
            return
        try:
            print(json.dumps({"step": step, "mountpoint": mountpoint}), file=sys.stderr, flush=True)
        except OSError:
            sys.stderr = open(os.devnull, "w", encoding="utf-8")    # nobody reads it any more
            if step == "writing":
                self._held = False
                raise Cancelled from None

    def release(self):
        """The drive is done: a signal that came meanwhile counts before the next one."""
        self._held = False
        if self._asked:
            raise Cancelled


@dataclasses.dataclass
class Outcome:
    """What became of one drive."""
    mountpoint: str                 #: as it was given
    identity: drive.Identity = None     #: once it is known
    plan: source.Plan = None        #: what it carries, once that is checked
    new_keys: list = dataclasses.field(default_factory=list)    #: as `sealing.new_keys` has them
    new: object = None              #: the new header, if it was sealed
    error: BaseException = None     #: why it was not
    in_use: bool = False            #: whether this computer has earlier contents in use
    top: int = dataclasses.field(default=None, repr=False)  #: the drive, while it is held

    @property
    def settled(self):
        """Whether it was sealed or something went wrong with it."""
        return self.new is not None or self.error is not None


def seal(mountpoints, expected, root, key, settings, *, steps, dry_run=False, terminal=True,
         show=lambda one: None):
    """An Outcome for each mount point. If one of them is refused in the check, none is sealed;
    later a failure of one does not stop the others. `expected` has a SERIAL:FS_UUID or None
    for each. `show` gets every Outcome before anything is asked."""
    outcomes = [Outcome(place) for place in mountpoints]
    try:
        with steps, contextlib.ExitStack() as held:
            _seal(outcomes, expected, root, key, settings, held, steps, dry_run, terminal, show)
    except (Refused, OSError, Cancelled) as exc:        # not of one drive, so of all that wait
        for one in outcomes:
            if not one.settled:
                one.error = exc
    for one in outcomes:
        if one.new:
            one.in_use = serving.in_use(settings.state, one.identity)
    return outcomes


def _check(outcomes, look):
    """Whether `look` accepts every drive. If not, the good ones are not done either."""
    for one in outcomes:
        try:
            look(one)
        except (Refused, OSError) as exc:
            one.error = exc
    if not any(one.error for one in outcomes):
        return True
    for one in outcomes:
        one.error = one.error or NotDone("not sealed, since another drive was refused")
    return False


def _seal(outcomes, expected, root, key, settings, held, steps, dry_run, terminal, show):
    if not root:
        raise CannotSeal("no source folder: use --source or set [seal] source")
    wanted, seen = dict(zip(map(id, outcomes), expected)), set()

    def look(one):
        one.top, one.identity = held.enter_context(drive.held(one.mountpoint))
        drive.expect(one.identity, wanted[id(one)])
        if one.identity in seen:
            raise Refused("this drive was given twice, or two drives have the same identity")
        seen.add(one.identity)
        one.plan = source.plan(root, one.identity)
        one.new_keys = sealing.new_keys(settings.state, one.plan, settings.recipients,
                                         source.names(root))
    if not _check(outcomes, look):
        return
    for one in outcomes:
        show(one)
    if dry_run:
        return
    if not key:
        raise CannotSeal("no signing key: use --key or set [seal] key")
    trusted = b""                           # a computer that only seals needs no such file
    if os.path.lexists(settings.signers):
        trusted = signing.private_file(settings.signers, "trusted signers", others_may_read=True)
    single = outcomes[0] if len(outcomes) == 1 else None
    purpose = f"to seal drive {single.plan.drive_name}" if single else \
        f"to seal {len(outcomes)} drives"
    place, passphrase = single and single.mountpoint, None
    if any(one.plan.locked for one in outcomes):
        signing.own_signers(key)            # what is missing is said before asking
        steps.at("passphrase", place)
        passphrase = encrypting.ask(root, purpose, terminal)
        opened = encrypting.unlock(root, settings.state, passphrase)

        def reread(one):
            shown = {b.name: b.keys for b in one.plan.bundles}
            one.plan = source.plan(root, one.identity, opened)
            if {b.name: b.keys for b in one.plan.bundles} != shown:
                raise Refused("who can open the bundles changed meanwhile, so it is not what was "
                              "shown: look at it again")
        if not _check(outcomes, reread):
            return
    if not single:                          # ssh-keygen would ask for every drive
        passphrase = signing.passphrase_once(key, purpose, terminal, passphrase,
                                             lambda: steps.at("passphrase"))
    for one in outcomes:
        try:
            one.new = sealing.seal(one.top, one.plan, key, settings.state, terminal=terminal,
                                   trusted=trusted, passphrase=passphrase,
                                   announce=lambda step, at=one.mountpoint: steps.at(step, at))
            steps.at("done", one.mountpoint)
        except (Refused, OSError) as exc:
            one.error = exc
        steps.release()
