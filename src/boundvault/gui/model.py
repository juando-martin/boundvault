# SPDX-License-Identifier: GPL-3.0-or-later
"""What the window shows, worked out from the answers of the commands. No GTK here.

Green needs proof: a field that is missing, null or has a value that is not known here
makes a drive "not known", never "in use"."""
import dataclasses
import re
import unicodedata

OK, INFO, WARN, BAD, UNKNOWN, BUSY = "ok", "info", "warn", "bad", "unknown", "busy"

#: What a row's main button does, with its label.
BUTTONS = {"cleanup": "Clean up", "seal": "Seal…", "setup": "Set up this stick…", "look": "Look again",
           "reread": "Read it again", "stop": "Stop using", "start": "Use", "unlock": "Unlock…"}
NAME = re.compile(r"[a-z0-9][a-z0-9-]*")


class NotKnown(Exception):
    """A fact that a state needs is not there."""


@dataclasses.dataclass
class Row:
    """One drive. `mountpoint` is None if it is not plugged in."""
    title: str
    mark: str
    text: str
    button: str = ""
    mountpoint: str = None
    id: str = None
    listed: str = None              # its name in the source folder
    details: list = dataclasses.field(default_factory=list)
    reason: str = ""                # of the program, below the text
    bare: bool = False              # plugged in, and nothing is sealed on it
    foreign: str = None             # not trusted: the key that signed it, not verified ("" if not known)


@dataclasses.dataclass
class View:
    """The whole first page."""
    notices: list                   # (mark, text, button)
    plugged: list
    absent: list
    can_seal: bool = False
    listing_known: bool = True      # else an empty `plugged` proves nothing


def clean(text, limit=None):
    """Text from a drive or a program, safe to show: no control or direction characters."""
    text = "".join("\N{REPLACEMENT CHARACTER}" if unicodedata.category(c) in ("Cc", "Cf", "Cs", "Co", "Zl", "Zp")
                   else c for c in " ".join(str(text).split()))
    return text if limit is None or len(text) <= limit else text[:limit - 1] + "…"


def need(table, name, *types):
    """A field that a state depends on."""
    value = table.get(name) if isinstance(table, dict) else None
    # True is an int for Python, but no sequence number.
    if not isinstance(value, types) or isinstance(value, bool) and bool not in types:
        raise NotKnown(f"“{name}” is not known")
    return value


def tables(table, name):
    """A field that is a list of tables."""
    value = need(table, name, list)
    if not all(isinstance(entry, dict) for entry in value):
        raise NotKnown(f"“{name}” is not known")
    return value


def failed(answer):
    """Why a command gave no usable answer, or ''."""
    if not isinstance(answer, dict):
        return "no answer"
    if answer.get("result", "ok") != "ok":
        return clean(answer.get("error") or answer["result"])
    return ""


def _title(entry, listed):
    label = entry.get("label")
    place = str(entry.get("mountpoint") or "").rstrip("/").rpartition("/")[2]
    return clean(listed or entry.get("name") or label or place or entry.get("id") or "a stick", 60)


def _listed(shown, identity):
    """The entry of the source folder for this drive, or None if it has none. `source show
    --drive` may have looked at another one that took its place."""
    drive = need(shown, "drive", dict)
    if f"{drive.get('serial')}:{drive.get('fs_uuid')}" != identity or "name" not in drive:
        raise NotKnown("another stick was there when the source folder was looked at")
    if drive["name"] is None:
        return None
    for entry in tables(shown, "drives"):
        if entry.get("name") == drive["name"]:
            return entry
    raise NotKnown("the source folder changed meanwhile")


class _Seen(Exception):
    """A state was found: mark, text, button, reason."""


def _judge(entry, shown, sealing):
    """The table of DESIGN.md 9.3 for a drive with a service; raises _Seen or NotKnown."""
    problem = need(entry, "problem", str)
    if not need(entry, "ready", bool) and not problem:
        raise _Seen(BUSY, "Getting ready")
    if entry.get("seal_gone") is True:      # neither its key nor a seal is the next step: it may be given up
        raise _Seen(WARN, "Nothing is sealed on the stick any more", "stop",
                    "What it brought stays until you stop using it or pull it")
    if problem:
        key = entry.get("key")
        raise _Seen(WARN, "Needs this computer's key", "unlock" if key == "locked" else "look", problem)
    # Everything that green depends on is asked for before anything is judged.
    again, _ = need(entry, "sealed_again", bool), need(entry, "seal_gone", bool)
    signer, _ = need(entry, "signer", str), need(entry, "sequence", int)
    bundles = tables(entry, "bundles")
    states = [need(b, "state", str) for b in bundles]
    if set(states) - {"ok", "unusable", "partly", "other-computer"}:
        raise NotKnown("the state of a bundle is not known")
    programs = []
    for table, name in [(t, "name") for t in tables(entry, "actions")] + \
                       [(t, "program") for t in tables(entry, "hooks")]:
        if name == "name" and not need(table, "registered", bool):
            continue                    # for another computer
        status, wrong = table.get("status"), need(table, "error", str)
        if status is not None or name == "program" and not table.get("error"):
            # An action may have nothing to run now; a hook always ran.
            need(table, "status", int)
        programs.append((need(table, name, str), status, wrong))
    locked = [(need(f, "name", str), need(f, "state", str), f.get("problem", "")) for f in tables(entry, "locked")]
    kept = tables(entry, "kept")
    published = [len(need(entry, name, list)) for name in ("files", "variables", "ssh_keys")]
    if entry.get("older_than") is not None and not again:   # else that is out of date
        before = need(entry, "older_than", int)
        raise _Seen(WARN, "An older seal than before is on the stick", "seal" if sealing else "stop",
                    f"It is genuine, but number {before} was on it here before. If you did not put it back "
                    "yourself, somebody else may have. Sealing it again puts that right. If another "
                    "computer seals it now, see Security in the manual")
    listed = None
    if sealing:
        listed = _listed(shown, entry.get("id"))
        if listed is not None:
            if need(listed, "problem", str):
                raise NotKnown(clean(listed["problem"]))
            if need(listed, "seal_needed", bool):
                raise _Seen(WARN, "Must be sealed again", "seal", "; ".join(map(str, listed.get("reasons") or ())))
    if again:
        raise _Seen(WARN, "What is on the stick is not what is in use", "reread")
    wrong = [f"bundle {b['name']}: {b.get('problem') or b['state']}" for b, state in zip(bundles, states)
             if state in ("unusable", "partly")]
    wrong += [f"file {name}: {why or state}" for name, state, why in locked if state != "ok"]
    wrong += [f"{name}: {error or f'ended with status {status}'}" for name, status, error in programs
              if error or status]
    if wrong:
        raise _Seen(WARN, "In use, but something failed", "stop", "; ".join(wrong))
    if kept:
        differs = [k.get("differs") for k in kept]
        raise _Seen(
            INFO if all(d is False for d in differs) else WARN, "Another stick already provides some of it", "stop",
            "; ".join(f"{k.get('name')}: " + {False: "the same", True: "OTHER CONTENTS"}.get(
                d if isinstance(d, bool) else None, "not known whether it is the same")
                for k, d in zip(kept, differs)))
    told = sum(status == 0 for _, status, _ in programs)
    told = f"{told} program{'s' * (told != 1)} told. " if told else ""
    if "ok" not in states:
        raise _Seen(OK, f"Trusted, signed by {clean(signer, 40)}. {told}Nothing on it is for this computer", "stop")
    raise _Seen(OK, f"In use, signed by {clean(signer, 40)}. {told}{_count(*published)}", "stop")


def _count(files, variables, keys):
    parts = [f"{n} {word}{'s' * (n != 1)}" for n, word in ((files, "file"), (variables, "variable"),
                                                           (keys, "SSH key")) if n]
    return "It provides " + (", ".join(parts) or "nothing")


#: Below the state of a listed stick on which nothing is sealed.
BARE = "If you do not need it any more, take it off the list, under Details"
#: Below the state of a stick that is listed for nothing.
EMPTY = "It is listed to carry nothing. If you do not need it any more, take it off the list, under Details"


def _is_empty(entry):
    """Whether a stick is listed to carry nothing, as after it was given up. Not if that is not known."""
    after = entry.get("after") if isinstance(entry, dict) else None
    return isinstance(after, dict) and after.get("bundles") == [] and after.get("actions") == []


def _row(entry, shown, sealing, source_problem):
    """The row of a drive that is plugged in, from its entry in `status`."""
    listed, empty = None, False
    if sealing:
        try:
            source = _listed(shown, entry.get("id")) or {}
            listed, empty = source.get("name"), _is_empty(source)
        except NotKnown:
            pass
    row = Row(_title(entry, listed), UNKNOWN, "", mountpoint=entry.get("mountpoint"), id=entry.get("id"),
              listed=listed)
    state = entry.get("state")
    row.bare = entry.get("seal_gone") is True or state == "not-sealed"
    problem = clean(entry.get("problem") or "")
    if "running" in entry:
        if entry["running"] is False:
            row.mark, row.text, row.button = WARN, "Its contents were not all withdrawn", "cleanup"
        else:
            try:
                need(entry, "running", bool)
                if source_problem:
                    raise NotKnown(source_problem)
                _judge(entry, shown, sealing)
            except _Seen as seen:
                row.mark, row.text, row.button, row.reason = (*seen.args, "", "")[:4]
            except NotKnown as why:
                row.text, row.button, row.reason = "Not known", "look", str(why)
    elif state in ("not-trusted", "failed"):
        row.mark, row.text = BAD, "Not trusted" if state == "not-trusted" else "Cannot be used"
        row.reason = "; ".join(filter(None, [problem, clean(entry.get("advice") or "")]))
        row.button = "seal" if listed else ""
        if state == "not-trusted":
            row.foreign = clean(entry.get("signer_key") or "")
    elif state == "not-sealed":
        row.text = "Not a boundvault stick" if not listed else "Listed here, but nothing is sealed on it"
        row.button = "seal" if listed else "setup" if sealing else ""
    elif state == "not-started":
        row.mark, row.text, row.button = INFO, "Not in use", "start"
    else:
        row.text, row.button = "Not known", "look"
    if row.button in ("seal", "setup", "stop", "start", "reread") and not (row.id and row.mountpoint):
        # Every change says which drive it means, so that it never meets another one.
        row.mark, row.text, row.button = UNKNOWN, "It has no identity that boundvault can use", "look"
    row.reason = clean(". ".join(filter(None, [row.reason, EMPTY if empty else BARE if listed and row.bare else ""])))
    row.details = details(entry, listed)
    return row


def details(entry, listed=None):
    """The lines below Details, names only."""
    lines = []

    def every(name):
        return entry[name] if isinstance(entry.get(name), list) else ()

    def line(name, value):
        if value not in (None, "", []):
            lines.append((name, clean(value)))
    line("Name here", listed)
    line("Mounted at", entry.get("mountpoint"))
    line("Identity", entry.get("id"))
    line("Signed by", entry.get("signer"))
    line("Key, not verified", entry.get("signer_key"))
    line("Seal number", entry.get("sequence"))
    for kind, name in (("bundles", "Bundle"), ("locked", "File unlocked"), ("actions", "Program"),
                       ("hooks", "Program")):
        for table in every(kind):
            if isinstance(table, dict):
                state = table.get("state")
                if kind == "actions" and table.get("registered") is False:
                    state = "not registered on this computer"
                elif kind in ("actions", "hooks"):
                    status = table.get("status")
                    state = table.get("error") or (
                        "did not run" if status is None else "done" if status == 0 else f"status {status}")
                line(name, f"{table.get('name') or table.get('program')}: {table.get('problem') or state}")
    for kind, name in (("files", "File"), ("variables", "Variable")):
        for value in every(kind):
            line(name, value)
    line("SSH keys", len(every("ssh_keys")) or None)
    return lines


def _notices(status):
    found = []
    if status.get("configuration"):
        found.append((BAD, "The configuration is wrong: " + clean(status["configuration"]), ""))
    if status.get("ssh_keys_problem"):
        found.append((WARN, "Not known which SSH keys were added: " + clean(status["ssh_keys_problem"]), ""))
    if status.get("target") is not True:
        found.append((WARN, "At shutdown, programs may lose the contents before their last work: "
                      "boundvault.target is not installed.", "automatic"))
    elif status.get("automatic") is False:
        found.append((WARN, "boundvault does not start by itself on this computer.", "automatic"))
    elif status.get("automatic") is None:
        found.append((UNKNOWN, "Not known whether boundvault starts by itself.", ""))
    if not _listing_known(status):
        found.append((UNKNOWN, "The sticks that are in cannot be listed.", ""))
    if status.get("key") == "locked" and status.get("askpass"):
        found.append((INFO, "The key is locked. A stick will ask for it.", "unlock"))
    elif status.get("key") == "locked":
        found.append((WARN, "The key is locked, and no program was found that can ask for its passphrase: set "
                      "“askpass” under [host] in config.toml.", ""))
    elif status.get("key") == "unlocked":
        found.append((OK, "The key is unlocked until you log out.", "lock"))
    return found


def _listing_known(status):
    return isinstance(status.get("drives"), list) and isinstance(status.get("others"), list)


def view(status, source, shown):
    """The first page. `status` and `source` are the answers of `status` and `source show`,
    `shown` those of `source show --drive`, by mount point. Raises NotKnown if there is no status."""
    if failed(status):
        raise NotKnown(failed(status))
    problem = failed(source)
    if not problem and not isinstance(source.get("can_seal"), bool):
        problem = "not known whether this computer seals"
    sealing = not problem and source["can_seal"]
    entries = [dict(e) for name in ("drives", "others") for e in status.get(name) or () if isinstance(e, dict)]
    for entry in entries:
        if "running" in entry:
            entry.setdefault("key", status.get("key"))
    plugged = []
    for entry in entries:
        look = shown.get(entry.get("mountpoint"))
        wrong = problem or (failed(look) if sealing else "")
        plugged.append(_row(entry, look, sealing, wrong))
    seen = [r.id for r in plugged if r.id]
    for row in plugged:
        if row.id and seen.count(row.id) > 1:
            row.mark, row.text, row.button = BAD, "Two sticks look the same to boundvault", ""
            row.reason = "Leave only one of them in."
    notices = _notices(status)
    if any(row.button == "unlock" for row in plugged):      # a stick waits: it has the button
        notices = [n for n in notices if n[2] != "unlock"]
    if problem:
        notices.append((UNKNOWN, "The source folder cannot be read: " + problem, ""))
    elif not sealing and source.get("source"):
        notices.append((WARN, "This computer has the source folder but cannot seal, so it is not known whether the "
                        "sticks are up to date: " + clean(source.get("problem") or "no reason given"), ""))
    absent = []
    if sealing:
        for entry in source.get("drives") or ():
            if f"{entry.get('serial')}:{entry.get('fs_uuid')}" not in seen:
                absent.append(_absent(entry))
    return View(notices, plugged, absent, sealing, _listing_known(status))


def _absent(entry):
    row = Row(clean(entry.get("name"), 60), INFO, "Sealed as it is here, as far as this computer knows",
              id=f"{entry.get('serial')}:{entry.get('fs_uuid')}", listed=entry.get("name"))
    if entry.get("problem"):
        row.mark, row.text, row.reason = WARN, "Cannot be sealed as it is listed", clean(entry["problem"])
    elif entry.get("seal_needed") is True:
        row.mark, row.text = WARN, "Must be sealed again. Plug it in"
        row.reason = clean("; ".join(map(str, entry.get("reasons") or ())))
    elif entry.get("seal_needed") is not False:
        row.mark, row.text = UNKNOWN, "Not known whether it must be sealed again. Plug it in"
    if _is_empty(entry):
        row.reason = ". ".join(filter(None, [row.reason, EMPTY]))
    row.details = [("Identity", clean(row.id)), *_carries(entry.get("now"), "Last sealed with"),
                   *_carries(entry.get("after"), "Listed to carry")]
    return row


def _carries(what, title):
    """Lines for what a stick has, or is to have; none if that is not known."""
    if not isinstance(what, dict):
        return []
    lines = []
    for bundle in what.get("bundles") or ():
        hosts = list(map(str, bundle.get("hosts") or ()))
        if bundle.get("other_keys"):
            hosts.append("a computer that is not listed any more")
        lines.append(clean(f"bundle {bundle.get('name')}, can be opened by {', '.join(hosts) or 'nobody'}"))
    lines += [clean(f"program {name}") for name in what.get("actions") or ()]
    return [(title, line) for line in lines or ["nothing"]]


#: What to do with a stick that is off the list.
GIVEN_UP = ("If you have the stick, delete the folder “boundvault” on it, which leaves its other files, or format it, "
            "which deletes everything on it.")


def left_on(row):
    """What is left of a stick that is taken off the list, and what to do about it."""
    if row.bare:
        return ("boundvault has nothing on the stick any more. Its other files, if it has any, are still there, and "
                "boundvault does not protect them.") + (
            " What it brought stays in use until you stop using it or pull it." if row.button == "stop" else "")
    return "Nothing on the stick was changed, and your computers still accept it. " + GIVEN_UP


def removal(source, row):
    """What the page for taking a stick off the list says: (lines, notes). `source`: the answer of
    `source show`, with `--drive` if the stick is in, which knows better what is on it."""
    entry = next((e for e in source.get("drives") or () if isinstance(e, dict) and e.get("name") == row.listed), {})
    now, after = entry.get("now"), entry.get("after")
    lines = [("Name", clean(row.listed)), ("Identity", clean(row.id)), *_carries(now, "Last sealed with"),
             *_carries(after, "Listed to carry")]
    notes = []
    programs = (after or {}).get("actions") or ()
    if programs:
        notes.append((WARN, clean(f"It is still listed for the program{'s' * (len(programs) > 1)} "
                                  f"{', '.join(map(str, programs))}. If a program has a step of its own for giving up a "
                                  "stick, do that first.")))
    if entry.get("problem"):
        notes.append((UNKNOWN, "Not known what it is listed to carry: " + clean(entry["problem"])))
    if row.bare:
        return lines, [*notes, (INFO, "Only the list in your source folder changes. " + left_on(row))]
    notes += [(INFO, "Only the list in your source folder changes, nothing on the stick. What was sealed on it stays "
                     "there, and your computers still accept it."),
              (INFO, GIVEN_UP + " This window does neither."),
              (INFO, "If it is lost, whoever finds it cannot open what boundvault sealed without one of your computers' "
                     "keys. If such a key may have got out too, change the credentials that were on it. The other files "
                     "on the stick are not protected by boundvault.")]
    return lines, notes


def to_seal(rows):
    """The drives that can be sealed together. One with a foreign or broken seal is asked
    about by itself."""
    return [row for row in rows if row.button == "seal" and row.mark != BAD]


def sealed_lines(preview):
    """What a `seal --dry-run` says that the drive will carry."""
    lines = []
    for bundle in tables(preview, "bundles"):
        hosts = ", ".join(map(str, bundle.get("hosts") or ())) or "nobody"
        lines.append(("Bundle", clean(f"{need(bundle, 'name', str)}, can be opened by {hosts}")))
    for name in need(preview, "actions", list):
        lines.append(("Program", clean(name)))
    for key in tables(preview, "new_keys") if "new_keys" in preview else ():
        lines.append(("New key", clean(f"{need(key, 'name', str)}: {need(key, 'recipient', str)}. Not sealed for "
                                       "before. If you do not know it, do not seal.")))
    return lines or [("", "Nothing: your computers only recognise it.")]


def setup_steps(name, mountpoint, identity, bundles, actions, lost=None):
    """The steps for `source apply` that list a new drive, and take a lost one off."""
    steps = [{"do": "drive-add", "name": name, "mountpoint": mountpoint, "expect": identity},
             {"do": "drive-set", "name": name, "add_bundles": sorted(bundles), "add_actions": sorted(actions)}]
    return steps + ([{"do": "drive-remove", "name": lost}] if lost else [])


def remove_steps(name, identity):
    """The step for `source apply` that takes a stick off the list, if it is still that one."""
    return [{"do": "drive-remove", "name": name, "expect": identity}]


def carried(source, name):
    """The bundles and actions that a listed drive is to have."""
    for entry in source.get("drives") or ():
        if entry.get("name") == name:
            after = entry.get("after") or {}
            return ({b["name"] for b in after.get("bundles") or ()}, set(after.get("actions") or ()))
    return set(), set()


def seal_results(answer, count, names=None, shown=()):
    """A headline, and (name, worked, text) for each drive of a seal; `worked` is None if
    nothing was changed on it. `names`: by mount point. `shown`: the new host keys that the user
    saw before; others were added since."""
    each = answer.get("drives") if count > 1 and isinstance(answer.get("drives"), list) else [answer]
    lines = []
    for one in each:
        drive = one.get("drive") if isinstance(one.get("drive"), dict) else {}
        place = one.get("mountpoint") or ""
        known = names or {}
        if len(known) == 1:                 # a failure of the only one does not say which
            place = next(iter(known))
        name = clean(drive.get("name") or known.get(place) or place or "The stick", 60)
        good = one.get("result") == "ok" and type(one.get("sequence")) is int
        if one.get("result") in ("cancelled", "not-done"):
            good = None
        lines.append((name, good, (f"Sealed and read back. Number {one['sequence']}." if good
                      else "Not sealed, because of the other one" if one.get("result") == "not-done"
                      else clean(one.get("error") or one.get("result") or "no answer")
                      + ("\nLook at it in the list before you use it." if count > 1 and good is False else ""))
                      + "".join(f"\nNEW KEY, added after you looked: {clean(k.get('name'))}: {clean(k.get('recipient'))}. "
                                "If you do not know it, do not use the stick and check the source folder."
                                for k in one.get("new_keys") or () if k.get("recipient") not in shown)))
    worked = sum(good is True for _, good, _ in lines)
    if answer.get("result") == "cancelled":
        untouched = all(good is None for _, good, _ in lines)
        headline = "Cancelled. Nothing was changed" if untouched else f"Cancelled. {worked} of {count} sealed"
    else:
        headline = "Sealed" if worked == count == 1 else f"{worked} of {count} sealed" if count > 1 else "Not sealed"
    return headline, lines
