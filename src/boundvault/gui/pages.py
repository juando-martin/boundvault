# SPDX-License-Identifier: GPL-3.0-or-later
"""The pages for sealing sticks and for setting one up."""
from gi.repository import Gtk

from .. import watching
from . import commands, model
from .window import box, button, card, facts, label, mark


class Page:
    """What the window needs of a page."""

    def __init__(self, window):
        self.window, self.box, self.job, self.step = window, box(spacing=12), None, ""
        self.reading = False        # the job only reads: the page can be left
        self.note = label("", "bv-title")

    def show(self, *children):
        for child in self.box.get_children():
            self.box.remove(child)
        for child in (*children, self.note):
            self.box.pack_start(child, False, False, 0)
        self.note.set_text("")
        self.box.show_all()

    def buttons(self, *widgets):
        line = box(vertical=False, spacing=8)
        for widget in reversed(widgets):
            line.pack_end(widget, False, False, 0)
        return line

    def say(self, text):
        self.note.set_text(text)

    def busy(self):
        """'' if the page can be left, 'waiting' if its work can be cancelled, 'writing' if not."""
        if self.reading:
            return ""
        return ("writing" if self.step in ("writing", "reading-back") else "waiting") if self.job else ""

    def cancel(self):
        if self.job:
            self.job.cancel()

    def forget(self):
        """The page is left: end what it reads."""
        if self.job:
            self.job.kill()
            self.job = None

    def looked(self):
        """The sticks were read again: a page about one that has gone ends."""
        there = {(row.mountpoint, row.id) for row in self.window.view.plugged} if self.window.view else set()
        if self.asking and not self.busy() and not self.window.stale and self.window.view.listing_known:
            for place, identity, name in self.about():
                if (place, identity) not in there:
                    self.forget()
                    self.asking = False
                    self.failure(f"{name} is not there any more", 1, None, "Nothing was changed.")
                    return

    #: Whether the page still asks about sticks that must be there.
    asking = True

    def about(self):
        """The sticks of the page: (mount point, identity, name)."""
        return self.drives

    def run(self, arguments, done, **options):
        """Run one command; a second click meanwhile does nothing."""
        if self.job:
            return

        def ended(*answer):
            if self.job is job:         # else the page was left
                self.job, self.step = None, ""
                done(*answer)
        self.reading = "timeout" in options
        self.job = job = self.window.job(arguments, ended, **options)

    def failure(self, headline, status, answer, errors, *more):
        line = box(mark(model.BAD), vertical=False, spacing=10)
        line.pack_start(box(label(headline, "bv-big"),
                            label(model.clean(commands.explain(status, answer, errors)), selectable=True)),
                        True, True, 0)
        self.show(card(line), self.buttons(*more, button("Back", self.window.leave)))


class SealPage(Page):
    """See what a seal will write, seal, and what came of it. `drives`: (mount point, identity, name)."""

    def __init__(self, window, drives):
        super().__init__(window)
        self.drives, self.previews, self.new_keys = drives, [], set()

    def begin(self):
        """A dry run of every stick first."""
        self.asking = True
        self.show(label("Checking what will be sealed…", "bv-big"), Gtk.Spinner(active=True, halign=Gtk.Align.START))
        self.previews, self.new_keys = [], set()
        self.mounts = [watching.mount(place) for place, *_ in self.drives]
        self._check()

    def _check(self):
        if len(self.previews) == len(self.drives):
            self._preview()
            return
        place, identity, name = self.drives[len(self.previews)]

        def done(status, answer, errors):
            try:
                if status or model.failed(answer):
                    self.failure(f"{name} cannot be sealed", status, answer, errors, button("Check again", self.begin))
                    return
                self.new_keys |= {key.get("recipient") for key in answer.get("new_keys") or ()}
                self.previews.append((model.sealed_lines(answer), answer.get("contents_checked")))
            except model.NotKnown as why:
                self.failure(f"{name} cannot be sealed", 1, None, str(why))
                return
            self._check()
        self.run(["seal", "--dry-run", "--json", "--expect", identity, place], done, timeout=commands.READING)

    def _preview(self):
        names = " and ".join(name for *_, name in self.drives) if len(self.drives) < 3 else f"{len(self.drives)} sticks"
        cards = []
        for (place, identity, name), (lines, _) in zip(self.drives, self.previews):
            cards.append(card(label(name, "bv-title"), facts([*lines, ("Mounted at", model.clean(place)),
                                                              ("Identity", model.clean(identity))])))
        notes = ["Your passphrase is asked for in another window, not here."]
        if any(checked is not True for _, checked in self.previews):
            notes.append("Your source folder is encrypted, so its contents are checked only then.")
        go = button("Seal", self.seal, main=True)
        self.show(label(f"Seal {names}?", "bv-big"), label("This is what will be on it:"), *cards,
                  label(" ".join(notes)), self.buttons(button("Cancel", self.window.leave), go))
        go.grab_focus()

    def seal(self):
        if self.window.working:
            self.say("Something else is being changed. Try again in a moment.")
            return
        self.asking = False
        self.text = label("Starting…", "bv-big")
        self.stop = button("Cancel", self._cancel)
        self.show(self.text, Gtk.Spinner(active=True, halign=Gtk.Align.START),
                  label("Do not pull the stick before this page says that it is sealed.", "bv-title"),
                  self.buttons(self.stop))
        expect = [word for _, identity, _ in self.drives for word in ("--expect", identity)]
        self.stopping = False
        self.run(["seal", "--json", "--progress", *expect, *(place for place, *_ in self.drives)], self._done,
                 step=self._stepped)

    def _cancel(self):
        self.stopping = True
        self.stop.set_sensitive(False)
        self.text.set_text("Stopping…")
        self.cancel()

    def _stepped(self, table):
        self.step = table["step"]
        name = next((name for place, _, name in self.drives if place == table.get("mountpoint")), "")
        text = {"passphrase": "Waiting for your passphrase, in another window…", "writing": f"Writing {name}…",
                "reading-back": f"Reading {name} back…", "done": f"{name} is sealed."}.get(self.step)
        self.stop.set_sensitive(not self.stopping and not self.busy() == "writing")
        if text:
            last = self.stopping and self.busy() == "writing"
            self.text.set_text(text + (" (It is finished first.)" if last else ""))

    def _done(self, status, answer, errors):
        self.window.refresh()
        if not isinstance(answer, dict):
            self._after_failure(status, answer, errors)
            return
        headline, lines = model.seal_results(
            answer, len(self.drives), {place: name for place, _, name in self.drives}, self.new_keys)
        if len(lines) == 1 and not lines[0][1] and answer.get("result") != "cancelled":
            self._after_failure(status, answer, errors)
            return
        cards = []
        for name, good, text in lines:
            line = box(mark(model.OK if good else model.INFO if good is None else model.BAD),
                       vertical=False, spacing=10)
            line.pack_start(box(label(name, "bv-title"), label(text, selectable=True)), True, True, 0)
            cards.append(card(line))
        end = [button("Back to the sticks", self.window.leave)]
        if all(good for _, good, _ in lines) and self.window.can_eject():
            self.ejecting = button("Eject" if len(lines) == 1 else "Eject them", self._eject, main=True)
            end.insert(0, self.ejecting)
        self.show(label(headline, "bv-big"), *cards, label("Unmount a stick before you pull it.")
                  if any(good for _, good, _ in lines) else label(""), self.buttons(*end))

    def _after_failure(self, status, answer, errors):
        """Say what the stick is worth now: the seal may have been cut."""
        why = model.clean(commands.explain(status, answer, errors))
        place, identity, name = self.drives[0]
        if len(self.drives) > 1:
            self.failure("Not sealed", 1, None, f"{why}\nLook at each stick in the list before you use it.",
                         button("Try again", self.begin))
            return

        def looked(_, seen, __):
            seen = seen if isinstance(seen, dict) else {}
            result, drive = seen.get("result"), seen.get("drive")
            there = watching.mount(place) == self.mounts[0] is not None
            if there and isinstance(drive, dict) and drive.get("id") == identity and result in (
                    "ok", "incomplete", "not-for-this-computer", "key-not-available"):
                now = f"What is on it now is a good seal, number {seen.get('sequence')}."
            elif there and result in ("not-trusted", "not-sealed"):
                now = "The stick must be sealed before it can be used."
            else:
                now = "Not known whether the stick can be used. Plug it in again and look before you use it."
            self.failure(f"{name} was not sealed", 1, None, f"{why}\n{now}", button("Try again", self.begin))
        self.run(["inspect", "--json", place], looked, timeout=commands.READING)

    def _eject(self):
        left = [(place, mount) for (place, *_), mount in zip(self.drives, self.mounts)]

        self.ejecting.set_sensitive(False)

        def done(problem):
            if self.window.page is not self:        # it was left: the others stay mounted
                return
            if problem:
                self.ejecting.set_sensitive(True)
                self.say(f"Not unmounted: {problem}")
            elif left:
                self.window.eject(*left.pop(0), done)
            else:
                self.say("You can pull it now." if len(self.drives) == 1 else "You can pull them now.")
        done("")


class SetupPage(Page):
    """List a new stick, then go on to its seal."""

    def __init__(self, window, row):
        super().__init__(window)
        self.row = row

    def about(self):
        return [(self.row.mountpoint, self.row.id, self.row.title)]

    def begin(self):
        source = self.source = self.window.source
        names = [entry.get("name") for entry in source.get("drives") or ()]
        self.name = Gtk.Entry(activates_default=True, max_length=40)
        self.name.connect("changed", lambda *_: self._valid())
        self.name.get_accessible().set_name("Name of the stick")
        self.taken = set(names)
        self.like = Gtk.ComboBoxText()
        self.like.append("", "nothing yet")
        for name in names:
            self.like.append(name, name)
        self.like.connect("changed", lambda *_: self._copy())
        self.bundles, self.actions = {}, {}
        ticks = box(spacing=2)
        for bundle in source.get("bundles") or ():
            hosts = ", ".join(bundle.get("hosts") or ()) or "nobody"
            tick = self.bundles[bundle["name"]] = Gtk.CheckButton(label=f"{bundle['name']}, can be opened by {hosts}")
            tick.connect("toggled", lambda *_: self._valid())
            ticks.pack_start(tick, False, False, 0)
        for name in sorted({a for entry in source.get("drives") or ()
                            for a in (entry.get("after") or {}).get("actions") or ()}):
            tick = self.actions[name] = Gtk.CheckButton(label=f"tell the program {name}")
            tick.connect("toggled", lambda *_: self._valid())
            ticks.pack_start(tick, False, False, 0)
        self.lost = Gtk.CheckButton(label="It replaces a lost stick. Take this one off the list:")
        self.which = Gtk.ComboBoxText(sensitive=False)
        absent = [row.listed for row in self.window.view.absent]    # one that is in is not lost
        for name in absent:
            self.which.append(name, name)
        if len(absent) == 1:
            self.which.set_active(0)
        self.lost.connect("toggled", lambda w: (self.which.set_sensitive(w.get_active()), self._valid()))
        self.which.connect("changed", lambda *_: self._valid())
        self.next = button("Next", self._look, main=True, sensitive=False)
        self.next.set_can_default(True)
        self.hint = label("Small letters, digits and “-”", "bv-dim")
        grid = Gtk.Grid(column_spacing=12, row_spacing=8)
        for at, (text, widget) in enumerate((("Name", self.name), ("", self.hint), ("The same as", self.like),
                                             ("It carries", ticks))):
            grid.attach(label(text, width=14), 0, at, 1, 1)
            grid.attach(widget, 1, at, 1, 1)
        warn = ["The other files on the stick are left alone, and boundvault does not protect them."]
        if (self.row.id or "").startswith(":"):
            warn.append("This stick has no serial number: a copy of it could not be told apart.")
        # Kept, so that Back shows it again with what was typed.
        self.form = [label(f"Set up {self.row.title}", "bv-big"), card(grid),
                  card(box(self.lost, self.which, vertical=False), label(
                      "Whoever finds it cannot open it without one of your computers' keys. But your computers would "
                      "still accept it.", "bv-dim")) if absent else label(""),
                  label(" ".join(warn)), self.buttons(button("Cancel", self.window.leave), self.next)]
        self.show(*self.form)
        self.like.set_active_id(names[0] if names else "")
        self._ready()

    def _ready(self):
        self.next.grab_default()            # Enter in the name goes on
        self.name.grab_focus()

    def _copy(self):
        bundles, actions = model.carried(self.source, self.like.get_active_id())
        for name, tick in self.bundles.items():
            tick.set_active(name in bundles)
        for name, tick in self.actions.items():
            tick.set_active(name in actions)

    def _valid(self):
        name = self.name.get_text()
        good = bool(model.NAME.fullmatch(name))
        self.hint.set_text("There is a stick of this name already" if name in self.taken else
                           "Small letters, digits and “-”" if not good else "")
        some = any(tick.get_active() for tick in [*self.bundles.values(), *self.actions.values()])
        self.next.set_sensitive(good and some and name not in self.taken and
                                (not self.lost.get_active() or bool(self.which.get_active_id())))

    def _steps(self):
        lost = self.which.get_active_id() if self.lost.get_active() else None
        return commands.json.dumps(model.setup_steps(
            self.name.get_text(), self.row.mountpoint, self.row.id,
            [n for n, tick in self.bundles.items() if tick.get_active()],
            [n for n, tick in self.actions.items() if tick.get_active()], lost)).encode()

    def _found(self):
        """Whether the stick to take off the list was plugged in meanwhile, which the page then says."""
        name = self.which.get_active_id() if self.lost.get_active() else None
        if name is None or name in [row.listed for row in self.window.view.absent]:
            return False
        self.lost.set_active(False)
        self.failure(f"{name} is not lost", 1, None, "It is plugged in, or not on the list any more. Nothing was changed.",
                     button("Change it", self._again))
        return True

    def _look(self):
        if self._found():
            return
        steps, name = self._steps(), self.name.get_text()

        def done(status, answer, errors):
            if status or model.failed(answer):
                self.failure("It cannot be set up so", status, answer, errors, button("Change it", self._again))
                return
            lines = [("", model.clean(change.get("text") or change.get("do"))) for change in answer.get("changes") or ()
                     if change.get("changed")]
            self.show(label("This will change in your source folder:", "bv-big"), card(facts(lines)),
                      label("Nothing is written to the stick yet. That is the next step."),
                      self.buttons(button("Back", self._again), button("Add it to the list", lambda: self._apply(steps, name),
                                                                      main=True)))
        self.run(["source", "apply", "--dry-run", "--json"], done, data=steps, timeout=commands.READING)

    def _again(self):
        self.show(*self.form)
        self._ready()

    def _apply(self, steps, name):
        if self._found():
            return

        def done(status, answer, errors):
            if status or model.failed(answer):
                self.failure("It was not added", status, answer, errors, button("Change it", self._again))
                return
            self.window.show_page(SealPage(self.window, [(self.row.mountpoint, self.row.id, name)]))
        self.run(["source", "apply", "--json"], done, data=steps)
        self.step = "writing"               # not to be cut in the middle


class RemovePage(Page):
    """Take a stick off the list, plugged in or not. It goes by its name and identity there, so it
    does not matter if it is pulled meanwhile."""
    asking = False

    def __init__(self, window, row):
        super().__init__(window)
        self.row = row
        self.steps = commands.json.dumps(model.remove_steps(row.listed, row.id)).encode()

    def begin(self):
        """Read the list, each time anew: a program may have changed it since. Then a dry run,
        which says whether the list can be changed so."""
        self.show(label("Looking at the list…", "bv-big"), Gtk.Spinner(active=True, halign=Gtk.Align.START))
        now = [row for row in self.window.view.plugged if (row.mountpoint, row.id) == (self.row.mountpoint, self.row.id)]
        there = bool(now)
        if len(now) == 1 and now[0].listed == self.row.listed:
            self.row = now[0]               # it may have been emptied or sealed since

        def done(status, answer, errors):
            if status or model.failed(answer):
                self.failure("The list cannot be read", status, answer, errors, button("Check again", self.begin))
                return
            self._look(*model.removal(answer, self.row))
        self.run(["source", "show", "--json", *(["--drive", self.row.mountpoint] if there else [])], done,
                 timeout=commands.READING)

    def _look(self, lines, texts):
        def done(status, answer, errors):
            if status or model.failed(answer):
                self.failure(f"{self.row.title} cannot be taken off the list", status, answer, errors,
                             button("Check again", self.begin))
                return
            if not any(change.get("changed") for change in answer.get("changes") or ()):
                self.failure(f"{self.row.title} is not on the list any more", 1, None, "Nothing was changed.")
                return
            notes = []
            for kind, text in texts:
                line = box(mark(kind), vertical=False, spacing=10)
                line.pack_start(label(text), True, True, 0)
                notes.append(line)
            keep = button("Cancel", self.window.leave)
            self.show(label(f"Take “{self.row.title}” off the list?", "bv-big"), card(facts(lines)), card(*notes),
                      self.buttons(keep, button("Take it off the list", self._apply)))
            keep.grab_focus()
        self.run(["source", "apply", "--dry-run", "--json"], done, data=self.steps, timeout=commands.READING)

    def _apply(self):
        if self.window.working:
            self.say("Something else is being changed. Try again in a moment.")
            return

        def done(status, answer, errors):
            self.window.refresh()
            if status or model.failed(answer):
                self.failure("It was not taken off the list", status, answer, errors, button("Check again", self.begin))
                return
            self.show(label(f"{self.row.title} is off the list", "bv-big"),
                      label(model.left_on(self.row)),
                      self.buttons(button("Back to the sticks", self.window.leave, main=True)))
        self.run(["source", "apply", "--json"], done, data=self.steps)
        self.step = "writing"               # not to be cut in the middle
