# SPDX-License-Identifier: GPL-3.0-or-later
"""The window: the list of sticks. `pages.py` has sealing and setting up."""
import datetime
import os
import shutil

import gi

gi.require_version("Gtk", "3.0")
gi.require_version("Gdk", "3.0")
from gi.repository import Gdk, Gio, GLib, Gtk, Pango  # noqa: E402

from .. import __version__  # noqa: E402
from .. import state, watching  # noqa: E402
from . import commands, model  # noqa: E402
from .launcher import APP_ID, MANUAL  # noqa: E402

MARKS = {model.OK: ("✔", "all right"), model.INFO: ("●", "for your information"),
         model.WARN: ("⚠", "needs attention"), model.BAD: ("✖", "problem"),
         model.UNKNOWN: ("?", "not known"), model.BUSY: ("…", "working")}
CSS = b"""
.bv-card { background-color: @theme_base_color; border: 1px solid @borders; border-radius: 8px; padding: 12px 14px; }
.bv-title { font-weight: bold; }
.bv-big { font-size: 1.3em; font-weight: bold; }
.bv-dim { opacity: 0.75; }
.bv-mark { font-size: 1.3em; font-weight: bold; }
.bv-ok { color: #26a269; } .bv-warn { color: #b27700; } .bv-bad { color: #c01c28; }
.bv-info { color: #3584e4; } .bv-unknown, .bv-busy { color: #77767b; }
"""


def label(text, *classes, selectable=False, width=60):
    """Plain text, never markup: it may come from a stick."""
    widget = Gtk.Label(label=text, xalign=0, wrap=True, selectable=selectable, max_width_chars=width)
    widget.set_line_wrap_mode(Pango.WrapMode.WORD_CHAR)
    for name in classes:
        widget.get_style_context().add_class(name)
    return widget


def box(*children, vertical=True, spacing=6):
    widget = Gtk.Box(orientation=Gtk.Orientation.VERTICAL if vertical else Gtk.Orientation.HORIZONTAL, spacing=spacing)
    for child in children:
        widget.pack_start(child, False, False, 0)
    return widget


def card(*children):
    widget = box(*children)
    widget.get_style_context().add_class("bv-card")
    return widget


def mark(kind):
    """The state's sign; its meaning is also there for a screen reader."""
    sign, meaning = MARKS[kind]
    if kind == model.BUSY:
        widget = Gtk.Spinner(active=True, valign=Gtk.Align.START)
    else:
        widget = Gtk.Label(label=sign, valign=Gtk.Align.START, width_chars=2)
        widget.get_style_context().add_class("bv-mark")
        widget.get_style_context().add_class(f"bv-{kind}")
    widget.set_tooltip_text(meaning)
    widget.get_accessible().set_name(meaning)
    return widget


def button(text, handler, *, main=False, sensitive=True):
    widget = Gtk.Button(label=text, sensitive=sensitive, valign=Gtk.Align.CENTER)
    if main:
        widget.get_style_context().add_class("suggested-action")
    widget.connect("clicked", lambda *_: handler())
    return widget


def facts(lines):
    """A small table of names and values."""
    grid = Gtk.Grid(column_spacing=12, row_spacing=3)
    for at, (name, value) in enumerate(lines):
        head = label(name, "bv-dim", width=20)
        head.set_valign(Gtk.Align.START)
        grid.attach(head, 0, at, 1, 1)
        grid.attach(label(value, selectable=True), 1, at, 1, 1)
    return grid


class Window(Gtk.ApplicationWindow):
    def __init__(self, app):
        super().__init__(application=app, title="boundvault", icon_name="drive-removable-media")
        self.set_default_size(760, 560)
        self.set_size_request(480, 360)
        header = Gtk.HeaderBar(show_close_button=True, title="boundvault")
        self.back = Gtk.Button.new_from_icon_name("go-previous-symbolic", Gtk.IconSize.BUTTON)
        self.back.set_tooltip_text("Back to the sticks (Escape)")
        self.back.connect("clicked", lambda *_: self.leave())
        self.back.set_no_show_all(True)
        header.pack_start(self.back)
        menu = Gio.Menu()
        for text, name, handler in (("Stop using all sticks", "stop-all", self.stop_all),
                                    ("Manual", "manual", lambda: self.open(MANUAL)),
                                    ("About boundvault", "about", self.about)):
            action = Gio.SimpleAction.new(name, None)
            action.connect("activate", lambda _a, _p, handler=handler: handler())
            self.add_action(action)
            menu.append(text, f"win.{name}")
        more = Gtk.MenuButton(menu_model=menu, tooltip_text="Menu")
        more.add(Gtk.Image.new_from_icon_name("open-menu-symbolic", Gtk.IconSize.BUTTON))
        header.pack_end(more)
        again = Gtk.Button.new_from_icon_name("view-refresh-symbolic", Gtk.IconSize.BUTTON)
        again.set_tooltip_text("Look again (F5)")
        again.connect("clicked", lambda *_: self.refresh())
        header.pack_end(again)
        self.set_titlebar(header)

        self.stack = Gtk.Stack()
        self.list = box(spacing=10)
        self.stack.add_named(self._scrolled(self.list), "list")
        self.add(self.stack)
        self.page = None            # the page of a seal or a set-up, if one is open
        self.status = self.source = self.view = None
        self.shown, self.open_details = {}, set()
        self.working = None         # (mount point or None, text) of the one change that runs
        self.message = None         # (mark, headline, text) until the next action
        self.stale = ""
        self.outdated = False       # after a change, until everything was read again
        self._rounds = 0
        self._reading, self._again = False, False
        self.watch = None
        self.connect("delete-event", lambda *_: self._closing())
        self.gone, self._timer = False, 0
        self.connect("destroy", lambda *_: self._ended())
        self.connect("key-press-event", self._key)
        self.draw()
        self.refresh()
        self._start_watch()

    @staticmethod
    def _scrolled(child):
        child.set_property("margin", 16)
        scroller = Gtk.ScrolledWindow(hscrollbar_policy=Gtk.PolicyType.NEVER)
        scroller.add(child)
        return scroller

    # Reading ------------------------------------------------------------------

    def _ended(self):
        """What still runs ends by itself; nothing of it reaches the window any more."""
        self.gone = True
        self.watch.stop()
        if self._timer:
            GLib.source_remove(self._timer)

    def _post(self, function):
        GLib.idle_add(lambda: not self.gone and function() and False)

    def job(self, arguments, done, **options):
        return commands.Job(self._post, arguments, done, **options)

    def _start_watch(self):
        self._timer = 0
        self.watch = commands.Watch(self._post, self.refresh, self._watch_ended)
        return False

    def _watch_ended(self):
        """It should not end: look by ourselves, and start it again a little later."""
        self.refresh()
        self._timer = GLib.timeout_add_seconds(10, self._start_watch)

    def refresh(self):
        """Read everything again; one reading at a time, and a last one if asked meanwhile."""
        if self._reading:
            self._again = True
            return
        self._reading, self._again = True, False
        answers = {}

        def looked(place, left):
            def done(status, answer, errors):
                answers[place] = answer if answer is not None else {
                    "result": "failed", "error": commands.explain(status, None, errors)}
                left.discard(place)
                if not left:
                    self._read(answers)
            return done

        def first(place, left):
            def done(status, answer, errors):
                looked(place, left | {"-"})(status, answer, errors)
                left.discard(place)
                if left:
                    return
                found, source = answers["status"], answers["source"]
                places = set()
                if not model.failed(found) and not model.failed(source) and source.get("can_seal"):
                    places = {e.get("mountpoint") for name in ("drives", "others")
                              for e in (found.get(name) if isinstance(found.get(name), list) else ())
                              if isinstance(e, dict) and isinstance(e.get("mountpoint"), str)}
                if not places:
                    self._read(answers)
                waiting = set(places)
                for mount in places:
                    self.job(["source", "show", "--json", "--drive", mount], looked(mount, waiting),
                             timeout=commands.READING)
            return done
        left = {"status", "source"}
        self.job(["status", "--json"], first("status", left), timeout=commands.READING)
        self.job(["source", "show", "--json"], first("source", left), timeout=commands.READING)

    def _read(self, answers):
        self._reading = False
        if self._again and self._rounds < 3:        # something changed meanwhile: this is old already
            self._rounds += 1
            self.refresh()
            return
        self._rounds = 0
        self.outdated = self._again
        status, source = answers.pop("status"), answers.pop("source")
        try:
            self.view = model.view(status, source, answers)
            self.status, self.source, self.shown, self.stale = status, source, answers, ""
            self.read_at = datetime.datetime.now()
        except model.NotKnown as why:
            self.stale = str(why)
        except (AttributeError, KeyError, TypeError, ValueError):
            self.stale = "boundvault gave an answer that this window does not understand"
        if self.page:
            self.page.looked()
        self.draw()
        if self._again:
            self.refresh()

    # Drawing ------------------------------------------------------------------

    def draw(self):
        focus = self.get_focus()
        focused = getattr(focus, "bv_name", None)
        for child in self.list.get_children():
            self.list.remove(child)
        if self.message:
            kind, headline, text = self.message
            close = button("Close", self._forget_message)
            self.list.pack_start(self._line(kind, headline, text, close), False, False, 0)
        if self.stale:
            since = f"Not up to date since {self.read_at:%H:%M}" if self.view else "boundvault does not answer"
            self.list.pack_start(self._line(model.BAD, since, self.stale, button("Look again", self.refresh)),
                                 False, False, 0)
        if self.view:
            self._draw_view(self.view)
        elif not self.stale:
            self.list.pack_start(self._line(model.BUSY, "Looking for your sticks…", "", None), False, False, 0)
        self.list.show_all()
        if focused:
            for widget in self._named(self.list):
                if widget.bv_name == focused:
                    widget.grab_focus()

    def _named(self, parent):
        for child in parent.get_children() if isinstance(parent, Gtk.Container) else ():
            if hasattr(child, "bv_name"):
                yield child
            yield from self._named(child)

    def _forget_message(self):
        self.message = None
        self.draw()

    def _line(self, kind, headline, text, end):
        words = box(label(headline, "bv-title"), spacing=2)
        if text:
            words.pack_start(label(text, selectable=True), False, False, 0)
        line = box(mark(kind), vertical=False, spacing=10)
        line.pack_start(words, True, True, 0)
        if end:
            line.pack_end(end, False, False, 0)
        return card(line)

    def _draw_view(self, view):
        can = not self.stale and not self.working and not self.outdated
        for kind, text, act in view.notices:
            named = {"automatic": ("Set it up…", self.automatic), "unlock": ("Unlock…", lambda: self.key("unlock")),
                     "lock": ("Lock", lambda: self.key("lock"))}.get(act)
            self.list.pack_start(self._line(kind, text, "", button(*named, sensitive=can) if named else None),
                                 False, False, 0)
        if view.plugged:
            head = box(label("Plugged in", "bv-big"), vertical=False)
            ready = model.to_seal(view.plugged)
            if len(ready) > 1:
                head.pack_end(button(f"Seal these {len(ready)}…", lambda: self.seal(ready), main=True, sensitive=can),
                              False, False, 0)
            self.list.pack_start(head, False, False, 0)
            for row in view.plugged:
                self.list.pack_start(self._row(row, can), False, False, 0)
        elif view.listing_known:
            self.list.pack_start(label("No stick is plugged in.", "bv-big"), False, False, 0)
        if view.absent:
            self.list.pack_start(label("Not plugged in", "bv-big"), False, False, 0)
            for row in view.absent:
                self.list.pack_start(self._row(row, can), False, False, 0)

    def _row(self, row, can):
        kind, text = row.mark, row.text
        if self.working and self.working[0] and self.working[0] == row.mountpoint:
            kind, text = model.BUSY, self.working[1]
        head = box(mark(kind), vertical=False, spacing=10)
        words = box(label(row.title, "bv-title"), label(text), spacing=2)
        if row.reason:
            words.pack_start(label(row.reason, "bv-dim", selectable=True), False, False, 0)
        head.pack_start(words, True, True, 0)
        if row.button:
            act = button(model.BUTTONS[row.button], lambda: self.act(row), sensitive=can,
                         main=row.button in ("seal", "reread", "cleanup", "unlock"))
            act.bv_name = ("act", row.mountpoint)
            act.get_accessible().set_name(f"{model.BUTTONS[row.button]} ({row.title})")
            head.pack_end(act, False, False, 0)
        key = row.mountpoint or ("absent", row.listed)
        more = Gtk.Expander(label="Details", expanded=key in self.open_details)
        more.bv_name = ("details", key)
        more.connect("notify::expanded", lambda w, _: (self.open_details.add if w.get_expanded() else
                                                       self.open_details.discard)(key))
        copy = button("Copy as text", lambda: self.copy(row))
        quiet = box(copy, vertical=False, spacing=8)
        if row.listed and row.id:
            off = button("Take off the list…", lambda: self.remove(row), sensitive=can)
            off.bv_name = ("off", key)
            off.get_accessible().set_name(f"Take off the list… ({row.title})")
            quiet.pack_start(off, False, False, 0)
        more.add(box(facts(row.details), quiet))
        return card(head, more)

    def copy(self, row):
        lines = [f"{row.title}: {row.text}", row.reason, *(f"{name}: {value}" for name, value in row.details)]
        Gtk.Clipboard.get(Gdk.SELECTION_CLIPBOARD).set_text("\n".join(filter(None, lines)), -1)

    # Changes ------------------------------------------------------------------

    def act(self, row):
        """The main button of a row."""
        expect = ["--expect", row.id] if row.id else []
        if row.button == "seal":
            if row.foreign is None or self.ask(
                    "Replace a seal that is not yours?", "This computer does not trust who sealed this stick. What it "
                    "carries will be replaced.\nKey (not verified): " + (row.foreign or "not known"), "Go on"):
                self.seal([row])
        elif row.button == "setup":
            from .pages import SetupPage
            self.show_page(SetupPage(self, row))
        elif row.button == "look":
            self.refresh()
        elif row.button == "stop":
            self.change(row.mountpoint, "Stopping…", ["stop", "--json", *expect, row.mountpoint], "It could not be stopped")
        elif row.button == "start":
            self.start(row.mountpoint, expect)
        elif row.button == "reread":
            self.change(row.mountpoint, "Looking at the stick…", ["inspect", "--json", row.mountpoint],
                        "What is on the stick now cannot be used; it goes on with what it had",
                        fine=("ok", "incomplete", "not-for-this-computer", "key-not-available"),
                        then=lambda: self.start(row.mountpoint, expect))
        elif row.button == "cleanup":
            if row.id:
                self.change(row.mountpoint, "Cleaning up…", ["cleanup", "--drive", state.drive_key(row.id)],
                            "It could not be cleaned up", fine=None)
            elif self.ask("Stop using all sticks?", "It is not known any more which stick left something behind. "
                          "Cleaning up withdraws the contents of all of them.", "Stop using all"):
                self.stop_all()
        elif row.button == "unlock":
            self.key("unlock")

    def start(self, place, expect=()):
        self.change(place, "Getting ready…", ["start", "--wait", "--json", *expect, place], "Not everything worked",
                    fine=("ok", "not-for-this-computer"))

    def key(self, what):
        self.change(None, "", [what, "--json"], f"The key could not be {what}ed")

    def stop_all(self):
        self.change(None, "", ["cleanup"], "Not everything could be withdrawn", fine=None)

    def change(self, place, text, arguments, wrong, fine=("ok",), then=None):
        """Run one command that changes something; one at a time. `fine` None: no JSON, the
        exit status counts."""
        if self.working or self.page and self.page.busy():
            return

        def done(status, answer, errors):
            self.working, self.outdated = None, True
            good = status == 0 if fine is None else isinstance(answer, dict) and answer.get("result") in fine
            if not good:
                self.message = (model.BAD, wrong, f"{model.clean(commands.explain(status, answer, errors))}\n"
                                f"(boundvault {model.clean(' '.join(arguments))})")
            elif then:
                then()
                return
            self.draw()
            self.refresh()
        self.message, self.working = None, (place, text)
        self.draw()
        self.job(arguments, done)

    def automatic(self):
        """Show what `udevmon install` would do, then do it."""
        if self.working:
            return

        def shown(status, _, errors):
            self.working = None
            self.draw()
            if status:
                self.message = (model.BAD, "It cannot be set up here", model.clean(errors) + f"\nSee {MANUAL}")
                self.draw()
                return
            if self.ask("Have boundvault start by itself?", "udevmon will run boundvault for every stick that is "
                        "mounted, and boundvault.target will be installed, so that programs stop before the contents go.",
                        "Set it up"):
                self.change(None, "", ["udevmon", "install"], "It could not be set up", fine=None)
        self.message, self.working = None, (None, "")
        self.draw()
        self.job(["udevmon", "install", "--dry-run"], shown, timeout=commands.READING)

    def ask(self, question, text, yes):
        """Whether the user says yes; the other answer is the default."""
        dialog = Gtk.MessageDialog(transient_for=self, modal=True, message_type=Gtk.MessageType.QUESTION, text=question)
        dialog.format_secondary_text(text)
        dialog.add_buttons("Cancel", Gtk.ResponseType.CANCEL, yes, Gtk.ResponseType.YES)
        dialog.set_default_response(Gtk.ResponseType.CANCEL)
        answer = dialog.run()
        dialog.destroy()
        return answer == Gtk.ResponseType.YES

    # Pages --------------------------------------------------------------------

    def seal(self, rows):
        from .pages import SealPage
        self.show_page(SealPage(self, [(row.mountpoint, row.id, row.title) for row in rows]))

    def remove(self, row):
        from .pages import RemovePage
        self.show_page(RemovePage(self, row))

    def show_page(self, page):
        self.message = None
        self.close_page()
        self.page = page
        page.scroller = self._scrolled(page.box)
        page.scroller.show_all()
        self.stack.add_named(page.scroller, "page")
        self.stack.set_visible_child_name("page")
        self.back.show()
        page.begin()

    def close_page(self):
        if self.page:
            self.stack.set_visible_child_name("list")
            self.stack.remove(self.page.scroller)
            self.page = None
            self.back.hide()

    def leave(self):
        """Back to the list, if the page can be left now."""
        if self.page and not self.page.busy():
            self.page.forget()
            self.close_page()
            self.refresh()

    def _key(self, _widget, event):
        if event.keyval == Gdk.KEY_F5:
            self.refresh()
        elif event.keyval == Gdk.KEY_Escape and self.page:
            self.leave()
        else:
            return False
        return True

    def _closing(self):
        """True keeps the window open."""
        busy = self.page.busy() if self.page else ""
        if busy == "writing":
            self.page.say("It is being written. Wait until it is done, then close the window.")
            return True
        if busy:
            self.page.cancel()
            self.page.say("Stopping… Close the window when it has stopped.")
            return True
        return False

    def open(self, address):
        Gtk.show_uri_on_window(self, address, Gdk.CURRENT_TIME)

    def about(self):
        dialog = Gtk.AboutDialog(transient_for=self, modal=True, program_name="boundvault", version=__version__,
                                 logo_icon_name="drive-removable-media", website=MANUAL, license_type=Gtk.License.GPL_3_0,
                                 comments="Credentials on a stick that only your computers can open")
        dialog.run()
        dialog.destroy()

    def eject(self, place, mount, done):
        """Unmount with udisks, as the file manager does. Not a command of boundvault. `mount`
        is what `watching.mount` said of this stick: another one is left alone."""
        if mount is None or watching.mount(place) != mount:
            done("another stick is there now, or none")
            return
        if mount[1].startswith("0:"):       # a filesystem that does not name its device
            done("use the file manager for this one")
            return
        try:                                # by the device that was looked at, not by the folder
            process = Gio.Subprocess.new(
                ["udisksctl", "unmount", "--no-user-interaction", "-b",
                 os.path.realpath(f"/dev/block/{mount[1]}")],       # udisks knows no links
                Gio.SubprocessFlags.STDOUT_SILENCE | Gio.SubprocessFlags.STDERR_PIPE)
        except GLib.Error as exc:
            done(str(exc.message))
            return

        def ended(process, result):
            _, _, errors = process.communicate_utf8_finish(result)
            if not self.gone:
                done("" if process.get_successful() else model.clean(errors or "it could not be unmounted"))
        process.communicate_utf8_async(None, None, ended)

    @staticmethod
    def can_eject():
        return bool(shutil.which("udisksctl"))


class Application(Gtk.Application):
    def __init__(self):
        super().__init__(application_id=APP_ID)

    def do_startup(self):
        Gtk.Application.do_startup(self)
        style = Gtk.CssProvider()
        style.load_from_data(CSS)
        Gtk.StyleContext.add_provider_for_screen(Gdk.Screen.get_default(), style,
                                                 Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION)

    def do_activate(self):
        window = self.get_active_window()
        if not window:
            window = Window(self)
            window.show_all()
        window.present()
