# SPDX-License-Identifier: GPL-3.0-or-later
"""The window with a stand-in for boundvault (fake_boundvault.py), on a screen of its own (Xvfb).

Each case runs in a process of its own: `python3 test_gui_window.py CASE` there."""
import json
import os
import pathlib
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import unittest

HERE = pathlib.Path(__file__).resolve().parent
MOUNTS = {"daily": "/media/me/DAILY", "spare": "/media/me/SPARE"}


def world(**changes):
    """What the stand-in answers: daily is in use, spare must be sealed again, KEYS is new."""
    from test_gui_model import listed, source, status, used
    spare = listed("spare", "S2", seal_needed=True, reasons=["bundle cloud has changed"])
    drives = [listed(), spare]
    sources = {**source(*drives), "bundles": [{"name": "cloud", "hosts": ["laptop"], "items": [], "problem": ""}]}
    new = {"id": ":BBBB-0005", "mountpoint": "/media/me/KEYS", "state": "not-sealed", "problem": "", "advice": "",
           "name": None, "label": "KEYS", "signer_key": ""}
    shown = {place: {**sources, "drive": {"name": name, "serial": serial, "fs_uuid": uuid}}
             for name, serial, uuid, place in (("daily", "S1", "AAAA-0001", MOUNTS["daily"]), ("spare", "S2", "AAAA-0001", MOUNTS["spare"]),
                                               (None, "", "BBBB-0005", "/media/me/KEYS"))}
    preview = {"result": "ok", "contents_checked": True, "actions": ["sync"],
               "bundles": [{"name": "cloud", "hosts": ["laptop"], "items": []}]}
    return {"status": status(used(), used(id="S2:AAAA-0001", mountpoint=MOUNTS["spare"], name="spare"), others=[new]),
            "source": sources, "shown": shown, "preview": {"*": preview},
            "apply": {"result": "ok", "seal_again": ["new"], "changes": [
                {"do": "drive-add", "name": "new", "changed": True, "text": "list drive new"}]}, **changes}


class User:
    """Looks at the window and presses its buttons."""

    def __init__(self, top):
        sys.path.insert(0, str(HERE.parent / "src"))
        from boundvault.gui import commands
        commands.COMMAND = [sys.executable, str(HERE / "fake_boundvault.py")]
        from boundvault.gui import window
        from gi.repository import Gtk
        self.Gtk, self.top = Gtk, top
        self.app = window.Application()
        self.app.register()
        self.app.activate()
        self.window = self.app.get_active_window()

    def all(self, parent=None):
        todo = [parent or self.window]
        while todo:
            widget = todo.pop(0)
            if widget.get_mapped():
                yield widget
                if isinstance(widget, self.Gtk.Container):
                    todo += widget.get_children()

    def text(self):
        return "\n".join(w.get_text() for w in self.all() if isinstance(w, self.Gtk.Label))

    def wait(self, condition, what, seconds=10):
        end = time.monotonic() + seconds
        while not condition():
            assert time.monotonic() < end, f"never: {what}\n{self.text()}"
            while self.Gtk.events_pending():
                self.Gtk.main_iteration()
            time.sleep(0.01)

    def see(self, *words):
        for word in words:
            self.wait(lambda: word in self.text(), word)

    def button(self, name):
        for widget in self.all():
            if isinstance(widget, self.Gtk.Button) and widget.get_label() == name:
                return widget
        return None

    def press(self, name):
        self.wait(lambda: self.button(name) and self.button(name).get_sensitive(), f"{name} can be pressed")
        self.button(name).clicked()

    def log(self):
        return (self.top / "log").read_text().splitlines()

    def change(self, **changes):
        now = json.loads((self.top / "world.json").read_text())
        (self.top / "new").write_text(json.dumps({**now, **changes}))
        (self.top / "new").rename(self.top / "world.json")


def case_list(user):
    user.see("daily", "In use, signed by desktop", "Must be sealed again", "Not a boundvault stick")
    changing = [line for line in user.log() if line.split()[0] not in ("status", "source") or "apply" in line]
    assert not changing, changing            # nothing happens by opening it


def case_seal(user):
    user.press("Seal…")
    user.see("Seal spare?", "can be opened by laptop")
    user.press("Seal")
    user.see("Sealed", "Number 5")
    assert "seal --json --progress --expect S2:AAAA-0001 /media/me/SPARE" in user.log(), user.log()
    user.press("Back to the sticks")
    user.see("Plugged in")


def case_seal_two(user):
    user.press("Seal these 2…")
    user.see("Seal daily and spare?")
    user.press("Seal")
    user.see("2 of 2 sealed")
    assert sum(line.startswith("seal --json --progress") for line in user.log()) == 1       # one passphrase


def case_cancel(user):
    user.press("Seal…")
    user.press("Seal")
    user.see("Waiting for your passphrase")
    user.window.leave()
    user.see("Waiting for your passphrase")          # not left while it runs
    user.press("Cancel")
    user.see("Cancelled. Nothing was changed")


def case_close_while_writing(user):
    user.press("Seal…")
    user.press("Seal")
    user.see("Writing spare")
    assert user.window._closing() is True
    assert not user.button("Cancel").get_sensitive()
    user.see("It is being written", "Number 5")
    assert user.window._closing() is False


def case_seal_refused(user):
    user.press("Seal…")
    user.press("Seal")
    user.see("spare was not sealed", "the passphrase was wrong", "Not known whether the stick can be used.")


def case_another_stick(user):
    user.press("Seal…")
    user.see("spare cannot be sealed", "another drive is there now")
    assert not any("--progress" in line for line in user.log())


def case_setup(user):
    user.press("Set up this stick…")
    user.see("Set up KEYS", "no serial number")
    page = user.window.page
    for name, good in (("", False), ("Big", False), ("daily", False), ("-x", False), ("new", True)):
        page.name.set_text(name)
        assert user.button("Next").get_sensitive() is good, name
    assert page.bundles["cloud"].get_active() and page.actions["sync"].get_active()     # like the first one
    for tick in (page.bundles["cloud"], page.actions["sync"]):
        tick.set_active(False)
    assert not user.button("Next").get_sensitive()       # it would carry nothing
    for tick in (page.bundles["cloud"], page.actions["sync"]):
        tick.set_active(True)
    assert user.window.get_default_widget() is page.next     # Enter in the name
    assert [row[0] for row in page.which.get_model()] == ["away", "gone"]     # not those that are in
    page.lost.set_active(True)
    assert not user.button("Next").get_sensitive()
    page.lost.set_active(False)
    user.press("Next")
    user.see("list drive new")
    assert "source apply --json" not in user.log()
    user.press("Back")
    user.see("The same as")
    assert page.name.get_text() == "new" and page.bundles["cloud"].get_active()      # nothing to type again
    user.press("Next")
    user.see("list drive new")
    user.press("Add it to the list")
    user.see("Seal new?")
    assert "source apply --json" in user.log()


def open_details(user, name):
    """Open Details of a row, and return its button for taking it off the list."""
    def found():
        for widget in user.all():
            if isinstance(widget, user.Gtk.Button) and widget.get_accessible().get_name() == f"Take off the list… ({name})":
                return widget
        return None
    user.see(name)
    row = next(r for r in (*user.window.view.plugged, *user.window.view.absent) if r.listed == name)
    user.window.open_details.add(row.mountpoint or ("absent", name))
    user.window.draw()
    user.wait(lambda: found() and found().get_sensitive(), f"the button of {name}")
    return found()


def case_take_off(user):
    """One that is not in: a page, a dry run, and only then the change."""
    user.see("away")
    closed = [w for w in user.all() if isinstance(w, user.Gtk.Expander)]
    assert closed and not any(w.get_expanded() for w in closed)
    for w in user.all():                    # only below Details, not among the main buttons
        if isinstance(w, user.Gtk.Button) and w.get_label() == "Take off the list…":
            assert w.get_ancestor(user.Gtk.Expander), w
    open_details(user, "away").clicked()
    user.see("Take “away” off the list?", "still listed for the program sync", "your computers still accept it",
             "delete the folder", "bundle cloud, can be opened by laptop")
    assert "source apply --json" not in user.log()
    user.press("Cancel")
    user.see("Plugged in")
    assert "source apply --json" not in user.log()
    open_details(user, "away").clicked()
    user.press("Take it off the list")
    assert user.window._closing() is True                   # written to its end
    user.see("away is off the list", "Nothing on the stick was changed")
    [steps] = json.loads((user.top / "steps").read_text())
    assert steps == {"do": "drive-remove", "name": "away", "expect": "away:AAAA-0001"}, steps
    user.press("Back to the sticks")
    user.see("Plugged in")


def case_take_off_plugged(user):
    """One that is in; it does not matter if it is pulled meanwhile. A failure stays on the page."""
    open_details(user, "spare").clicked()
    user.see("Take “spare” off the list?")
    now = world()["status"]
    user.change(status={**now, "drives": now["drives"][:1]})
    user.window.refresh()
    user.wait(lambda: not user.window._reading, "read")
    user.see("Take “spare” off the list?")
    user.change(apply={"result": "other-drive", "error": "spare is another drive by now"})
    user.press("Take it off the list")
    user.see("It was not taken off the list", "spare is another drive by now")


def case_take_off_emptied(user):
    """Its owner deleted everything on it while it was in use."""
    now = world()
    now["status"]["drives"][1]["seal_gone"] = True
    now["shown"][MOUNTS["spare"]]["drives"][1].update(now=None, reasons=["not sealed yet"])
    user.change(status=now["status"], shown=now["shown"])
    user.window.refresh()
    user.see("Nothing is sealed on the stick any more", "take it off the list, under Details")
    assert not user.button("Seal…") and not user.button("Read it again")
    open_details(user, "spare").clicked()
    user.see("Take “spare” off the list?", "Its other files, if it has any, are still there", "stays in use until you stop")
    assert "still accept it" not in user.text()
    user.press("Take it off the list")
    user.see("spare is off the list", "Its other files, if it has any, are still there")


def case_take_off_again(user):
    """Check again shows the list as it is now, not as it was when the page was opened."""
    source = world()["source"]
    fine = json.loads((user.top / "world.json").read_text())["apply"]
    user.change(apply={"result": "failed", "error": "the folder is being changed"})
    open_details(user, "spare").clicked()
    user.see("spare cannot be taken off the list", "the folder is being changed")
    source["drives"][1]["after"]["actions"] = ["sync", "backup"]
    user.change(apply=fine, shown={MOUNTS["spare"]: source})
    user.press("Check again")
    user.see("Take “spare” off the list?", "still listed for the programs sync, backup")
    assert any(line == f"source show --json --drive {MOUNTS['spare']}" for line in user.log())


def case_setup_cut(user):
    """The list is written to its end, also if the window is to be closed; a stick that is in is not lost."""
    user.press("Set up this stick…")
    page = user.window.page
    page.name.set_text("new")
    page.lost.set_active(True)
    page.which.set_active_id("away")
    user.press("Next")
    user.see("list drive new")
    absent = user.window.view.absent
    user.window.view.absent = [row for row in absent if row.listed != "away"]
    user.press("Add it to the list")
    user.see("away is not lost", "Nothing was changed")
    assert "source apply --json" not in user.log()
    user.press("Change it")
    user.press("Next")
    user.press("Add it to the list")
    assert user.window._closing() is True
    user.see("It is being written", "Seal new?")


def case_helper_holds_the_pipe(user):
    """The answer comes although a program that the command started goes on."""
    from boundvault.gui import commands
    answers = []
    commands.COMMAND = ["sh", "-c", "sleep 30 & echo '{\"result\": \"ok\"}'; echo word >&2"]
    user.window.job([], lambda *answer: answers.append(answer))
    user.wait(lambda: answers, "the answer")
    assert answers == [(0, {"result": "ok"}, "word")], answers


def case_nonsense(user):
    """An answer of another shape does not stop the reading for good."""
    user.see("Plugged in")
    good = world()["status"]
    for drives in ([None], 7, [{"mountpoint": []}], [{**good["drives"][0], "actions": [{"name": "x", "status": []}]}]):
        user.change(status={**good, "drives": drives})
        user.window.refresh()
        user.wait(lambda: not user.window._reading, "read")
    user.change(status=good)
    user.window.refresh()
    user.wait(lambda: not user.window._reading and not user.window.stale, "up to date again")


def case_eject(user):
    """By the device that was looked at; and leaving the page stops it before the next stick."""
    from boundvault.gui import window
    tools = user.top / "bin"
    tools.mkdir()
    (tools / "udisksctl").write_text(f"#!/bin/sh\necho $* >> {user.top}/ejected; sleep .5\n")
    (tools / "udisksctl").chmod(0o755)
    os.environ["PATH"] = f"{tools}:{os.environ['PATH']}"
    window.watching.mount = lambda place: ["1", "8:1" if place == MOUNTS["daily"] else "8:17", 1]
    user.press("Seal these 2…")
    user.press("Seal")
    user.press("Eject them")
    user.wait((user.top / "ejected").exists, "the first one")
    user.window.leave()
    end = time.monotonic() + 1.5
    user.wait(lambda: time.monotonic() > end, "some time")
    assert (user.top / "ejected").read_text() == \
        f"unmount --no-user-interaction -b {os.path.realpath('/dev/block/8:1')}\n"


def case_stop_fails(user):
    user.press("Stop using")
    user.see("It could not be stopped", "a file is busy", "(boundvault stop --json --expect S1:AAAA-0001 /media/me/DAILY)")


def case_no_answer(user):
    user.see("Plugged in")
    user.change(status={"result": "failed", "error": "no runtime folder"})
    user.window.refresh()
    user.see("Not up to date since", "no runtime folder")
    assert not user.button("Stop using").get_sensitive()
    user.change(status=world()["status"])
    user.press("Look again")
    user.wait(lambda: "Not up to date" not in user.text(), "up to date again")


def case_left_behind(user):
    """Stopping everything does not make the row of a stick that has gone look busy."""
    user.see("Its contents were not all withdrawn")
    user.window.working = (None, "")
    user.window.draw()
    assert not any(isinstance(w, user.Gtk.Spinner) for w in user.all()), user.text()


def case_gone(user):
    """A stick that is pulled ends its page, before anything is written."""
    user.press("Seal…")
    user.see("Seal spare?")
    now = world()["status"]
    user.change(status={**now, "drives": now["drives"][:1]})
    user.window.refresh()
    user.see("spare is not there any more", "Nothing was changed")
    user.press("Back")
    user.see("Plugged in")


def case_twice(user):
    """A second click while a command runs does nothing."""
    user.press("Set up this stick…")
    user.window.page.name.set_text("new")
    for _ in range(3):
        user.button("Next").clicked()
    user.see("list drive new")
    assert user.log().count("source apply --dry-run --json") == 1


def case_slow_reading(user):
    """A command that closes its output and does not end is ended."""
    from boundvault.gui import commands
    answers = []
    commands.COMMAND = [sys.executable, "-c", "import os, time; os.close(1); os.close(2); time.sleep(60)"]
    user.window.job([], lambda *answer: answers.append(answer), timeout=0.5)
    user.wait(lambda: answers, "the answer")
    assert answers[0][0] == -signal.SIGKILL, answers
    commands.COMMAND = ["/nonexistent/boundvault"]
    user.window.job([], lambda *answer: answers.append(answer))
    user.wait(lambda: len(answers) == 2, "the failure")
    assert "No such file" in answers[1][2]


def case_markup(user):
    user.see("<b>desktop")           # shown as it is


BUSY = {"result": "failed", "error": "a file is busy"}
CASES = {"list": {}, "seal": {}, "seal_two": {}, "cancel": {"wait": 100}, "close_while_writing": {"write": 1},
         "seal_refused": {"seal_fails": True}, "another_stick": {}, "setup": {}, "stop_fails": {"other": {"stop": BUSY}},
         "no_answer": {}, "markup": {}, "left_behind": {}, "gone": {}, "twice": {}, "slow_reading": {},
         "setup_cut": {"write": 1}, "helper_holds_the_pipe": {}, "nonsense": {}, "eject": {},
         "take_off": {"write": 1}, "take_off_plugged": {}, "take_off_again": {}, "take_off_emptied": {}}


def screen():
    """Why these tests cannot run here, or ''."""
    if not shutil.which("Xvfb"):
        return "no Xvfb"
    try:
        import gi
        gi.require_version("Gtk", "3.0")
    except (ImportError, ValueError):
        return "no GTK 3 for this Python"
    return ""


@unittest.skipIf(screen(), screen())
class Window(unittest.TestCase):
    def run_case(self, name):
        with tempfile.TemporaryDirectory() as top:
            made = world(**CASES[name])
            if name in ("seal_two", "eject"):
                for look in (made["source"], *made["shown"].values()):
                    look["drives"][0].update(seal_needed=True, reasons=["changed"])
            if name in ("setup", "setup_cut", "take_off"):
                made["source"]["drives"] += [{**made["source"]["drives"][0], "name": n, "serial": n} for n in ("away", "gone")]
            if name == "another_stick":
                made["preview"]["*"] = {"result": "other-drive", "error": "another drive is there now"}
            if name == "left_behind":
                made["status"]["drives"][0].update(running=False, mountpoint=None)
            if name == "markup":
                made["status"]["drives"][0]["signer"] = "<b>desktop"
            pathlib.Path(top, "world.json").write_text(json.dumps(made))
            read, write = os.pipe()
            server = subprocess.Popen(["Xvfb", "-displayfd", str(write), "-screen", "0", "1000x800x24", "-nolisten", "tcp"],
                                      pass_fds=(write,), stderr=subprocess.DEVNULL)
            os.close(write)
            try:
                with os.fdopen(read) as file:
                    display = file.readline().strip()
                done = subprocess.run(
                    [sys.executable, __file__, name], cwd=HERE, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                    timeout=60, env={**os.environ, "DISPLAY": f":{display}", "FAKE": top, "GDK_BACKEND": "x11",
                                     "NO_AT_BRIDGE": "1", "GSETTINGS_BACKEND": "memory", "HOME": top,
                                     "GTK_THEME": "Adwaita"})
            finally:
                server.send_signal(signal.SIGTERM)
                server.wait()
            self.assertEqual(done.returncode, 0, done.stdout)
            self.assertNotIn("Traceback", done.stdout)
            self.assertNotIn("CRITICAL", done.stdout)


def _test(name):
    return lambda self: self.run_case(name)


for _name in CASES:
    setattr(Window, f"test_{_name}", _test(_name))

if __name__ == "__main__":
    if len(sys.argv) == 2 and sys.argv[1] in CASES:
        someone = User(pathlib.Path(os.environ["FAKE"]))
        globals()[f"case_{sys.argv[1]}"](someone)
        someone.window.destroy()
    else:
        unittest.main()
