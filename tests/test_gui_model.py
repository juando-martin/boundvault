# SPDX-License-Identifier: GPL-3.0-or-later
"""The window's logic: what a drive's state is, from the answers of the commands. No GTK."""
import copy
import itertools
import unittest

import helpers  # noqa: F401  (finds the program, keeps away from the real session)
from boundvault.gui import model

PLACE = "/media/me/DAILY"


def used(**changes):
    """A drive in use with which nothing is wrong."""
    return {"id": "S1:AAAA-0001", "mountpoint": PLACE, "running": True, "ready": True, "signer": "desktop",
            "sequence": 4, "sealed_again": False, "seal_gone": False, "problem": "", "name": "daily", "label": "DAILY", "hooks": [],
            "locked": [], "kept": [], "files": ["sync/rclone.conf"], "variables": [], "ssh_keys": [],
            "bundles": [{"name": "cloud", "state": "ok", "problem": ""}],
            "actions": [{"name": "sync", "registered": True, "status": 0, "error": ""}], **changes}


def listed(name="daily", serial="S1", **changes):
    after = {"bundles": [{"name": "cloud", "hosts": ["laptop"], "other_keys": 0}], "actions": ["sync"]}
    return {"name": name, "serial": serial, "fs_uuid": "AAAA-0001", "now": after, "after": after,
            "seal_needed": False, "reasons": [], "problem": "", **changes}


def source(*drives, name="daily", can_seal=True):
    return {"result": "ok", "error": "", "can_seal": can_seal, "problem": "", "drives": list(drives or [listed()]),
            "bundles": [], "hosts": [], "drive": {"name": name, "serial": "S1", "fs_uuid": "AAAA-0001"}}


def status(*drives, others=[], **changes):
    return {"target": True, "automatic": True, "configuration": "", "ssh_keys_problem": "", "key": "open",
            "drives": list(drives), "others": others and list(others), **changes}


def row(entry, look=None, sealing=True):
    look = source(can_seal=sealing) if look is None else look
    name = "drives" if "running" in entry else "others"
    found = model.view({**status(), name: [entry]}, look, {PLACE: look})
    return found.plugged[0]


class States(unittest.TestCase):
    def check(self, row, mark, button, *words):
        self.assertEqual((row.mark, row.button), (mark, button), row)
        for word in words:
            self.assertIn(word, f"{row.text} {row.reason}")

    def test_all_right(self):
        self.check(row(used()), "ok", "stop", "In use", "desktop", "1 program told", "1 file")
        self.check(row(used(), sealing=False), "ok", "stop", "In use")

    def test_green_needs_every_fact(self):
        """A field that is missing, null or of another kind never gives green."""
        green = used()
        for name in ("running", "ready", "signer", "sequence", "sealed_again", "seal_gone", "problem", "hooks", "locked", "kept",
                     "files", "variables", "ssh_keys", "bundles", "actions"):
            for bad in (None, "?", 7, {}, [7]):
                if isinstance(bad, type(green[name])) and bad != [7] or bad == [7] and name in (
                        "files", "variables", "ssh_keys"):
                    continue
                with self.subTest(name=name, bad=bad):
                    self.assertNotEqual(row({**green, name: bad}).mark, "ok")
            if name != "running":
                with self.subTest(name=name, missing=True):
                    self.assertNotEqual(row({k: v for k, v in green.items() if k != name}).mark, "ok")
        for name, inner in (("bundles", "state"), ("actions", "registered"), ("actions", "error")):
            entry = copy.deepcopy(green)
            del entry[name][0][inner]
            self.check(row(entry), "unknown", "look")
        self.check(row(used(bundles=[{"name": "a", "state": "new-state"}])), "unknown", "look")

    def test_green_needs_to_know_about_the_seal(self):
        self.check(row(used(), source(listed(seal_needed=None))), "unknown", "look")
        self.check(row(used(), source(listed(problem="two bundles want it"))), "unknown", "look", "two bundles")
        self.check(row(used(), {"result": "failed", "error": "no such folder"}), "unknown", "look", "no such folder")
        self.check(row(used(), source(listed(name="other"))), "unknown", "look")
        nameless = source()
        del nameless["drive"]["name"]
        self.check(row(used(), nameless), "unknown", "look")
        self.check(row(used(id="S7:AAAA-0001")), "unknown", "look", "another stick was there")
        self.assertEqual(row(used(), source(name=None)).mark, "ok")     # not listed: sealed elsewhere

    def test_what_is_wrong_comes_before_green(self):
        self.check(row(used(), source(listed(seal_needed=True, reasons=["cloud changed"]))), "warn", "seal", "cloud changed")
        self.check(row(used(sealed_again=True)), "warn", "reread")
        self.check(row(used(older_than=7)), "warn", "seal", "older seal", "number 7")
        self.check(row(used(older_than=7), sealing=False), "warn", "stop", "older seal")
        self.assertNotEqual(row(used(older_than="7")).mark, "ok")
        self.check(row(used(older_than=7, sealed_again=True)), "warn", "reread")     # it was put right
        self.check(row(used(problem="the key is not there", key="missing")), "warn", "look", "the key is not")
        self.check(row(used(problem="locked", key="locked")), "warn", "unlock")
        self.check(row(used(ready=False)), "busy", "")
        self.check(row(used(running=False, id=None, mountpoint=None)), "warn", "cleanup")
        self.check(row(used(bundles=[{"name": "cloud", "state": "partly", "problem": ""}])), "warn", "stop", "cloud")
        self.check(row(used(actions=[{"name": "sync", "registered": True, "status": 3, "error": ""}])),
                   "warn", "stop", "status 3")
        nothing_to_run = [{"name": "sync", "registered": True, "status": None, "error": ""}]
        self.check(row(used(actions=nothing_to_run)), "ok", "stop")
        self.check(row(used(hooks=[{"program": "p", "status": None, "error": ""}])), "unknown", "look")
        self.check(row(used(hooks=[{"program": "p", "status": None, "error": "took too long"}])), "warn", "stop", "too long")
        self.check(row(used(locked=[{"name": "db", "dest": "x", "state": "unusable", "problem": "damaged"}])),
                   "warn", "stop", "damaged")

    def test_programs_that_are_not_for_this_computer(self):
        self.check(row(used(actions=[{"name": "sync", "registered": False, "status": None, "error": ""}])), "ok", "stop")
        self.check(row(used(bundles=[{"name": "cloud", "state": "other-computer", "problem": ""}], files=[])),
                   "ok", "stop", "Nothing on it is for this computer")

    def test_kept_by_another_drive(self):
        for differs, mark, word in ((False, "info", "the same"), (True, "warn", "OTHER"), (None, "warn", "not known"),
                                    (7, "warn", "not known")):
            kept = [{"type": "file", "name": "sync/rclone.conf", "drive": "S2:X", "differs": differs}]
            self.check(row(used(kept=kept)), mark, "stop", word)

    def test_not_in_use(self):
        def other(state, **changes):
            return {"id": "S1:AAAA-0001", "mountpoint": PLACE, "state": state, "problem": "why", "advice": "do this",
                    **changes}
        nameless = source(name=None)
        self.check(row(other("not-started")), "info", "start")
        self.check(row(other("not-trusted")), "bad", "seal", "why", "do this")
        self.check(row(other("not-trusted"), nameless), "bad", "")
        self.check(row(other("failed")), "bad", "seal")
        self.check(row(other("not-sealed"), nameless), "unknown", "setup")
        self.check(row(other("not-sealed"), nameless, sealing=False), "unknown", "setup")
        self.check(row(other("not-sealed"), source(can_seal=False)), "unknown", "")
        self.check(row(other("something-new")), "unknown", "look")
        self.check(row(other("not-started", id=None)), "unknown", "look", "no identity")
        foreign = row(other("not-trusted", signer_key="SHA256:x"))
        self.assertEqual((foreign.foreign, row(other("failed")).foreign), ("SHA256:x", None))
        self.assertEqual(model.to_seal([foreign]), [])

    def test_two_that_look_the_same(self):
        twin = {**used(), "mountpoint": "/media/me/COPY"}
        found = model.view(status(used(), twin), source(), {PLACE: source(), "/media/me/COPY": source()})
        self.assertEqual({(r.mark, r.button) for r in found.plugged}, {("bad", "")})

    def test_the_whole_computer(self):
        def marks(**changes):
            return [n[0] for n in model.view(status(**changes), source(), {}).notices]
        self.assertEqual(marks(), [])
        for changes in ({"configuration": "x"}, {"ssh_keys_problem": "x"}, {"target": False}, {"target": None},
                        {"automatic": False}, {"automatic": None}, {"others": None}, {"drives": None},
                        {"key": "locked"}):
            with self.subTest(changes):
                self.assertEqual(len(marks(**changes)), 1)
        self.assertEqual(marks(key="locked"), ["warn"])             # no program to ask with
        self.assertEqual(marks(key="locked", askpass="/x"), ["info"])
        for problem, wanted in (("no signing key is set", 1), ("", 1)):
            broken = {**source(can_seal=False), "source": "/home/me/source", "problem": problem}
            self.assertEqual(len(model.view(status(), broken, {}).notices), wanted)
        self.assertEqual(model.view(status(), source(can_seal=False), {}).notices, [])     # it only opens
        waiting = used(problem="locked", key="locked")
        found = model.view(status(waiting, key="locked", askpass="/x"), source(), {PLACE: source()})
        self.assertEqual((found.notices, found.plugged[0].button), ([], "unlock"))   # one button is enough
        self.assertFalse(model.view(status(others=None), source(), {}).listing_known)
        for answer in (None, [], {"result": "failed", "error": "x"}):
            self.assertRaises(model.NotKnown, model.view, answer, source(), {})
        self.assertEqual(len(model.view(status(), None, {}).notices), 1)

    def test_not_plugged_in(self):
        found = model.view(status(used()), source(
            listed(), listed("b", "S2", seal_needed=True), listed("c", "S3", seal_needed=None), listed("d", "S4")),
            {PLACE: source()})
        self.assertEqual([(r.title, r.mark) for r in found.absent], [("b", "warn"), ("c", "unknown"), ("d", "info")])


class Removal(unittest.TestCase):
    NOTHING = {"bundles": [], "actions": []}

    def test_listed_to_carry_nothing(self):
        """The state says that the stick can be taken off, plugged in or not, whatever else it says."""
        for changes in ({"seal_needed": True, "reasons": ["bundle cloud removed"]}, {}):
            entry = listed(after=self.NOTHING, **changes)
            for found in (row(used(), source(entry)), model.view(status(), source(entry), {}).absent[0]):
                self.assertIn("listed to carry nothing", found.reason)
            self.assertIn("bundle cloud removed" if changes else "", found.reason)
        for after in (None, listed()["after"], {**self.NOTHING, "actions": ["sync"]}, {}):
            entry = listed(after=after)
            for found in (row(used(), source(entry)), model.view(status(), source(entry), {}).absent[0]):
                self.assertNotIn("carry nothing", found.reason)

    def test_what_the_page_says(self):
        def page(entry):
            found = model.view(status(), source(entry), {}).absent[0]
            lines, notes = model.removal(source(entry), found)
            return "\n".join(f"{name}: {text}" for name, text in lines), "\n".join(text for _, text in notes)
        lines, notes = page(listed(now={"bundles": [{"name": "cloud", "hosts": ["laptop"], "other_keys": 1}],
                                        "actions": []}))
        self.assertIn("Last sealed with: bundle cloud, can be opened by laptop, a computer that is not listed", lines)
        self.assertIn("Identity: S1:AAAA-0001", lines)
        for words in ("still listed for the program sync", "step of its own", "still accept it", "cannot open what boundvault sealed",
                      "other files on the stick are not protected", "leaves its other files", "deletes everything"):
            self.assertIn(words, notes)
        lines, notes = page(listed(after=self.NOTHING))
        self.assertIn("Listed to carry: nothing", lines)
        self.assertNotIn("program", notes)
        lines, notes = page(listed(now=None, after=None, problem="there is no bundle x"))
        self.assertNotIn("Last sealed", lines)
        self.assertIn("there is no bundle x", notes)

    def test_one_that_is_in_is_described_by_what_is_on_it(self):
        look = source(listed(now={"bundles": [], "actions": ["other"]}))
        lines, _ = model.removal(look, row(used(), look))
        self.assertIn(("Last sealed with", "program other"), lines)

    def test_emptied_by_its_owner(self):
        """Not a new seal: it is offered to stop it, and to take it off the list."""
        bare = listed(now=None, seal_needed=True, reasons=["not sealed yet"])
        found = row(used(seal_gone=True), source(bare))
        self.assertEqual((found.mark, found.button), ("warn", "stop"))
        self.assertIn("Nothing is sealed on the stick any more", found.text)
        self.assertEqual(row(used(seal_gone=True, problem="key not available"), source(bare)).button, "stop")
        for words in ("stays until you stop", "take it off the list"):
            self.assertIn(words, found.reason)
        lines, notes = model.removal(source(bare), found)
        notes = "\n".join(text for _, text in notes)
        self.assertNotIn("Last sealed with", dict(lines))
        self.assertIn("still listed for the program sync", notes)
        self.assertIn("stays in use until you stop", notes)
        self.assertIn("other files, if it has any, are still there, and boundvault does not protect them", notes)
        self.assertNotIn("still accept", notes)
        self.assertNotIn("take it off", row(used(seal_gone=True), sealing=False).reason)
        # Stopped, or plugged in again.
        idle = {"id": "S1:AAAA-0001", "mountpoint": PLACE, "state": "not-sealed", "problem": "", "advice": "",
                "name": "daily", "label": "DAILY", "signer_key": None}
        found = row(idle, source(bare))
        self.assertEqual(found.button, "seal")
        self.assertIn("nothing is sealed on it", found.text)
        self.assertIn("take it off the list", found.reason)
        self.assertNotIn("in use", model.left_on(found))
        self.assertNotIn("take it off", row({**idle, "name": None}, source(name=None)).reason)

    def test_steps(self):
        self.assertEqual(model.remove_steps("daily", "S1:X"),
                         [{"do": "drive-remove", "name": "daily", "expect": "S1:X"}])


class Texts(unittest.TestCase):
    def test_text_from_a_stick_is_harmless(self):
        self.assertEqual(model.clean("a\u202eb\x1b[1m\nc"), "a\ufffdb\ufffd[1m c")
        self.assertEqual(len(model.clean("x" * 500, 60)), 60)
        evil = row(used(signer="<b>\u202e", bundles=[{"name": "\u2066x", "state": "unusable", "problem": "\u202e"}]))
        self.assertNotRegex(f"{evil.text}{evil.reason}{evil.details}", "[\u202a-\u202e\u2066-\u2069]")

    def test_setup(self):
        steps = model.setup_steps("new", PLACE, "S9:X", {"b", "a"}, ["sync"], "daily")
        self.assertEqual([s["do"] for s in steps], ["drive-add", "drive-set", "drive-remove"])
        self.assertEqual((steps[0]["expect"], steps[1]["add_bundles"]), ("S9:X", ["a", "b"]))
        self.assertEqual(model.carried(source(), "daily"), ({"cloud"}, {"sync"}))
        self.assertEqual(model.carried(source(), ""), (set(), set()))

    def test_results(self):
        good = {"result": "ok", "drive": {"name": "a"}, "sequence": 5, "mountpoint": "/a"}
        bad = {"result": "failed", "error": "gone", "mountpoint": "/b"}
        self.assertEqual(model.seal_results(good, 1)[0], "Sealed")
        self.assertEqual(model.seal_results(bad, 1)[0], "Not sealed")
        new = {**good, "new_keys": [{"name": "printer", "recipient": "age1x"}]}
        self.assertNotIn("printer", model.seal_results(new, 1, shown={"age1x"})[1][0][2])
        self.assertIn("printer", model.seal_results(new, 1)[1][0][2])
        self.assertEqual(model.seal_results({"result": "failed", "drives": [good, bad]}, 2)[0], "1 of 2 sealed")
        self.assertIn("Nothing was changed", model.seal_results({"result": "cancelled"}, 1)[0])
        self.assertEqual(model.seal_results({"result": "cancelled", "drives": [good, {"result": "cancelled"}]}, 2)[0],
                         "Cancelled. 1 of 2 sealed")
        # The first may be half written: not "nothing was changed".
        self.assertEqual(model.seal_results({"result": "cancelled", "drives": [bad, {"result": "cancelled"}]}, 2)[0],
                         "Cancelled. 0 of 2 sealed")
        some = {"result": "other-drive", "drives": [
            {"mountpoint": "/a", "result": "not-done", "error": ""}, {**bad, "result": "other-drive"}]}
        self.assertEqual(model.seal_results(some, 2, {"/a": "one", "/b": "two"}), ("0 of 2 sealed", [
            ("one", None, "Not sealed, because of the other one"), ("two", False, "gone\nLook at it in the list before you use it.")]))
        for result, sequence in itertools.product((None, "ok"), (None, True, "5")):
            self.assertFalse(model.seal_results({"result": result, "sequence": sequence}, 1)[1][0][1])


if __name__ == "__main__":
    unittest.main()
