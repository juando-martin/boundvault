# SPDX-License-Identifier: GPL-3.0-or-later
"""No test reaches the real session: its bus, agent, windows or service manager."""
import json
import os
import pathlib
import re
import shutil
import sys
import unittest
from unittest import mock

from helpers import SESSION_PROGRAMS, World
from test_publish import Published

from boundvault import desktop, notices

SOURCE = pathlib.Path(__file__).resolve().parent.parent / "src" / "boundvault"
# files, or the agent that they are given
HARMLESS = {"age", "age-keygen", "lsblk", "ssh-add", "ssh-keygen"}


class Isolation(World):
    def assert_isolated(self, environment):
        for name in SESSION_PROGRAMS:
            self.assertEqual(shutil.which(name, path=environment["PATH"]), str(self.bin / name))
        for name in ("DBUS_SESSION_BUS_ADDRESS", "DBUS_SYSTEM_BUS_ADDRESS"):
            self.assertFalse(os.path.exists(environment[name].partition("=")[2]), name)
        for name in ("XDG_RUNTIME_DIR", "SSH_AUTH_SOCK", "HOME"):
            self.assertTrue(environment.get(name, str(self.top)).startswith(str(self.top)), name)
        for name in ("DISPLAY", "WAYLAND_DISPLAY", "SSH_ASKPASS"):
            self.assertNotIn(name, environment)

    def test_in_the_test_process(self):
        self.assert_isolated(os.environ)
        with mock.patch.object(notices, "desktop", True):
            notices.problem("no desktop may show this")
        self.addCleanup(notices._pending.clear)
        notices.flush()
        desktop.is_stopping()
        called = (self.top / "not-the-real-one").read_text()
        for name in ("busctl --user", "systemctl --user"):
            self.assertIn(f"{self.bin}/{name}", called)

    def test_every_program_is_known(self):
        """One that boundvault runs from now on must be put in either list."""
        found = set()
        for path in SOURCE.glob("*.py"):
            found |= set(re.findall(r'(?:\(\s*|return |argv = )\["([a-z][a-z-]*)"',
                                    path.read_text()))
        self.assertLessEqual(HARMLESS | {"busctl", "notify-send", "secret-tool", "systemctl",
                                         "systemd-run", "udevmon"}, found)
        self.assertEqual(found - set(SESSION_PROGRAMS) - HARMLESS - {"start"}, set())    # our own


class IsolatedPrograms(Published):
    assert_isolated = Isolation.assert_isolated

    def test_in_programs_that_tests_start(self):
        self.write(self.top / "seen.py", "import json, os, sys\n"
                                         "json.dump(dict(os.environ), open(sys.argv[1], 'w'))\n")
        self.hooks(f"{sys.executable} {self.top}/seen.py {self.top}/seen.json; "
                   "echo arrived-$1 >>$HOOKLOG", "true")
        self.box.set_mounts(one=self.mount)
        service = self.box.serve(self.mount, "--notify")
        self.box.wait(self.box.hook_log)
        self.assert_isolated(json.loads((self.top / "seen.json").read_text()))
        self.box.set_mounts(one=None)
        self.box.end(service)


if __name__ == "__main__":
    unittest.main()
