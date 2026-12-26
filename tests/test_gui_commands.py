# SPDX-License-Identifier: GPL-3.0-or-later
"""Which program the window runs. No GTK."""
import os
import pathlib
import queue
import tempfile
import unittest
from unittest import mock

import helpers  # noqa: F401  (finds the program, keeps away from the real session)
from boundvault.gui import commands, launcher


class OwnProgram(unittest.TestCase):
    def test_a_stick_as_the_current_folder_runs_nothing(self):
        """Python with -m would take a package of the same name from there."""
        with tempfile.TemporaryDirectory() as stick:
            package = pathlib.Path(stick, "boundvault")
            package.mkdir()
            for name in ("__init__.py", "__main__.py", "../json.py"):
                (package / name).write_text(f"open({str(pathlib.Path(stick, 'ran'))!r}, 'w').close()\n")
            before, answers = os.getcwd(), queue.Queue()
            os.chdir(stick)
            try:
                commands.Job(lambda function: function(), ["version", "--json"],
                             lambda *answer: answers.put(answer), timeout=30)
                status, answer, errors = answers.get(timeout=40)
            finally:
                os.chdir(before)
            self.assertEqual(status, 0, errors)
            self.assertIn("version", answer)
            self.assertFalse(os.path.exists(os.path.join(stick, "ran")))

    def test_the_menu_entry_has_a_full_path(self):
        with mock.patch("sys.argv", ["/x/__main__.py"]):
            [line] = [row for row in launcher.desktop_file().splitlines() if row.startswith("Exec=")]
        self.assertNotIn('"-m"', line)
        self.assertRegex(line, r'^Exec="/.*" "-I" "/.*/boundvault/__main__\.py" gui$')


if __name__ == "__main__":
    unittest.main()
