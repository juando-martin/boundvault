# SPDX-License-Identifier: GPL-3.0-or-later
"""The manual in docs/ says what the program does, and every docstring is there."""
import argparse
import ast
import importlib.util
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
import textwrap
import unittest

from helpers import World, documented
from test_publish import Published

from boundvault import actions, cli, config, locked, reporting, tomlfile

ROOT = pathlib.Path(__file__).resolve().parent.parent
DOCS = ROOT / "docs"


def page(name):
    return (DOCS / f"{name}.rst").read_text()


def blocks(text, language):
    """The code blocks of a page in one language."""
    found = re.findall(rf"^\.\. code-block:: {language}\n\n((?:   .*\n|\n)+)", text, re.M)
    return [textwrap.dedent(block) for block in found]


def commands(parser, name="boundvault"):
    """(command, its own arguments) for every command that has no subcommands."""
    inner = [a for a in parser._actions if isinstance(a, argparse._SubParsersAction)]
    if not inner:
        yield name, [a for a in parser._actions if not isinstance(a, argparse._HelpAction)]
    for choice in inner:
        for word, child in choice.choices.items():
            yield from commands(child, f"{name} {word}")


def undocumented(path):
    """Public things that autodoc would leave out without a word."""
    lines, tree = path.read_text().splitlines(), ast.parse(path.read_text())
    missing = [] if ast.get_docstring(tree) else ["(module)"]

    def commented(node):
        above = lines[node.lineno - 2].strip()
        return "#:" in lines[node.end_lineno - 1] or above.startswith("#:")

    def walk(body, prefix):
        for node in body:
            if isinstance(node, (ast.FunctionDef, ast.ClassDef)):
                if not node.name.startswith("_"):
                    if not ast.get_docstring(node):
                        missing.append(prefix + node.name)
                    if isinstance(node, ast.ClassDef):
                        walk(node.body, f"{prefix}{node.name}.")
            elif isinstance(node, (ast.Assign, ast.AnnAssign)):
                for target in node.targets if isinstance(node, ast.Assign) else [node.target]:
                    if isinstance(target, ast.Name) and not target.id.startswith("_") \
                            and not commented(node):
                        missing.append(prefix + target.id)
    walk(tree.body, "")
    return missing


def settings():
    """Every key that config.py and keys.py accept in config.toml, from their calls of
    `rules.table`."""
    found = set()
    for name in ("config", "keys"):
        tree = ast.parse((ROOT / "src/boundvault" / f"{name}.py").read_text())
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and getattr(node.func, "attr", "") == "table":
                found |= {n.value for argument in node.args[2:] for n in ast.walk(argument)
                          if isinstance(n, ast.Constant)}
    return found - {"host", "source", "seal", "hook"}       # the tables


class Pages(unittest.TestCase):
    def test_docstrings(self):
        package = ROOT / "src" / "boundvault"
        gaps = {p.name: undocumented(p) for p in sorted(package.glob("*.py"))
                if p.name not in ("__init__.py", "__main__.py")}
        self.assertEqual({k: v for k, v in gaps.items() if v}, {})

    def test_every_command_and_argument(self):
        text, seen = page("commands"), 0
        sections = dict(re.findall(r"^(boundvault [a-z -]+)\n-+\n(.*?)(?=^boundvault [a-z -]+\n-+\n|\Z)",
                                   text, re.M | re.S))
        for name, arguments in commands(cli.build_parser()):
            with self.subTest(name):
                self.assertIn(name, sections)
                for argument in arguments:
                    self.assertTrue(argument.help, argument.dest)
                    for word in argument.option_strings or argument.choices or [argument.metavar]:
                        self.assertIn(word, sections[name])
                known = {o for a in arguments for o in a.option_strings}
                used = set(re.findall(r"^(?:``|, ``)?(--[a-z-]+)", sections[name], re.M)) | \
                    set(re.findall(r"^``(--[a-z-]+)", sections[name], re.M))
                self.assertLessEqual(used, known)
                seen += 1
        self.assertEqual(seen, len(sections))

    def test_exit_statuses(self):
        rows = re.findall(r"^   \* - (\d+)\n     - ``([a-z-]+)``", page("commands"), re.M)
        self.assertEqual({word: int(status) for status, word in rows}, reporting.STATUS)

    def test_features_and_placeholders(self):
        text = page("integration")
        rows = re.findall(r"^   \* - ``([a-z-]+)``\n     - ", text.partition("- Feature\n")[2], re.M)
        self.assertEqual(sorted(rows), sorted(reporting.FEATURES))
        for name in actions.PLACEHOLDERS:
            self.assertIn(f"``{{{name}}}``", text)

    def test_files_that_can_be_downloaded(self):
        for path in DOCS.glob("*.rst"):
            for target in re.findall(r":download:`[^<`]*<([^>]+)>`", path.read_text()):
                self.assertTrue((DOCS / target).is_file(), f"{path.name}: {target}")


class Examples(World):
    def test_configuration(self):
        text = page("configuration")
        full, action, _host, _drive, items, unlocking, registered = \
            blocks(text, "toml")
        self.write(self.config / "config.toml", full)
        self.write(self.config / "actions.d/my-sync.toml", action)
        found = config.load()
        self.assertEqual((found.wait, len(found.hooks), found.identity),
                         (30, 1, ("keyring", "file")))
        self.assertEqual(found.actions["my-sync"].problem, "")
        self.assertIn("passphrase_wait", settings())
        for key in settings() | {"source", "dest", "env", "name"}:
            self.assertRegex(text, rf"(?m)^   \* - ``{key}``|^``{key} = |^   .*``{key}`` (is|are) ")
        (self.root / "hosts/laptop.toml").write_text(_host.replace("age1ql3z7hjy54pw3hyww5ayyfg7zq"
                                                     "gvc7w3j2elw8zmrj2kg5sfn9aqmcac8p", self.recipient))
        (self.root / "drives/daily.toml").write_text(_drive.replace(
            "1111222233334444", "SER123"))
        backup = self.ssh_key("backup")
        example = "age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p"
        self.assertEqual(locked.parse("pass", tomlfile.loads(registered.encode(), "it")).table(),
                         tomlfile.loads(registered.encode(), "it"))
        self.assertIn(example, registered)
        self.bundle("cloud", items + unlocking.replace(example, self.recipient), {
            "rclone.conf": b"x", "restic-password": b"x", "token": b"x\n",
            "id_backup": backup.read_bytes(),
            "keepass.key": (self.top / "host.key").read_bytes()})
        self.write(self.config / "config.toml",
                   f'[seal]\nsource = "{self.root}"\nkey = "{self.key}"\n')
        self.seal()

    def test_getting_started(self):
        """Its commands, one after the other, in a new home."""
        home = self.top / "new"
        self.write(home / ".config/rclone/rclone.conf", "[remote]\n")
        (home / ".ssh").mkdir()
        self.script("boundvault", f'exec {sys.executable} {ROOT}/src/boundvault/__main__.py "$@"')
        text = page("getting-started").partition("8. Start by itself")[0]
        steps = "\n".join(blocks(text, "sh"))
        for old, new in (("STICK=/media/$USER/KEYS", f"STICK={self.mount}"),    # and no questions
                         ("-t ed25519 -C", "-t ed25519 -q -N '' -C"),
                         ('boundvault start --wait "$STICK"       # publishes it\n', "")):
            self.assertIn(old, steps)
            steps = steps.replace(old, new)
        environment = {k: v for k, v in os.environ.items() if not k.startswith("XDG_CONFIG")
                       and not k.startswith("XDG_STATE")}
        done = subprocess.run(["sh", "-eu"], input=steps, text=True, capture_output=True,
                              env={**environment, "HOME": str(home)}, timeout=60)
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        for wanted in ("sealed and read back: 1 bundle, sequence 1", "trusted: signed by desktop",
                       "bundle cloud: can be opened", "nothing is published"):
            self.assertIn(wanted, done.stdout)


class JsonFields(Published):
    def test_every_field(self):
        self.box.set_mounts(one=self.mount)
        service = self.box.serve(self.mount)
        self.box.wait(lambda: json.loads(self.box.command("status", "--json"))["drives"]
                      and json.loads(self.box.command("status", "--json"))["drives"][0]["ready"])
        for argv in (("status",), ("inspect", str(self.mount)), ("source", "show"),
                     ("source", "show", "--drive", str(self.mount)), ("version",),
                     ("seal", "--dry-run", str(self.mount))):
            with self.subTest(argv):
                documented(self.box.command(*argv, "--json"))
        self.box.set_mounts(one=None)
        self.box.end(service)


class ManPages(unittest.TestCase):
    def setUp(self):
        spec = importlib.util.spec_from_file_location("man", ROOT / "tools/man.py")
        self.tool = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.tool)

    def test_up_to_date(self):
        for name, contents in self.tool.pages().items():
            self.assertTrue((ROOT / "man" / name).read_text() == contents,
                            f"man/{name} is old: run python3 tools/man.py")

    def test_nothing_is_lost(self):
        """Every word in code, and every example, of the two pages of the manual."""
        def plain(text):
            for old, new in (("\\fB", ""), ("\\fR", ""), ("\\&", ""), ("\\-", "-"),
                             ("\\(aq", "'"), ("\\(ti", "~"), ("\\(ga", "`"), ("\\(ha", "^"),
                             ("\\e", "\\")):
                text = text.replace(old, new)
            return text
        for name, manual in (("boundvault.1", "commands"), ("boundvault.5", "configuration")):
            found = plain((ROOT / "man" / name).read_text())
            self.assertNotRegex(found, r"``|\*\*|:(doc|ref):|^\.\. ")
            code = re.sub(r"\s+", " ", " ".join(re.findall(r"``(.+?)``", page(manual), re.S)))
            self.assertEqual([w for w in code.split() if w not in found], [])
            for language in ("toml", "json", "text"):
                for block in blocks(page(manual), language):
                    self.assertIn(block.strip(), found)

    def test_unknown_markup_is_refused(self):
        for text in (".. note::\n\n   x", "a :kbd:`x`", "a `x`", ":ref:`nowhere`", "a **b"):
            with self.subTest(text), self.assertRaises(ValueError):
                self.tool.blocks(text.split("\n"), "commands")

    @unittest.skipUnless(shutil.which("groff"), "groff is not installed")
    def test_no_warnings(self):
        for name in self.tool.pages():
            done = subprocess.run(["groff", "-man", "-ww", "-z", ROOT / "man" / name],
                                  capture_output=True, text=True)
            self.assertEqual((done.returncode, done.stderr), (0, ""))


@unittest.skipUnless(importlib.util.find_spec("sphinx"), "Sphinx is not installed")
class Build(unittest.TestCase):
    def test_no_warnings(self):
        with tempfile.TemporaryDirectory() as out:
            done = subprocess.run([sys.executable, ROOT / "tools/docs.py", "build", "--output",
                                   out], capture_output=True, text=True)
            self.assertEqual(done.returncode, 0, done.stderr)
            text = (pathlib.Path(out) / "cli.html").read_text()
            self.assertIn("boundvault source apply", text)
            modules = (pathlib.Path(out) / "modules.html").read_text()
            self.assertIn("module-boundvault.rules", modules)
            self.assertNotIn("module-boundvault.sealing", modules)


if __name__ == "__main__":
    unittest.main()
