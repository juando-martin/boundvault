# SPDX-License-Identifier: GPL-3.0-or-later
"""JOINING-AND-RECOVERY.md, step by step: its own commands, on throwaway computers."""
import os
import pathlib
import re
import subprocess
import sys
import textwrap

from helpers import SECRET, sh
from test_encrypted import Encrypted
from test_source import OTHER

ROOT = pathlib.Path(__file__).resolve().parent.parent
GUIDE = (ROOT / "JOINING-AND-RECOVERY.md").read_text()


def steps(heading):
    """The commands below a heading of the guide, one text for each block."""
    [text] = re.findall(rf"^#+ {re.escape(heading)}\n(.*?)(?=^#+ |\Z)", without_code(GUIDE), re.M | re.S)
    found = re.findall(r"^( *)```sh\n(.*?)^ *```$", text.replace("\0", "#"), re.M | re.S)
    return [textwrap.dedent(block) for _, block in found]


def without_code(text):
    """The same with no "#" at the beginning of a line of code, which is no heading."""
    return re.sub(r"```.*?```", lambda m: m[0].replace("#", "\0"), text, flags=re.S)


class Guide(Encrypted):
    def setUp(self):
        super().setUp()
        self.script("boundvault", f'exec {sys.executable} {ROOT}/src/boundvault/__main__.py "$@"')

    def run_steps(self, home, *blocks, status=0):
        """Run commands as the user of a computer, whose home folder is `home`."""
        variables = {k: v for k, v in os.environ.items()
                     if k not in ("XDG_CONFIG_HOME", "XDG_STATE_HOME")}
        done = subprocess.run(["bash", "-eu"], input="\n".join(blocks), text=True, capture_output=True,
                              env={**variables, "HOME": str(home), "STICK": str(self.mount)},
                              cwd=home, timeout=60)
        self.assertEqual(done.returncode, status, done.stdout + done.stderr)
        self.assertNotIn(SECRET, done.stdout + done.stderr)
        return done.stdout

    def computer(self, name):
        home = self.top / name
        home.mkdir()
        return home

    def sealing(self):
        """A computer S that seals; its source folder is where the guide has it."""
        home = self.computer("S")
        folder = home / ".config/boundvault"
        for name in ("signing", "signing.pub"):
            self.write(folder / name.replace("signing", "boundvault_sign"), (self.top / name).read_bytes())
        self.write(folder / "config.toml", '[seal]\nsource = "~/boundvault-source"\n'
                                           'key = "~/.config/boundvault/boundvault_sign"\n')
        self.root.rename(home / "boundvault-source")
        self.root = home / "boundvault-source"
        return home

    def test_adding_a_computer(self):
        """On a computer that has nothing of boundvault yet."""
        make, allow, show, trust, look = steps("Adding a computer")
        sealing, new, other = self.sealing(), self.computer("N"), self.computer("actions-only")
        (self.root / "hosts/laptop.toml").unlink()
        public = self.run_steps(new, make).splitlines()[-1]
        self.assertRegex(public, "^age1")
        self.assertIn("host laptop: cloud", self.run_steps(sealing, allow.replace("age1...", public)))
        key = self.run_steps(sealing, show)
        trust = trust.replace("ssh-ed25519 AAAA...", " ".join(key.split()[:2]))
        fingerprint = re.search(r"SHA256:\S+", key)[0]
        self.assertIn("sealed and read back", self.run_steps(sealing, 'boundvault seal "$STICK"'))
        self.assertIn(fingerprint, self.run_steps(new, trust))
        found = self.run_steps(new, look)
        self.assertIn("trusted: signed by desktop", found)
        self.assertIn("bundle cloud: can be opened", found)
        self.assertIn(fingerprint, self.run_steps(other, trust))        # without steps 1 and 2
        self.assertIn("not for this computer", self.run_steps(other, look, status=5))

    def test_a_stick_is_lost(self):
        self.drive(["cloud"], identity=OTHER, actions=["kp-sync"])
        look, exchange = steps("1. A stick is lost")
        sealing = self.sealing()
        shown = self.run_steps(sealing, look)
        self.assertIn("after: action kp-sync; bundle cloud for laptop", shown)
        shown = self.run_steps(sealing, exchange)
        text = GUIDE.partition("\n## 1. A stick is lost\n")[2].partition("\n## ")[0]
        [wanted] = re.findall(r"```text\n(.*?)```", text, re.S)
        for line in filter(str.strip, wanted.splitlines()):
            self.assertIn(line.strip(), shown.splitlines())
        self.assertIn("sealed and read back", shown)

    def test_the_passphrase_is_lost(self):
        """The folder also has an unlocking key, whose readable form nobody has."""
        home = self.sealing()
        folder = home / ".config/boundvault"
        for name in ("config.toml", "allowed_signers"):     # S opens too, and has the locked file
            text = (self.config / name).read_text()
            self.write(folder / name, text.replace(str(self.key), "~/.config/boundvault/boundvault_sign")
                       .replace(str(self.top / "source"), "~/boundvault-source"))
        self.host("laptop", ["cloud", "unlock"])
        self.drive(["cloud", "unlock"])
        self.write(home / "rescue/database.key", SECRET)
        (home / ".config/kp-sync").mkdir()
        aside, unlocking, encrypt, new_key, register, check = \
            steps("The passphrase of the source folder is lost")
        first = register.replace("--replace", "")

        def public(output):
            return re.search(r"age1\S+", output)[0]
        delete = "boundvault source encrypt --delete-readable"
        made = public(self.run_steps(home, encrypt, delete, new_key))
        self.run_steps(home, first.replace("age1...", made), 'boundvault seal "$STICK"', check)

        self.windows("another passphrase")          # the first one is lost from here on
        self.assertIn("bundles/unlock/bundle.toml", self.run_steps(home, aside, unlocking))
        self.write(self.root / "bundles/cloud/rclone.conf", self.payload)
        made = public(self.run_steps(home, encrypt, new_key))
        self.run_steps(home, register.replace("age1...", made), 'boundvault seal "$STICK"', check, delete)
        shown = self.run_steps(home, 'boundvault inspect "$STICK"')
        self.assertIn("bundle cloud: can be opened", shown)
        self.assertIn("unlocking key keepass", shown)

    def test_a_copy_of_the_folder(self):
        """The commands that bring it back, with age's passphrase left out: it needs a terminal."""
        copy, look, back = steps("The encrypted copy of the source folder")
        home, other = self.sealing(), self.computer("T")
        key = f"{self.top}/host.key"
        self.run_steps(home, copy.replace("age -p", f"age -r {self.recipient}"))
        look = look.replace("age -d", f"age -d -i {key}")
        self.assertIn("boundvault-source/bundles/cloud/rclone.conf", self.run_steps(home, look))
        sh("cp", str(home / "boundvault-source.tar.gz.age"), str(other))
        self.run_steps(other, back.replace("age -d", f"age -d -i {key}"))
        self.assertEqual((other / "boundvault-source/bundles/cloud/rclone.conf").read_bytes(), self.payload)
        self.assertTrue(self.is_private(other / "boundvault-source"))
