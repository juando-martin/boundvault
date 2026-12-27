# SPDX-License-Identifier: GPL-3.0-or-later
"""~/.config/boundvault: config.toml and the registered actions."""
import contextlib
import dataclasses
import os

from . import Refused, actions, locked, rules, signing, tomlfile


@dataclasses.dataclass
class Config:
    """This computer's settings, checked. Paths are absolute."""
    folder: str                 #: the configuration folder
    state: str                  #: the folder for what must survive a reboot
    recipients: tuple = ()      #: this computer's own age recipients
    identity: tuple = ()        #: names of the key sources, in the order to try
    #: Every `[source.NAME]` table, checked only when it is used.
    sources: dict = dataclasses.field(default_factory=dict)
    seal_source: str = ""       #: the source folder, empty if this computer does not seal
    seal_key: str = ""          #: the SSH signing key's file, empty for none
    hooks: tuple = ()           #: every Hook, in the file's order
    wait: int = 30              #: seconds to wait for the desktop at login
    askpass: str = ""           #: the program that asks for passphrases, empty for the usual
    passphrase_wait: int = 120  #: seconds to wait for the host key's passphrase
    #: Registered actions by name, also those whose file is wrong.
    actions: dict = dataclasses.field(default_factory=dict)
    #: Registered locked files by name, also those whose registration is wrong.
    locked: dict = dataclasses.field(default_factory=dict, repr=False)

    @property
    def action_folder(self):
        """Where the registered actions are."""
        return os.path.join(self.folder, "actions.d")

    @property
    def locked_folder(self):
        """Where the registered locked files are."""
        return os.path.join(self.folder, "locked.d")

    @property
    def signers(self):
        """The file of trusted signers."""
        return os.path.join(self.folder, "allowed_signers")

    def key_files(self):
        """The paths of the key sources that are files, in the order to try. A wrong one is
        left out: whoever tries that source says what is wrong."""
        found = []
        for table in (self.sources[name] for name in self.identity):
            if isinstance(table, dict) and table.get("type") == "file":
                with contextlib.suppress(Refused):
                    found.append(_path(table.get("path"), "[source] path"))
        return found

    @staticmethod
    def path(value, what):
        """An absolute path from a setting, with `~/` expanded. `what` names it in errors."""
        return _path(value, what)


@dataclasses.dataclass(frozen=True)
class Hook:
    """A program of this computer that runs whatever the drive names."""
    when: str               #: arrived or withdrawing
    run: tuple              #: program and arguments
    timeout: int            #: seconds that it may take
    drives: tuple = ()      #: only for these SERIAL:FS_UUID, empty for all


def _hook(data):
    rules.table(data, "[[hook]]", ("when", "run"), ("timeout", "drives"))
    if data["when"] not in ("arrived", "withdrawing"):
        raise Refused("[[hook]] when must be \"arrived\" or \"withdrawing\"")
    drives = rules.array(data.get("drives", []), "[[hook]] drives", 0, 100)
    if not all(isinstance(drive, str) for drive in drives):
        raise Refused("[[hook]] drives must be a list of texts")
    return Hook(data["when"], actions.command(data["run"], "[[hook]] run"),
                rules.integer(data.get("timeout", 120), 1, 3600, "[[hook]] timeout"),
                tuple(drives))


def _path(value, what):
    if not isinstance(value, str) or not value:
        raise Refused(f"{what} must be a path")
    path = os.path.expanduser(value)
    if not os.path.isabs(path):
        raise Refused(f"{what} must be an absolute path or start with ~/")
    return path


def _base(variable, default):
    value = os.environ.get(variable, "")
    return os.path.join(value if os.path.isabs(value) else os.path.expanduser(default),
                        "boundvault")


def folders():
    """Only where things are, without reading any file."""
    return Config(_base("XDG_CONFIG_HOME", "~/.config"), _base("XDG_STATE_HOME", "~/.local/state"))


def load():
    """The settings, with every part of config.toml checked. Without that file there are
    defaults, enough for a computer that only runs actions."""
    config = folders()
    config.actions = actions.load(config.action_folder)
    config.locked = locked.load(config.locked_folder)
    path = os.path.join(config.folder, "config.toml")
    if not os.path.exists(path):
        return config
    data = tomlfile.loads(signing.private_file(path, "configuration", others_may_read=True), path)
    rules.table(data, path, (), ("host", "source", "seal", "hook"))
    host = rules.table(data.get("host", {}), "[host]", (), (
        "recipients", "identity", "wait", "askpass", "passphrase_wait"))
    config.recipients = tuple(rules.recipient(r, "[host] recipient") for r in
                              rules.array(host.get("recipients", []), "[host] recipients", 0,
                                          rules.MAX_RECIPIENTS))
    config.wait = rules.integer(host.get("wait", 30), 0, 600, "[host] wait")
    config.passphrase_wait = rules.integer(host.get("passphrase_wait", 120), 10, 600,
                                           "[host] passphrase_wait")
    if "askpass" in host:
        name = host["askpass"]
        config.askpass = name if isinstance(name, str) and name and "/" not in name else \
            _path(name, "[host] askpass")
    sources = data.get("source", {})
    if not isinstance(sources, dict):
        raise Refused("[source] must hold tables such as [source.file]")
    config.sources = sources
    config.identity = tuple(rules.array(host.get("identity", []), "[host] identity", 0, 16))
    for number, name in enumerate(config.identity, 1):
        if not isinstance(name, str) or name not in sources:
            raise Refused(f"[host] identity: there is no [source.NAME] for name {number}. It takes "
                          "names of sources, never the key itself")
    config.hooks = tuple(_hook(h) for h in rules.array(data.get("hook", []), "[[hook]]", 0, 100))
    seal = rules.table(data.get("seal", {}), "[seal]", (), ("source", "key"))
    if "source" in seal:
        config.seal_source = _path(seal["source"], "[seal] source")
    if "key" in seal:
        config.seal_key = _path(seal["key"], "[seal] key")
    return config
