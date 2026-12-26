# SPDX-License-Identifier: GPL-3.0-or-later
"""Starting a drive's service, and the udevmon action that does it (6.1)."""
import json
import os
import secrets
import shutil
import sys
import time

from . import NotSealed, Refused, child, drive, opening, serving, signing, state, target, watching

#: The name of our file, tag and action in udevmon.
DROP_IN = "boundvault"
#: Where the service must look too, whatever the user manager has.
_PASSED = {"XDG_CONFIG_HOME": "~/.config", "XDG_STATE_HOME": "~/.local/state"}


def own_command():
    """This very installation, whatever PATH or the current folder hold."""
    return [sys.executable, "-I", os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                               "__main__.py")]


def _dollars(argv):
    """systemd expands variables in a service's command, but not `$$`."""
    return [part.replace("$", "$$") for part in argv]


def _exec_line(argv):
    return " ".join('"' + part.replace("\\", "\\\\").replace('"', '\\"') + '"'
                    for part in _dollars(argv))


def service_command(mountpoint, key, settings, unit):
    """systemd-run's arguments. Every arrival has a unit name of its own: one
    that is still ending could not be started again."""
    hooks = [h.timeout for h in settings.hooks if h.when == "withdrawing"] + \
        [a.timeout for a in settings.actions.values() if a.withdrawing]
    properties = ["Type=exec", "KillMode=mixed", "Restart=on-abnormal", "RestartSec=1",
                  f"TimeoutStopSec={2 * sum(hooks) + 60}", "LimitCORE=0", "NotifyAccess=exec", f"Wants={target.NAME}", f"Before={target.NAME}",
                  "ExecStopPost=" + _exec_line([*own_command(), "cleanup", "--drive", key])]
    return ["systemd-run", "--user", "--quiet", "--collect", "--no-block",
            f"--unit={unit}",
            "--description=boundvault drive",
            *(f"--property={p}" for p in properties),
            *(f"--setenv={name}={os.environ.get(name) or os.path.expanduser(default)}"
              for name, default in _PASSED.items()),
            "--", *_dollars([*own_command(), "serve", "--notify", "--drive", key,
                          mountpoint])]


def launch(mountpoint, settings, expected=None):
    """Returns at once. NotSealed means there is nothing to do. Only the drive `expected`, as
    text, is started, if that is given."""
    mountpoint = os.path.realpath(mountpoint)
    if expected is not None:
        drive.expect(drive.identity(mountpoint), expected)
    if not (os.path.isdir(mountpoint) and os.access(mountpoint, os.X_OK)):
        raise NotSealed("not a folder that this user can enter")    # /boot/efi, say
    folder = drive.open_folder(mountpoint)
    try:
        drive.read_header(folder)           # only that there is one; the service verifies it
    finally:
        os.close(folder)
    identity = drive.identity(mountpoint)
    drive.expect(identity, expected)        # the service refuses any other than this
    key = state.drive_key(identity)
    unit = f"boundvault-{key}-{secrets.token_hex(4)}.service"
    status, _, err = child.run(service_command(mountpoint, key, settings, unit))
    if status:
        raise Refused("cannot start the drive's service: "
                      + err.decode("utf-8", "replace").strip()[:300])
    return key, unit


def _ended(unit):
    """Whether systemd has no more plans for a service. One that waits for
    others to start (After=) is inactive, but has a job."""
    status, out, _ = child.run(["systemctl", "--user", "show", "--property=ActiveState,Job", unit],
                               timeout=10)
    values = dict(line.partition("=")[::2] for line in out.decode("utf-8", "replace").splitlines())
    return status != 0 or (values.get("ActiveState") in (None, "inactive", "failed")
                           and values.get("Job") in (None, "", "0"))


def launch_and_wait(mountpoint, settings, seconds, expected=None):
    """Start the service, or have the running one look again, and return its
    record once it has published everything and run the arrived actions."""
    mountpoint = os.path.realpath(mountpoint)
    if expected is not None:
        drive.expect(drive.identity(mountpoint), expected)
    os.close(drive.open_folder(mountpoint))
    signers = signing.private_file(settings.signers, "trusted signers", others_may_read=True)
    opened = opening.load(mountpoint, signers, drive.identity(mountpoint), ())  # or say why not
    wanted, mount = serving.fingerprint(opened.raw, settings), watching.mount(mountpoint)
    runtime, idle = state.Runtime(settings.state), 0
    (key, unit), end = launch(mountpoint, settings, expected), time.monotonic() + seconds
    while True:
        with runtime.shared() as shared:
            record = shared.state["drives"].get(key)
        if record and record["mount"] == mount and record["report"].get("done") and \
                record["report"]["from"] == wanted and serving.alive(record) \
                and not record["leaving"] and serving.up_to_date(record["report"], settings):
            return record
        if watching.mount(mountpoint) != mount:
            raise Refused("the drive has gone")
        lock = runtime.try_drive(key)           # nobody serves it: not yet, or no longer
        if lock is not None:
            os.close(lock)
        idle = idle + 1 if lock is not None else 0
        if idle and idle % 20 == 0 and _ended(unit):
            raise Refused("the drive's service has ended: see journalctl --user -u 'boundvault-*'")
        if time.monotonic() > end:
            raise Refused(f"not ready after {seconds} seconds")
        time.sleep(0.1)


# -- udevmon -------------------------------------------------------------------------
def _udevmon(options, *argv, data=b"", timeout=60):
    status, out, err = child.run(["udevmon", *options, *argv], data=data, timeout=timeout)
    if status:
        raise Refused("udevmon: " + (err or out).decode("utf-8", "replace").strip()[:500])
    return out.decode("utf-8", "replace")


def check_udevmon(config=None):
    """Refused if udevmon is missing or lacks a feature that we need."""
    options = ["--config", config] if config else []
    try:
        have = json.loads(_udevmon(options, "version", "--json"))["features"]
        missing = [f for f in ("apply", "list-json", "dropin-owner") if f not in have]
    except (Refused, ValueError, KeyError, TypeError) as exc:
        if "not installed" in str(exc):
            raise
        missing = ["version --json"]
    if missing:
        raise Refused(f"this udevmon is too old: it lacks {', '.join(missing)}")


def automatic():
    """Whether udevmon has our action, so that drives are used by themselves. None if it does
    not say."""
    if not shutil.which("udevmon"):
        return False
    try:
        return any(entry.get("name") == DROP_IN and entry.get("enabled") is not False
                   for entry in json.loads(_udevmon([], "actions", "list", "--json", timeout=10)))
    except (Refused, ValueError, AttributeError, TypeError):
        return None


def udevmon_action(install, *, config=None, dry_run=False):
    """Add or remove our action, in a drop-in marked as ours, through
    udevmon's own editing commands. Returns what udevmon says. An action needs
    a tag; ours has a rule that any filesystem meets, as the signature is what
    decides (6.1)."""
    options = ["--config", config] if config else []
    check_udevmon(config)
    try:
        steps = [[kind, "remove", DROP_IN] for kind in ("actions", "tags")
                 if any(entry.get("name") == DROP_IN for entry in
                        json.loads(_udevmon(options, kind, "list", "--json")))]
    except (ValueError, AttributeError, TypeError):
        raise Refused("udevmon gave no usable list of its actions and tags") from None
    if install:
        program = shutil.which("boundvault")
        command = [os.path.abspath(program)] if program else own_command()
        steps += [["tags", "add", "--file", DROP_IN, "--match", "fs_uuid=*",
                   "--description", "any filesystem", DROP_IN],
                  ["actions", "add", "--file", DROP_IN, "--tag", DROP_IN, "--name", DROP_IN,
                   "--allow-unnamed", "--notify-on-failure", "startup,mounted", "--",
                   *command, "{mountpoint}"],
                  ["files", "own", DROP_IN, "boundvault"]]
    if not steps:
        return "udevmon has no action of boundvault"
    return _udevmon(options, "apply", *(["--dry-run"] if dry_run else []),
                    data=json.dumps(steps).encode()).strip()
