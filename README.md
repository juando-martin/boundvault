# boundvault

A removable drive that carries data only chosen hosts can open, signed by
its owner, and present on a host only while the drive is.

Status: early development. Do not rely on it for real credentials.

- Made for its author's own computers, without an outside audit. It uses `age` and
  OpenSSH and has no cryptography of its own.
- The format may still change. Every drive must then be sealed again.
- Tried on systems based on Debian 13 and Ubuntu 22.04, with a virtual FAT stick:
  shutdown, logout, suspend, pulling the stick, power cut. Suspend was tried on real
  computers too. Files that a drive unlocks (`boundvault locked`) are in daily use with a
  real stick since December 2026. Not tried: one stick used by two computers at once.
- Do not pull the stick before `seal` says that it is sealed. A real stick may
  still be writing from its own memory for a moment: unmount it before you pull it.
- Only a warning, and only on computers that saw a newer one: somebody puts an older set
  of boundvault's files, that you sealed yourself for that stick, back on it.
- Use an encrypted disk and encrypted swap, on the sealing computer above all.
  boundvault does not check this.

Documentation, in `docs/` (readable as it is, or as a web manual, see below):

- [How it works](https://github.com/juando-martin/boundvault/blob/main/docs/how-it-works.rst)
- [Getting started](https://github.com/juando-martin/boundvault/blob/main/docs/getting-started.rst): one computer that seals and opens
- [Commands](https://github.com/juando-martin/boundvault/blob/main/docs/commands.rst): every option, exit status and JSON field
- [Configuration and files](https://github.com/juando-martin/boundvault/blob/main/docs/configuration.rst)
- [Troubleshooting](https://github.com/juando-martin/boundvault/blob/main/docs/troubleshooting.rst) and [security](https://github.com/juando-martin/boundvault/blob/main/docs/security.rst)
- [For other programs](https://github.com/juando-martin/boundvault/blob/main/docs/integration.rst)
- [JOINING-AND-RECOVERY.md](https://github.com/juando-martin/boundvault/blob/main/JOINING-AND-RECOVERY.md): how to add a computer, and what
  to do when a stick, a key or a computer is lost
- [DESIGN.md](https://github.com/juando-martin/boundvault/blob/main/DESIGN.md): the design and its reasons
- [CHANGES.md](https://github.com/juando-martin/boundvault/blob/main/CHANGES.md): what changed in each version

Needs Linux, Python 3.10 or later, `age`, `ssh-keygen` (OpenSSH 8.2 or later)
and `lsblk`. To start by itself: systemd and [udevmon](https://github.com/juando-martin/udevmon) (or anything else that runs
`boundvault MOUNTPOINT` after a mount). For the desktop keyring: `secret-tool` and `busctl`.
To be told of problems on the desktop: `notify-send`.

Install it with `uv tool install boundvault` or `pipx install boundvault`, then see
[Getting started](https://github.com/juando-martin/boundvault/blob/main/docs/getting-started.rst#install).

```
boundvault seal --dry-run MOUNTPOINT    check the source folder, write nothing
boundvault seal MOUNTPOINT              encrypt, sign and write the drive
boundvault source show                  what drives are sealed from, and which need it
boundvault source apply                 list drives and choose what they carry (JSON)
boundvault inspect MOUNTPOINT           verify a drive, list what this host could open
boundvault MOUNTPOINT                   start the service that publishes the drive
boundvault serve MOUNTPOINT             the same in the foreground
boundvault status                       show what is published
boundvault cleanup                      withdraw everything now
boundvault start --wait MOUNTPOINT      start it and wait for the result
boundvault action add|remove|list       what the actions named by drives run here
boundvault udevmon install [--dry-run]  have udevmon start it for every drive
boundvault udevmon remove
```

Contents are withdrawn when the drive is unmounted and when you log out; at the
next login they are published again if the drive is still there. `cleanup` leaves
running programs without them; `boundvault MOUNTPOINT` brings them back.

`udevmon install` also installs `boundvault.target`. Services that use the
contents should declare `After=boundvault.target`, so that at shutdown they stop
before anything is withdrawn.

`~/.config/boundvault/config.toml` names the host's key and, on the sealing
computer, the [source folder](https://github.com/juando-martin/boundvault/blob/main/docs/configuration.rst#the-source-folder)
and the signing key:

```toml
[host]
recipients = ["age1..."]
identity = ["keyring", "file"]      # the first that has it
wait = 30                           # seconds to wait for the desktop at login

[source.keyring]
type = "secretservice"
attributes = { application = "boundvault", host = "{hostname}" }

[source.file]
type = "file"
path = "~/.config/boundvault/host.key"

[seal]
source = "~/boundvault-source"
key = "~/.config/boundvault/boundvault_sign"
```

A computer that opens no bundles and only runs the actions that a drive names needs
no `config.toml` and no key, only `allowed_signers` and the registered actions.

A bundle's items are listed in `bundles/NAME/bundle.toml` of the source folder:

```toml
[[item]]
type = "file"
source = "rclone.conf"
dest = "kp-sync/rclone.conf"    # first the program that uses it, then the file
```

Files are published below `$XDG_RUNTIME_DIR/boundvault/`. A program finds a file only if you give
it that path. If it reads the path from a variable, add `env = "NAME"` to the item, and load
boundvault's `env` file where the program starts. The variable then replaces your own value of it:
`RCLONE_CONFIG` would hide your own rclone configuration.

Other programs can be run when a drive comes and goes: for every drive as below, or only for
drives that name an action registered with `boundvault action add`
([For other programs](https://github.com/juando-martin/boundvault/blob/main/docs/integration.rst)):

```toml
[[hook]]
when = "arrived"            # or "withdrawing"
run = ["my-program", "{drive_id}", "{mountpoint}"]
timeout = 120
```

`~/.config/boundvault/allowed_signers` lists the trusted signing keys, one per
line: `NAME namespaces="boundvault" ssh-ed25519 AAAA...`

Tests (they need `age` and `ssh-keygen`, and use throwaway keys only):
`python3 tests/run.py`

Man pages: `man -l man/boundvault.1` (commands) and `man -l man/boundvault.5`
(configuration). `python3 tools/man.py` writes them from `docs/`.

The web manual needs Sphinx 8 or 9: `python3 tools/docs.py build` writes it to
`docs/_build/html`, `python3 tools/docs.py serve` also shows it on this computer.

License: GPL-3.0-or-later (see `LICENSE`).
