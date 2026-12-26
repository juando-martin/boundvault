# Changes

What a user or another program would notice, newest first. The version numbers follow
[Semantic Versioning](https://semver.org/): while below 1.0, a new minor version may
change behaviour.

A line goes under **Unreleased** in the same commit as the change. What can break other
programs (the commands with their exit statuses and `--json` output, the configuration,
what actions receive) or needs drives to be sealed again goes under
**Changed (incompatible)**.

## Unreleased

## 0.1.0 - 2026-12-26

The first version.

- **Seal a drive:** `boundvault seal` encrypts credentials for chosen computers, signs
  them and writes them to a removable drive. `source show` and `source apply` show and
  change what each drive carries.
- **Use it:** while the drive is mounted, files, variables and SSH keys are published in
  memory, by a systemd user service for each drive. They are withdrawn at the unmount, the
  logout and the shutdown, and after a crash.
- **Start by itself** with udevmon: `boundvault udevmon install`.
- **Tell other programs:** hooks, and actions that a drive names and the computer defines.
- **Encrypt the source folder** with a passphrase: `source encrypt`, `source put` and
  `source new-key`.
- **Files that a drive unlocks:** a file stays encrypted on the computer, and the drive
  brings its key: `locked add`, `list`, `remove`, `write` and `check`.
- **Passphrases from a password manager:** the wording of the questions is promised, so that
  an askpass program can answer them.
- **A window:** `boundvault gui` shows the state of each stick and what to do next, seals
  sticks, sets up new ones and takes old ones off the list. It needs GTK 3.
- A manual, and the man pages `boundvault(1)` and `boundvault(5)`.
