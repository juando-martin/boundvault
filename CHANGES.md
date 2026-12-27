# Changes

What a user or another program would notice, newest first. The version numbers follow
[Semantic Versioning](https://semver.org/): while below 1.0, a new minor version may
change behaviour.

A line goes under **Unreleased** in the same commit as the change. What can break other
programs (the commands with their exit statuses and `--json` output, the configuration,
what actions receive) or needs drives to be sealed again goes under
**Changed (incompatible)**.

## Unreleased

## 0.2.0 - 2026-12-27

- **Changed (incompatible):** `source put` and `source new-key` ask for the passphrase of an encrypted
  folder once on each computer, unless a `seal` or `source encrypt` of this version did so before.
  Where nobody can answer, that first call ends with status 9. For a script that stores secrets, make
  one such call, or one `seal`, by hand after the upgrade.
- **Changed (incompatible):** in an encrypted source folder, `seal_needed` of `source show --json` is
  null, not false, for a drive with a secret that is only readable there: it is not kept any more
  whether that one changed. Drives need not be sealed again for this version.
- **Fixed:** an SSH key stayed in the agent, and boundvault forgot it, if the agent was locked
  (`ssh-add -x`) when the drive went. Now that is reported, and `boundvault cleanup` removes
  the key once the agent is unlocked.
- **Fixed:** with a full memory, `cleanup` could stop before it withdrew anything after an
  earlier crash. A kill at that moment could also leave the end of a variable for good.
- **Security:** a computer warns if a drive has an older seal than it had there before, in
  `status`, `start`, `inspect`, the window and on the desktop (`older_than` in JSON, feature
  `older-seal`). The drive is used all the same.
- **Security:** `seal` lists under `NEW KEYS` the host keys that this computer has not sealed for
  before (`new_keys` in JSON, feature `seal-new-keys`). Somebody who can write to the source
  folder, or to its copy, could have added one.
- **Security:** `source put` and `source new-key` refuse a `source.pub` that is not the folder's,
  and a folder whose `source.key` has gone: somebody could read what is stored from then on.
- **Security:** `sealed.json` could help a thief of the disk to guess a weak secret that was
  still readable when a drive was sealed from an encrypted folder. Nothing of the kind is kept
  now, and the next `seal` from an encrypted folder, or `source encrypt`, clears what was. So `source
  show` may say once for each other drive that it must be sealed again.
- **Security:** a message about a wrong name in a configuration quoted it, also if a secret key was
  pasted there by mistake. It says where the fault is instead.
- **Security:** the process that keeps the unlocked host key, and the `age` that it starts, are not
  swapped to the disk, where systemd can limit that.
- **Security:** the manual says how to run boundvault from its source tree safely: `python3 -m
  boundvault` would run a program on a stick if its folder is the current one.
- `source encrypt --delete-readable` says if a deleted file has another name on the disk, a hard
  link, where it is still readable (`linked` in JSON).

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
