# boundvault: design

Status: sealing, inspecting, publishing, starting by itself, files that a drive unlocks
(15) and the window (9.3) are implemented. Not implemented: `host init`, `prepare`,
`join` and `approve` (9.2), and the key sources and item types that are marked as later.

"The owner" is whoever seals the drives and owns the computers. `kp-sync` stands for
any program that uses what a drive brings: it synchronises a KeePass database through
a cloud, and gets its rclone configuration from the drive.

## 1. What it is

A removable drive that carries data only chosen hosts can open, signed by
its owner, and present on a host only while the drive is. When a
boundvault drive is mounted on a host that is one of its recipients, the
host verifies the signature, decrypts the contents into memory, and makes
them available (files in a private in-memory folder, an SSH key in the
agent, environment variables, ...). When the drive goes, everything it
brought is undone.

Typical use: credentials that travel with the drive instead of living on
each computer (an rclone config for cloud syncs, SSH keys, backup
passwords, API tokens).

It generalises udevmon's `contrib/rclone-config`, which publishes one unencrypted,
unsigned rclone config from a tagged drive.

## 2. Principles

- **Drives carry data, never programs.** boundvault is installed on each
  host; nothing on a drive is executed by virtue of being there. A drive can
  only name actions that a computer has defined itself (8.1).
- **The signature is the gate.** Nothing on a drive is trusted, decrypted,
  or acted upon before its signature verifies against a signer the host
  trusts. Any mounted drive may be offered to boundvault.
- **Only recipients can read it.** Contents are encrypted to the hosts
  allowed to open them; a lost drive shows only encrypted bundles, their
  names and their recipients.
- **Nothing outlives the drive.** Whatever is set up is undone when the
  drive goes, also after crashes, through a cleanup journal on the host.
- **Minimal coupling with the trigger.** udevmon (or anything else) only
  says "this was mounted, here"; boundvault does the rest.
- **Secrets stay off disks, terminals, logs and command lines.**

## 3. On the drive

```
boundvault/header             signed TOML, with its signature at the end
boundvault/cloud-1f3a.age     one encrypted file per bundle:
boundvault/ssh-backup-9c2e.age   manifest + item payloads
```

- **Header** (cleartext, signed): format version; the drive identity it is
  bound to (disk serial + filesystem UUID), against copying valid bundles
  to another stick; a sequence number, raised by every seal (stored from
  the first version; a host warns of a lower one than it has seen); and for each bundle its
  name, file name, recipients (public) and sha256.
- **One file for header and signature:** the TOML text followed by one
  armoured SSH signature block over exactly the bytes before it. Replacing
  it is a single rename, so header and signature cannot mismatch.
- **Named bundles.** Bundles follow purpose (`cloud`, `ssh-backup`), each
  with its own recipients; a host opens every bundle addressed to it and
  ignores the others. One bundle is the normal start; split only when hosts
  need different secrets.
  - One header covers all of them, so a removed or swapped bundle is
    detected. Replaying a complete older set only gives a warning, where
    a newer one was seen (11).
  - Names are lowercase letters, digits and hyphens. They are readable on a
    lost drive, so they should be neutral; `seal` says so.
  - Two bundles of a drive may not publish the same destination or
    variable: `seal` refuses it, and a host that opens both refuses both.
  - Hosts do not choose bundles by name, and hooks run per drive, not per
    bundle.
- **Bundle** (age, encrypted to its recipients): one archive holding the
  manifest and the payloads, so a lost drive does not reveal the items.
- **No bundles** is valid: a drive can be sealed only to be recognised (a
  key drive with just a KeePass database).
- **Encrypt, then sign.** age has no signatures and recipients' keys are
  public, so anyone could encrypt a bundle to them: the signature over the
  header (which pins each bundle's hash) is what proves origin.

### 3.1 Header format

```toml
format = 1
sequence = 7
sealed = 2026-12-22T21:00:00Z       # information only
actions = ["kp-sync"]               # optional, at most 16 (8.1)

[drive]
serial = "1111222233334444"
fs_uuid = "AB12-CD34"

[[bundle]]
name = "cloud"
file = "cloud-1f3a9c2e.age"         # name + first 8 digits of sha256
size = 2345
sha256 = "1f3a9c2e..."
recipients = ["age1...", "age1..."]
```

Followed by the block from `-----BEGIN SSH SIGNATURE-----` to
`-----END SSH SIGNATURE-----`.

**Files on a drive are hostile until verified.** Every one, header, bundle
or request, is opened relative to its folder without following links and
without blocking (`O_NOFOLLOW`, `O_NONBLOCK`: opening a named pipe would
hang), must be a regular file by `fstat`, is read once with a size limit,
and only that copy in memory is used from then on.

Reading it, in this order; any failure refuses the drive:

1. A regular file (no symlink, also not the folder), at most 64 KiB.
2. Exactly one signature block, with nothing after its last line.
   `ssh-keygen` accepts trailing text, so boundvault checks this itself.
3. The signature: its key must have exactly one name in `allowed_signers`
   (4); then `ssh-keygen -Y verify` for that name, namespace `boundvault`.
   The signature is passed as an in-memory file.
4. Only now parsed as TOML. `format` must be 1. Unknown keys, wrong types
   and repeated names are refused: anything new raises `format`.
5. The drive binding. A drive must have a filesystem UUID; one without a
   serial is sealed with `serial = ""` after a warning. udev makes up a serial
   for some (`VENDOR_MODEL-0:0`), the same for a whole model: `seal` warns too.

Bundle files: at most 16 per drive and 4 MiB each. `file` must be exactly
the name built from `name` and `sha256`, so it cannot be a path. A file is
opened without following symlinks and read up to `size`; a different size
or hash skips that bundle.

## 4. Trust and keys

- **Signers:** `ssh-keygen -Y sign/verify`, namespace `boundvault`, a local
  `allowed_signers` file listing trusted signing keys. Installed with
  OpenSSH 8+, works with hardware keys (`sk-ssh-ed25519`).
  Whom to trust is a plain local file, deliberately not pluggable.
  The owner signs with a dedicated SSH key protected by a passphrase, used
  for nothing else; a hardware key can replace it later without a format
  change.
- **Policy per signer:** NAME in `[signer.NAME]` (section 5) is the
  principal of the matching `allowed_signers` line. A key listed under more
  than one name, on one line or several, is refused: `ssh-keygen` would
  report only the first of several lines, and the wrong policy could apply.
- **Recipients:** each host has an age identity; its public recipient
  (`age1...`) is added to the bundles that host needs. Several hosts per
  bundle. The host's configuration records its own recipients, so
  it finds its bundles in the header without asking any key source.
  Adding a host: re-seal. Removing one: re-seal **and rotate the secrets**
  of its bundles, since the removed host may have kept a copy.

### 4.1 Where a host's key comes from

A chain of sources, tried in order; the first that yields an identity
wins. `None`, an empty result or an exception means "not available here"
(exceptions logged by type only).

```toml
# ~/.config/boundvault/config.toml
[host]
identity = ["keyring", "file"]

[source.tpm]                   # later, see below
type = "age-plugin"            # stub file only; age-plugin-tpm does the work
path = "~/.config/boundvault/tpm.identity"

[source.keyring]
type = "secretservice"
attributes = { application = "boundvault", host = "{hostname}" }

[source.sesscred]
type = "python"
call = "sesscred:get_credentials"     # module:function
args = ["boundvault-{hostname}"]
kwargs = { interactive = false }
secret = "password"                   # index, attribute or key; or a path
interpreter = "~/.venvs/tools/bin/python"   # optional: run in a child process

[source.file]
type = "file"                  # mode 600 enforced
path = "~/.config/boundvault/host.key"

[source.pass]
type = "command"               # stdout is the identity; no shell
run = ["pass", "show", "boundvault/{hostname}"]
```

- **First version:** `secretservice` (the desktop keyring), then `file`.
  The others follow, TPM first.
- **Classic keys** (X25519, `age1...`), which Debian 13's age 1.2.1 can
  use. age 1.4.0 creates post-quantum keys by default and refuses
  to mix the two kinds in one file, so `host init` always sets the kind
  itself and `seal` refuses a mixed recipient list with a clear message.
  The cost: a copy of a drive made today could be opened by a future
  quantum computer.
- **TPM, later:** the recipient in the plugin's older form (`age1tpm1...`,
  `age-plugin-tpm -y --tpm-recipient`), which works with every age version
  tried (section 13). The sealing computer then needs the plugin too, but
  no TPM. The user needs read and write access to `/dev/tpmrm0`.
- **One system, several computers:** a system on a portable SSD keeps its
  keyring and file identities wherever it boots, but a TPM identity works
  only on the computer that made it. Such a host has one TPM identity per
  computer, all of them recipients. Host name and `machine-id` are the same
  on all, so they cannot tell the computers apart: a TPM identity that does
  not work here means "not available", and the next is tried. The host's
  configuration therefore records a list of its recipients, not one.
  A key file left on the same SSD as fallback undoes what the TPM adds.
- `secretservice` uses `secret-tool` (libsecret-tools), the secret going
  through a pipe; without that program the source is not available.
- Built-in types: `file`, `command`, `secretservice`, `age-plugin`,
  `python`. Packages may register more through an entry-point group.
- `python` calls any existing function (`sesscred:get_credentials`,
  `keyring:get_password`), with `args` and
  `kwargs` (placeholders `{hostname}`, `{drive}`, `{label}`) and `secret`
  saying which part of the result is the key. With `interpreter` the call
  runs with that Python, without it with boundvault's own. Every key source
  runs in a child process with a timeout, so none can keep the service from
  seeing a departure; the secret comes back over a pipe.
- The secret is handed to age through a pipe, never a file, and not kept
  between drive events.
- **Caveat:** sesscred caches in the login session keyring, which
  a `systemd --user` service (udevmon's) does not see. Put sources that
  work unattended (TPM, desktop keyring, file) first.

## 5. The manifest and items

Inside each bundle, covered by the signature:

```toml
[[item]]
type = "file"                  # undo: delete
source = "rclone.conf"
dest = "kp-sync/rclone.conf"   # under $XDG_RUNTIME_DIR/boundvault/

[[item]]
type = "file"
source = "restic-password"
dest = "backup/restic-password"
env = "RESTIC_PASSWORD_FILE"   # optional; undo: removed from the env file

[[item]]
type = "ssh-agent"             # undo: ssh-add -d with the public key
source = "id_backup"

[[item]]
type = "command"               # only if the host allows commands from this signer
run = ["rclone", "mount", "--daemon", "crypt:", "{runtime}/cloud"]
undo = ["fusermount3", "-u", "{runtime}/cloud"]
```

- **First version:** `file`, `env` and `ssh-agent`.
- **Typed items** come from a vocabulary the host knows (`file`, `env`,
  `ssh-agent`, later `gpg`, ...), each with its built-in undo; new types are
  host plug-ins (same mechanism as key sources). The drive supplies data,
  not code.
- **`command` items are not implemented,** and may never be: actions (8.1)
  cover the known need without a command line on the drive.
- **Command pairs** (`run` + `undo`) are accepted only when the host allows
  them for that signer: `[signer.NAME] allow_commands = true`.
- **`ssh-agent`:** the key is added through a pipe (`ssh-add -`). The shared
  state has one entry per key and agent, with the drives that want it:
  - a key the agent already had and boundvault did not add is the user's:
    it is left alone, never recorded and never removed;
  - a key boundvault added gains each further drive that carries it, and is
    removed when the last of them leaves;
  - the agent is identified by its socket (path and inode) and the peer
    process (id and start time, boot). If that process has ended, the key
    went with it and nothing is removed. If it still runs but cannot be
    reached, that is a failed undo, kept and retried;
  - the undo has succeeded when the key is no longer listed: `ssh-add -d`
    fails for a key that is already gone.
- Destinations are confined to the host's private runtime folder.
- **Persistent effects** (outside the runtime folder, such as `gpg
  --import`) are refused unless the host allows them
  (`allow_persistent`, off by default).
- Consumers find what was published by fixed names under
  `$XDG_RUNTIME_DIR/boundvault/` or the env file
  `$XDG_RUNTIME_DIR/boundvault/env`.
- **Who decides what:** the signed bundle decides the name
  inside boundvault's folder; this computer decides the folder and the trusted
  signers; the consumer decides whether it uses the file. Publishing a file
  changes nothing for a program that was not told to use it.
- **Names:** let the first part of `dest` say for whom the file is, as in
  `kp-sync/rclone.conf`: another file of the same kind then has room beside it.
  A recommendation, not a rule.
- **`env` is for programs that can only be told by a variable.** Whoever loads
  the env file gets it in place of their own setting: `RCLONE_CONFIG`, for
  example, hides the user's whole rclone configuration in that shell, also
  after the drive has gone. A consumer that can be given a path needs no `env`.

### 5.1 Bundle format

The decrypted bundle is an uncompressed tar, read in memory and never
unpacked to disk by name:

- first member `manifest.toml`, then the payloads, regular files only, no
  folders or links; names use letters, digits, `.`, `_` and `-`, and do not
  start with `.` or `-`;
- every payload is used by an item, and every `source` exists.

`manifest.toml` has `format = 1` and `[[item]]` entries:

| Type | Fields |
|---|---|
| `file` | `source`, `dest`, optional `env` (set to the full path) |
| `env` | `name`, `source` (the payload is the value, less one final newline) |
| `ssh-agent` | `source` (a private key without passphrase) |

- `dest` is a relative path of the same kind of names, at most 4 levels.
  Files are 0600, folders 0700. The names boundvault uses itself (`env`,
  the journal, locks) are reserved.
- Variable names match `[A-Za-z_][A-Za-z0-9_]*`; values have no NUL or line
  break.
- The env file has one `NAME="value"` per line, with a backslash before
  `\`, `"`, `$` and the backquote. Shells and systemd's `EnvironmentFile=`
  both read it correctly.
- A malformed bundle is skipped whole. An item of a type this host does not
  know, or does not allow, is skipped alone and reported.

## 6. Lifecycle

### 6.1 Trigger

One command, `boundvault MOUNTPOINT`, run for every mounted drive (no drive
needs tagging: the signature is the gate). From udevmon, one action for all
mounted filesystems, unnamed ones included. udevmon wants a tag for that, so
boundvault has one of its own, with a rule that any filesystem meets:

```toml
[tags.boundvault]
match = { fs_uuid = "*" }

[[actions]]
name = "boundvault"
tag = "boundvault"
on = ["startup", "mounted"]
allow_unnamed = true
notify_on_failure = true
run = ["/path/to/boundvault", "{mountpoint}"]
```

`udevmon check` warns that unknown drives can start this and choose part of
the mount path. Both are intended: the path is a single argument, never seen
by a shell. The action also meets system filesystems; one that the user
cannot enter, such as `/boot/efi`, counts as not sealed.

The command is only a launcher: it starts a transient systemd user service
for that drive (`systemd-run --user`) and returns. A detached udevmon action
would not do: stopping or restarting udevmon ends everything in its service,
detached or not.

- **One service per arrival,** with a unique name
  (`boundvault-DRIVE-RANDOM`, DRIVE a hash of the identity). systemd refuses
  to start a unit name that is still ending, so a fixed name would lose a
  quick re-plug.
- **One at a time per drive:** the service takes the drive's lock (`flock`
  in the runtime folder) and holds it until it exits. If it is taken:
  - and the holder serves the same mount and is not leaving, the new service
    tells it to look
    again and exits. The holder compares the header with the one it
    processed; if it changed, that is a departure and a new arrival.
    "The same mount" means the same mount id and the same disk sequence
    number (`/sys/dev/block/MAJ:MIN/diskseq`, Linux 5.15): mount ids alone
    are reused at once, also after a re-plug. A mounted disk also gets a new
    sequence number when the computer wakes up. So if only that changed, the
    service asks `lsblk` who it is: another drive has left at once, and the same
    one stays. That is decided after 10 seconds, as udev can be late; nothing is
    withdrawn meanwhile. Then the header is compared too. A disk that has gone
    has no number, and has left at once;
  - otherwise the new service waits for the lock, then checks that its drive
    is still mounted.
- **Leftovers of other drives,** from services that died, are undone too,
  after this drive's own arrival. That gives way at once if this drive goes:
  a hook it interrupts stays due and runs again later.
- **Leftovers first:** whoever gets the lock first undoes what the drive's
  journal still holds, `withdrawing` hooks included, before anything else.
- **`ExecStopPost`** runs that cleanup, also when the service was killed or
  crashed. It takes the drive's lock only if it is free: if a waiting
  service got it first, that one has the leftovers to undo, and the cleanup
  exits instead of waiting behind it. The stop timeout must exceed the hooks'
  timeouts; as those can change while the service runs, it asks systemd for
  more time before each one (`EXTEND_TIMEOUT_USEC`).
- **Stop order:** at shutdown, programs that use the credentials stop first,
  while these are still there for their last work; then boundvault withdraws.
  Every drive's service has `Wants=` and `Before=boundvault.target`, a passive
  unit with a fixed name, and a program declares `After=boundvault.target`.
  - The `withdrawing` programs still run, with `stopped`, but what they talk to
    may be gone: a program that systemd stops does its last work by itself.
  - `Type=exec`: "started" never means "actions done", or a program and
    boundvault could wait for each other.
  - The target is an installed file, as systemd has no transient ones. A
    missing one is ignored silently, so `status` and `start --wait` say so. It
    has no `[Install]` section and no order against `default.target`.
  - A service must never have `After=` such a program as well: systemd breaks
    that loop by leaving out a stop.
  - **A shutdown from the desktop** probably ends the login session first,
    which looks like a logout (6.3). The `withdrawing` programs are then told at
    once, with `logout`. But if the computer or the user manager is `stopping`, or
    logind is `PreparingForShutdown` (a program can delay it by some seconds),
    everything stays published until systemd stops the service in its order, or the
    drive goes: otherwise the programs that stop before it would do their last work
    without credentials. Asked after the programs were told, so that one of them
    which saw the shutdown is right. All questions together get 2 seconds, and
    without an answer it is a logout. Asked again while waiting: a shutdown that is
    called off is a logout too.
- **`Restart=on-abnormal`:** after a kill or crash, and that cleanup, the
  drive is processed again if still mounted. An ordinary error, such as a
  bad signature, is not retried.

`boundvault udevmon install` writes the action as a drop-in owned by
boundvault (first line `# udevmon: managed by boundvault`, so udevmon's GUI
shows it read-only), through udevmon's editing commands, after checking
udevmon's features. It installs `~/.config/systemd/user/boundvault.target`
first; `remove` takes both away. A file of that name that boundvault did not
write is never touched. Other triggers (a
udisks script, a systemd `.mount` unit, by hand) use the same command.

The service itself is `boundvault serve MOUNTPOINT`, which can also be run by
hand and stays in the foreground.

### 6.2 Arrival

**Departures count from the start.** The service watches the mount and the
login sessions (6.3) from before step 2 to its end, also while a child
process runs. With no open session it waits for one before step 2. Right
before publishing each item, under the shared lock, it checks once more that
the same mount is there and a session is open. On a departure during arrival
it kills the running child, publishes nothing more, and continues with 6.3;
an `arrived` hook gets 10 more seconds to finish and is then terminated.
Children run in their own process group, and the whole group is stopped.
They also get a signal when the service itself dies (`PR_SET_PDEATHSIG`), so
that none finishes its work after a cleanup has undone it.

**Nothing waits for ever.** Every child process has a timeout: 30 seconds
for age and key sources, 10 for `ssh-add`, `ssh-keygen` and `lsblk`, 120 by
default for a hook.

1. **Launcher, cheap exit:** no `boundvault/header` → exit silently (no
   log, no `lsblk`). A random stick costs almost nothing. Otherwise get the
   drive identity from `lsblk` for that mount point and start the service.
2. Read the header into memory and **verify its signature before using
   anything in it**.
3. The header's binding must match the drive identity (serial + filesystem
   UUID), read again from `lsblk`.
4. Read the bundles addressed to this host into memory, then close
   everything on the drive and `chdir("/")` (never block the unmount).
5. Check each bundle's hash. Only now is any key source asked, and only if
   there is a bundle to open.
6. Decrypt in memory; check the manifests against the host's policy.
7. Settle (6.4), apply items, writing the journal ahead of each step (7).
8. Run the host's `arrived` hooks. They run whenever steps 2 and 3
   succeeded, whatever happened to the bundles: missing credentials never
   hide a trusted drive.
9. Stay running until a departure; exit after the withdrawal that follows an
   unmount.

**At login** a drive may already be plugged in before the desktop has
unlocked the keyring or given the user manager its variables
(`SSH_AUTH_SOCK`, `DISPLAY`). The service's own environment is a snapshot
from its start and may name **another SSH agent** than the desktop's
(section 13), so a set `SSH_AUTH_SOCK` proves nothing: boundvault reads the
variables from the user manager (`systemctl --user show-environment`), and
in a graphical login only once `DISPLAY` or `WAYLAND_DISPLAY` is there. It
waits for that if a bundle is for this host or something runs on arrival.
After a logout the user manager still has the **old session's** variables, and
even its agent can still run (section 13). So boundvault remembers them at the
logout, and at the next login waits up to 10 seconds for others. For a minute
after each arrival it also looks whether the desktop has changed to another
agent, and moves its keys there. The service waits up to 30 seconds for what it
needs (the keyring for the host key, the agent for `ssh-agent` items), then
goes on: next key source, or the item is skipped and reported. `arrived`
runs in any case.
A host key that was not available is looked for again every 15 seconds while
the drive stays, without prompting; the bundles are published when it is
there. That is reported once.

A bundle that is missing, damaged, altered or cannot be decrypted is
skipped; the others are still used. Failures are logged and shown as a
desktop notification, never with contents. A drive re-sealed while mounted
is read again after a remount, or when
`boundvault MOUNTPOINT` runs again. `seal` says so but does not do it: sealing changes
only the drive, so that a program can prepare one without disturbing what runs here.
`status` compares the drive's header with the one in use.

**A signer that is no longer trusted.** A service looks at `allowed_signers` whenever that
file has changed, at least every 5 seconds, and verifies the header in memory again. If
its signer is not trusted any more, that is a departure with the reason `stopped`, and the
service ends. An editor may empty the file for a moment, so it is refused only after 2
seconds; at once if `boundvault MOUNTPOINT` asks. Until that is settled nothing is opened
anew. It is looked at while an `arrived` program runs too, which is then stopped as when the
drive goes. Any other change of the file changes nothing for the drive.

### 6.3 Departure

A departure is any of:

- the unmount;
- **logout with the drive still mounted**: the user has no open
  login session left. The service then stays, publishing nothing (at a
  shutdown only once it is its turn, 6.1), and
  processes the drive again (6.2, from step 2) at the next login;
- the service being stopped (shutdown, SIGTERM, `boundvault cleanup`). The
  drive is processed again when the service next starts.

On a departure: run the `withdrawing` hooks while everything is still
there, then undo the journal in reverse. Each entry is deleted when its undo
has succeeded; one that failed stays, is reported, and is retried (7).

**Logout is watched, not left to systemd.** The user manager stops only
when every session has ended, and one leftover desktop process keeps a
session `closing` for as long as it runs (section 13). boundvault asks
logind for the user's sessions of class `user`: those in state `active` or
`online` count as open, `closing` ones do not. Locking the screen or
switching users leaves the session open, so it changes nothing.

### 6.4 Several drives

Per item destination, the drive that arrived first keeps it while present;
others take over when it goes; differing contents are logged (never shown);
every run first forgets drives no longer mounted where they were.

- **Ownership:** the shared state names the drive that owns each file and
  variable. A place stays owned until its undo has succeeded, and no other
  drive may publish there, or inside or above that path, before. So a late
  retry can never meet another drive's work. The file itself is not
  compared: a consumer may have rewritten it.
- **Takeover:** each drive has its own service, and none keeps secrets in
  memory for later. A destination is free only once its undo has succeeded.
  Every change raises a counter in the shared state; a service reads it
  whenever it wakes, at least every 5 seconds, so no signal can be missed;
  inotify on the state folder makes that at once.
  One that wants a freed destination processes its drive again from 6.2 step
  2, without running `arrived` again.
- **Locks:** one shared lock covers only changes to the published state and
  the shared files; it is never held while a hook or key source runs.
  Hooks run under the lock of their own drive (6.1), so a slow hook never
  holds up another drive. The drive's lock is always taken before the shared
  one.

## 7. Cleanup journal

- **One file, `state/shared.json`** in the runtime folder, holds the owned
  places and the `withdrawing` hooks due for every drive: it is journal and
  shared state in one, so they cannot disagree. Keys in an SSH agent are in
  `~/.local/state/boundvault/keys.json`. Neither holds secrets. A file of
  another format is refused, not guessed at.
- **Write-ahead:** each step records its undo before acting, so a crash
  half-way still leaves undo entries for what was done.
- **Self-contained undo steps:** concrete paths, fingerprints, public keys;
  never "read X from the drive"; no secrets where possible.
- **Reverse order, idempotent, retried:** a failed undo stays and is
  retried by the next boundvault run, `boundvault cleanup`, or login.
- **The journal lives at least as long as the effect:** volatile effects
  (runtime folder) journal in `$XDG_RUNTIME_DIR/boundvault/`; keys in an
  agent, which can outlive that folder, and persistent effects journal in `~/.local/state/boundvault/` (mode 600), processed at
  the next login.
- Hooks are journalled too: the `withdrawing` hooks are recorded before the
  `arrived` hooks start, so they are attempted even after a crash.
- Cleanup of what *consumers* create (their own copies, caches) is their
  `withdrawing` hook's job, not boundvault's.
- **What is broken does not keep credentials published:** `cleanup` and `status`
  need no configuration (`status` only says if it is wrong). If the record of the SSH keys (`keys.json`) cannot be
  read, files and variables are withdrawn all the same, no key is added, the
  failure is reported and the file is left as it is. If the record of what is
  published (`shared.json`) is damaged, `cleanup` removes every published file,
  of all drives, without running their hooks.
- **A failed undo does not hold up a new arrival** of the drive, such as after
  a new seal. What the new arrival does not use is tried again every 15
  seconds.

## 8. Hooks and actions

How boundvault tells other programs about drives, without knowing them:

- `arrived`: a trusted drive is here (6.2, step 8). It does not promise
  that credentials were published; consumers look for them at their fixed
  path.
- `withdrawing`: the drive has gone, or boundvault is stopping (6.3), but
  what it published is still there. boundvault waits for the program before
  undoing anything.

What runs is always defined on the computer. A **hook**, in `config.toml`,
runs for every drive, or for some with `drives = ["SERIAL:FS_UUID"]`. An
**action** runs for the drives that name it. Hooks run before actions.

```toml
[[hook]]
when = "arrived"
run = ["my-program", "{drive_id}", "{mountpoint}"]
timeout = 120
```

- **Placeholders:** `{drive_id}` (`SERIAL:FS_UUID`), `{mountpoint}`,
  `{runtime}` (the runtime folder) and `{reason}`.
- **Variables:** programs get `DISPLAY`, `WAYLAND_DISPLAY`, `XAUTHORITY`,
  `DBUS_SESSION_BUS_ADDRESS` and `SSH_AUTH_SOCK` as the user manager has
  them when the program starts.
- **What a program must accept:** after a crash, `withdrawing` can run twice,
  or without its `arrived`; nothing can rule that out. It must be safe to
  repeat, as kp-sync's `drive-sync` is. Work that it hands to another
  service is that service's to order.
- **Failures** (non-zero exit or timeout) are reported and not retried. A
  failed `withdrawing` does not stop the undo: secrets go away even if a
  consumer misbehaves.
- They run for each drive, also when another drive's items stay published
  (6.4). For one drive, `withdrawing` never overtakes `arrived`, and a
  re-plugged drive's `arrived` waits for its earlier `withdrawing`.

### 8.1 Actions

The drive says `actions = ["kp-sync"]`; each computer says what that name
runs there, in `~/.config/boundvault/actions.d/NAME.toml`, one file for each
program. Programs do not write it themselves but call
`boundvault action add NAME` with JSON on standard input:

```json
{"arrived": ["/abs/kp-sync", "...", "--reason", "{reason}", "{mountpoint}"],
 "withdrawing": ["/abs/kp-sync", "...", "--reason", "{reason}"],
 "timeout": 120}
```

- **Names only:** paths and profiles differ between computers, the drive is
  the same for all. And boundvault starts only what a computer has registered, also for
  a stolen signing key. That key can do more where a shell or service loads the `env` file: the
  drive chooses the variables' names, and `BASH_ENV` or `GIT_SSH_COMMAND` make other programs
  run what they name.
- **In the signed header, not in a bundle:** a host key that is not available
  must not hide a trusted drive from the program. The price is that a lost
  drive shows the names.
- A name that is not registered is skipped and logged, without a
  notification: it is for another computer. A registration that is wrong
  spoils only itself.
- Programs are given by absolute path.

**`{reason}`:**

| `arrived` | | `withdrawing` | |
|---|---|---|---|
| `mounted` | plugged in | `unmounted` | the drive has gone |
| `login` | after a login | `logout` | no open session left |
| | | `stopped` | cleanup, service stop, shutdown, or the drive is no longer accepted or no longer names the action |
| `resealed` | sealed again, or the configuration changed | `resealed` | the same, the drive is still here |
| `recovered` | after a crash | `recovered` | the same, the drive is still here |

`resealed` and `recovered` are **temporary**: an `arrived` normally follows at
once, so a program need not close anything. If none follows (the drive is
pulled just then, or its new seal is refused or lacks the action),
`withdrawing` runs once more with the final reason. The journal keeps it due
until then, also through another crash. That last run comes **without the
published files**: they went after the temporary one. So a program does what
needs them (a last sync, say) at `resealed` and `recovered` too, or keeps a copy
as kp-sync does. boundvault cannot promise more: a drive pulled just then gives
no warning.
After `stopped` the drive has no service any more (`cleanup`, a stopped
service, a refused seal), so **no `unmounted` follows** when it is pulled. If the restarted service crashes too,
before an `arrived`, the final reason is given at once: systemd may give up.

### 8.2 For other programs

- `boundvault start --wait MOUNTPOINT` returns when everything is published
  and the arrived actions have run, with the result of each. If the drive is
  being served already, it is looked at again, configuration included.
- `inspect`, `status`, `start --wait`, `action list`, `version`, `seal` and
  `source` have
  `--json`: names only, never contents. `version` lists feature names, to be
  tested for instead of version numbers.
- For a program that expects a file: `inspect --json` gives in each bundle's
  `files` the places (`dest`) it would fill here, none if this computer cannot
  open it; `status --json` has per drive the `files` that it fills now. The
  `items` texts are for people. `source show --json` marks in `hosts` the
  entries with one of this computer's own `[host] recipients` as `self`.
- Two drives with the same file or variable: the first keeps it, the other
  waits for it. `status` and `start --wait` list what a drive waits for in
  `kept`: `type` (`file` or `env`), `name`, `drive` (the one that has it, null
  if it has gone and could not be undone) and `differs`. That is true or
  false for other or the same contents, looked at again every few seconds, and
  null if it cannot be told: one has a file where the other has a folder, or
  what was published cannot be read any more. Contents, sizes and digests are
  never shown or stored. `result` stays `ok`: two drives with the same bundle
  are normal. SSH keys are shared (5), so never kept.
- `result` in JSON, and the exit status:

| Status | `result` | |
|---|---|---|
| 0 | `ok` | |
| 1 | `incomplete`, `action-failed`, `failed` | a bundle is unusable or published only in part; an action failed; anything else |
| 2 | | wrong usage |
| 3 | `not-sealed` | |
| 4 | `not-trusted` | signature, header or drive binding |
| 5 | `not-for-this-computer` | trusted, but no bundle is for this host |
| 6 | `key-not-available` | trusted, but the host key cannot be had now |
| 7 | `not-listed` | the source folder has no such drive |
| 8 | `cannot-seal` | no source folder or signing key on this computer |
| 9 | `no-passphrase` | the signing key's passphrase was wrong, cancelled or could not be asked |

  Without `--wait`, starting a drive that is not sealed is no error (6.2).

**An example, kp-sync:** boundvault is its only source of drive events, so every
drive that it uses is sealed. A drive that is unsealed or fails verification is not
attached automatically. The signature covers boundvault's own files, not the KeePass
database. Its `withdrawing` program returns once the request is accepted; a private
copy of the rclone config covers the last sync.

## 9. Commands, on computers that the owner trusts

- `boundvault host init` (on each host): create the host identity in the
  chosen source, print its recipient.
- `boundvault seal MOUNTPOINT`: from a source folder and the recipient
  lists, build and encrypt the bundles, write the header (with the drive's
  identity), sign. The only writes to a drive are this and the request
  `join` leaves (9.2). Every seal encrypts all bundles again; keeping
  unchanged ones can come later.
  Safe if the drive is pulled midway, in this order: new bundles are
  created under new names (never over an existing file; on a clash the
  bundle is encrypted again) and flushed, with their folder; the new header
  is written beside the old one and flushed; the two are swapped in one step
  and flushed; only then are the old header and old bundles deleted, which is
  flushed too. A pull may leave a `header.new`: nothing reads it, the next seal
  removes it. Where files cannot be swapped (FAT before Linux 6.0) the new
  header is renamed over the old one: a pull before the flush then leaves a
  header without contents. Each flush of the folder is an `fsync` and a `syncfs`: on FAT, `fsync` alone
  left the header without contents on the device for up to 30 seconds after
  a successful seal (measured with kernel 6.12). FAT has no
  journal, so a pull can still damage the file system itself or leave no
  header: hosts then refuse the drive, and it must be sealed again, after a
  repair or format if need be. A `boundvault` folder with bundles or a
  half-written header but no `header` is reported as an interrupted seal,
  not ignored.
- `boundvault inspect MOUNTPOINT`: verify a drive and list, by name only,
  what this host could open. Publishes nothing.
- `boundvault status`: what is published, and which drives are in and not in use, why and
  what to do. For those it reads the header only, and never asks for a key.
- `boundvault cleanup`.

### 9.1 What `seal` reads

A source folder, set in the configuration or with `--source`:

```
hosts/laptop.toml             one computer: its keys and its bundles
drives/daily.toml             one drive: its identity and its bundles
bundles/cloud/bundle.toml     the items of one bundle
bundles/cloud/rclone.conf     its payloads
```

```toml
# hosts/laptop.toml
recipients = ["age1..."]      # several for one system on several computers
bundles = ["cloud"]           # what this computer may receive
```

```toml
# drives/daily.toml
bundles = ["cloud"]           # may be empty: sealed only to be recognised
actions = ["kp-sync"]         # optional (8.1)
[drive]
serial = "1111222233334444"
fs_uuid = "AB12-CD34"
```

```toml
# bundles/cloud/bundle.toml
[[item]]
type = "file"
source = "rclone.conf"
dest = "kp-sync/rclone.conf"
```

- A bundle on a drive is encrypted to every host that lists it. One file
  per host and per drive lets the commands of 9.2 and the GUI write each
  file whole, so nobody has to edit lists by hand; editing still works, but
  comments are lost when a command rewrites that file.
- The folder holds the secrets, in the clear unless it is encrypted (15.3): it must be the user's alone
  (0700) and belongs on an encrypted disk. `seal` refuses wider modes.
- A payload may be a link, for example to a file kept elsewhere. The
  configuration and `allowed_signers` may be writable by the user's private
  group (as umask 002 makes them), secrets and this folder may not.
- `seal MOUNTPOINT` finds the drive by its identity. A drive not listed is
  refused; `prepare` (9.2) lists it first.
- Checked before anything is written: all names and limits of 3.1 and 5.1,
  unknown bundles, a bundle without hosts, mixed key kinds, conflicting
  destinations or variables, SSH keys with a passphrase, payloads no item
  uses. `seal --dry-run` stops there and shows names, never contents.
- The sequence number is one more than the higher of the drive's own and the
  last one recorded on this computer in `~/.local/state/boundvault/`. The
  drive's own counts if our key signed it, or one in `allowed_signers`, so it
  goes on when another computer takes over the sealing. What is written must
  still verify with our own key.
- After writing, the drive is read back and verified as a host would.
- The drive is held open from before it is identified until the end. If it is
  pulled while the passphrase is asked, and another one is mounted at the same
  place, that one is not touched. It cannot be unmounted meanwhile.

**By command,** for the window and other programs that set up a drive:

- `boundvault source show [--drive MOUNTPOINT]`: hosts, bundles (kinds and
  places, never contents), drives, and whether each drive must be sealed
  again: yes with the reasons, no, or unknown. With `--drive` it compares
  with that drive's header, otherwise with what was last sealed here. On a
  computer that does not seal it says so, which is no error.
- `boundvault source apply [--dry-run]`: a JSON list of steps from standard
  input, all or none. What is so already is left alone, comments included.
  ```json
  [{"do": "drive-add", "name": "daily", "mountpoint": "/media/me/STICK"},
   {"do": "drive-set", "name": "daily", "add_actions": ["kp-sync"],
    "add_bundles": ["cloud"], "remove_actions": [], "remove_bundles": []}]
  ```
  The result is refused where `seal` would refuse it. The answer shows each
  drive now and after a seal, so also edits made by hand before; `now` is
  read from the drive if a `drive-add` names its mount point. None of this
  needs the signing passphrase.
- `boundvault seal --json` asks for the passphrase only through the SSH agent
  or the askpass program, never on a terminal, and for at most 10 minutes.
  ssh-keygen's words for that window do not say what it is for, so boundvault
  puts a script (in memory only) before the askpass program that names the
  signing key and the drive. A missing askpass program is named in the error.
  `seal` without `--json` then asks on its terminal instead.
- **No rollback:** if the seal after an `apply` fails or is cancelled, the
  source is ahead of the drive. `source show` says so, and doing both again
  puts it right.
- To notice changed contents, each seal records a digest of every bundle in
  `~/.local/state/boundvault/sealed.json`, keyed with a random number of its own. Not of a
  bundle with encrypted payloads (15.3): who has the file can try guesses.
- Making a bundle and giving it to a host is left to the owner: no command
  that sets up a drive decides which computers can read credentials.

### 9.2 Joining a computer

The drive introduces the computers to each other, so no key is copied by
hand. S is the sealing computer, N the new one.

1. **S: `boundvault prepare NAME MOUNTPOINT`** lists the drive and seals it,
   without bundles if there are none yet. It shows the code of S's signing
   key.
2. **N: `boundvault join MOUNTPOINT`**
   - takes the signing key out of the header's own signature and checks the
     header with it. This proves only that the header is intact, not whose
     it is;
   - asks for S's code, typed in, and compares it with that key. Only then
     is the key added to `allowed_signers`;
   - creates the host identity if there is none (`host init`);
   - writes `boundvault/requests/HOST.toml` (format, name, recipients; all
     public) to the drive and shows N's code.
3. **S: `boundvault approve MOUNTPOINT`** shows each request, asks for N's
   code, typed in, and which bundles N may receive; from the same copy in
   memory that it showed (3.1), writes
   `hosts/HOST.toml`, seals, and deletes the request.

- **Why codes:** whoever holds the drive in between could plant their own
  request, and be given the secrets, or their own signature, and be trusted
  by N. A typed code cannot be waved through as a yes/no question can.
- **A code** is 16 base32 characters (80 bits of a SHA-256) in groups of
  four: over the public signing key for S, over name and recipients for N.
  Shorter ones could be matched by trying many keys.
- **Requests are untrusted.** Hosts never read them. `approve` reads at most
  16, of 4 KiB each, regular files only, checks names as in 3.1 and shows
  nothing unchecked. A request for a name already known is shown as a key
  change, with the old and new codes.
- A computer that both seals and receives joins itself with
  `boundvault join --local`, without codes or a drive.
- `boundvault host remove NAME` deletes the host's file and lists the
  secrets to rotate and the drives to seal again.

### 9.3 The window

`boundvault gui` answers one question on its first page: **is my stick all right, and what do I
do now?** On the computer that seals, it also seals sticks and sets up new ones. It is one more
client of the commands, and everything works without it. The manual describes it for its users
(docs/window.rst).

**Rules**

1. **No logic of its own.** Every fact comes from a command with `--json`, every change is a
   command. What a command could not say, it learned first: `status --watch`, `others`, `stop`,
   `--expect`, `seal --progress`, several drives in one `seal`, `drive-remove`. The window never
   reads boundvault's files or a stick.
2. **No secrets.** The askpass program asks for passphrases, never this window. Contents are
   never shown.
3. **Never green without knowing.** What is unknown is shown as unknown, and an old answer as
   old, with its time.
4. **At most one button for each stick,** the next useful step.
5. **Nothing happens by opening it:** no seal, no start and no question without a click.
6. **A failure stays on the page** with its text and the command, until the next action.
7. **A seal that writes is not interrupted:** the window does not close then. One that only
   waits for the passphrase can be cancelled.

**A stick's state.** The first line that fits decides. The reason is the command's own text.

| State | From | Button |
|---|---|---|
| Two sticks look the same (serial and UUID) | the same `id` twice | none |
| Contents were not all withdrawn | `running` false | Clean up |
| Not trusted, or cannot be used | `others`: `not-trusted`, `failed` | Seal, if it is listed here |
| Not a boundvault stick | `others`: `not-sealed` | Set up, where sticks are sealed |
| Not in use | `others`: `not-started` | Use |
| Getting ready | `ready` false without a `problem` | none |
| Nothing is sealed on it any more | `seal_gone` | Stop using |
| Needs this computer's key | `problem`, `key` | Unlock, or Look again |
| Must be sealed again | `source show --drive`: `seal_needed` | Seal |
| What is on it is not what is in use | `sealed_again` | Read it again |
| In use, but something failed | `bundles`, `locked`, `actions`, `hooks` | Stop using |
| Another stick already provides some of it | `kept` | Stop using |
| Nothing on it is for this computer | no bundle `ok` | Stop using |
| In use | all of the above is known, and good | Stop using |

- A field that the table needs and that is null, missing or of an unknown value gives **Not
  known**, with the reason. There is no "otherwise all right".
- **Read it again** runs `inspect` first, and `start` only if the new header is trusted. Else
  the present contents would be withdrawn for a header that is then refused.
- A stick is addressed by mount point **and** identity: every change passes `--expect`, so that
  a stick exchanged since the last look meets nothing.
- Sticks that are not in are compared with what was last sealed here, and shown so.

**Sealing** is a page, not a chain of dialogs: what will be on the stick (`seal --dry-run`), then
the steps as they come, then the result and Eject. Several sticks need one passphrase, and one
that fails does not stop the others.

**Setting up** proposes the bundles and programs of another stick. Only a stick that is not in
can be named as lost, and never by itself. `source apply --dry-run` shows the change first. If
the seal then fails, the stick stays listed and says that it must be sealed.

**Taking off the list** is offered for every listed stick, in or not, below Details: it is
rarely the next step, so it is not the one button. A stick that is listed to carry nothing says
so and points there, and so does one that is in and has nothing sealed on it: its owner may have
emptied it. The page comes from `source apply --dry-run` and says what does **not**
happen: nothing on the stick changes, and it is still accepted. It does not offer to seal the
stick empty first: deleting its folder does the same without a passphrase and without a state in
between, and neither reaches an older copy. It names the actions that are still listed, as
their programs may have a step of their own for this. The step carries the identity (`expect`),
as the name may be another stick's by then.

**Inside:** `gui/model.py` turns JSON into rows and has no GTK, so the table is tested without a
screen. `gui/commands.py` runs the commands of the same installation, without a shell and never
from the current folder, which may be a stick's. One change runs at a time, and everything is
read again after it. A seal goes on to its end if the window dies. Text from a stick is shown as
plain text, without control characters. The core never imports `gui`.

**Decided:** GTK 3 with PyGObject, as in udevmon; found on the system and not installed with
boundvault; English only; one page instead of tabs.

**Later:** joining a computer (9.2), as commands first; then editors for secrets and computers.
Until then the window names the page of the manual.

## 10. Dependencies

Python 3.10+ (Ubuntu 22.04 has that), standard library only for the core,
except `tomli` on Python 3.10 (`tomllib` came in 3.11), as udevmon does;
in-memory files come from the C library, as some Python builds lack
`os.memfd_create`; a system without them is refused before anything changes;
systemd (user services). It shells out to `age` (Debian 13; Ubuntu 22.04
universe; not installed by default), `ssh-keygen`, `lsblk`,
`systemd-run`, `notify-send`, `secret-tool`. Optional: `age-plugin-tpm`,
`age-plugin-yubikey`; GTK 3 with PyGObject for the GUI.

## 11. Threat model

**What is protected:** the secrets in the bundles, and each host's decision
about whom it trusts. **Trusted:** the sealing computer, its signing key and
source folder; each host while it runs; age, OpenSSH, systemd, the kernel.

| Threat | Result |
|---|---|
| Drive lost, stolen or copied | Contents stay encrypted. Readable: names of bundles and actions, bundle sizes, recipients' public keys, the drive identity, the signer's public key |
| Forged or altered header | Refused before anything in it is used |
| Bundle altered, removed or swapped | Detected by hash and skipped; `arrived` still runs |
| Valid files copied to another stick | Refused by the binding, unless the copy also imitates the UUID and serial |
| Older complete set replayed | **A warning, not a refusal,** on a host that has seen a higher sequence number (`seen.json`): the owner may have put it back, and another computer that takes over an emptied drive starts at 1. Old secrets can be published again, but only ones the owner once sealed for that drive |
| Hostile file system content (links, huge files, odd names) | Limits and checks of 3.1 and 5.1. The kernel's file system driver has read the drive before boundvault is asked |
| Request or signature planted while joining | Refused, as long as the codes are compared with the other screen (9.2) |
| Host removed or compromised | It keeps what it could read: rotate those bundles' secrets. Other bundles are not exposed |
| Crash, kill, logout, drive pulled | Undone through the journal (6.3, 7), as soon as something runs to do it |

**Not protected against:**

- Programs running as the user on an unlocked session: they can read
  published files, use the agent, or ask for the host key.
- Two limits of a shared SSH agent, which keeps one copy of a key: a key the
  user adds after boundvault added the same one goes with the drive; and if
  the agent is replaced between boundvault's check and the removal, the new
  agent's copy goes. Nothing leaks; the key must be added again.
- An SSH key kept both here and in KeePassXC's agent integration: boundvault
  leaves alone a key that is in the agent already, and KeePassXC may remove
  one that boundvault added. Keep each key in one place.
- A consumer that keeps a copy. Withdrawal removes what boundvault
  published, not what others have read.
- A stolen signing key: every host that trusts it accepts what it signs, and
  runs the actions registered there. Where a shell or a service loads `env`, it
  can also run a program of its own: variables such as `BASH_ENV` name a file.
- Whoever can write to the source folder, or to a copy that is brought back:
  encryption does not show a change. `seal` lists the recipients that no
  earlier seal on this computer had (`new_keys`), so that an added computer is seen.
- A compromised sealing computer, which holds every secret in the clear.
- A host key file, read together with that host's disk when the disk is not
  encrypted.
- Memory reaching a disk through swap or hibernation without encryption.
  boundvault does not look. The service disables core dumps.
- Other files on the drive: the signature covers only boundvault's own.
- A future quantum computer and a copy of the drive made today (4.1).

## 12. Open questions

1. **State files:** what a newer version does with those of an older one
   (now: refuses them).

Later, not needed for the first version:

- Refusing a lower sequence number, not only warning (11), and telling the hosts
  that have not seen the higher one.
- TPM: how an identity made by another computer's TPM fails, and how
  quickly.

## 13. Test results

On Debian 13, in an X11 session, with GNOME Keyring as keyring and SSH agent:

- A transient user service (`systemd-run --user`), started within the
  session, reaches the SSH agent and the unlocked login keyring, and
  `notify-send` succeeds.
- The agent accepts a key through a pipe and removes it given only the
  public key. Removing it again fails with exit status 1.
- Logout does not end user services here. More than two minutes after a
  logout, two small helpers of the old desktop session were still running, the session
  stayed `closing`, and the same user manager and services, `gnome-keyring-daemon`
  included, carried on into the next login
  (`KillUserProcesses` is off).
- Fresh login after a reboot, password login, services wanted by
  `default.target`: a service started with
  `SSH_AUTH_SOCK=/run/user/UID/openssh_agent` and no `DISPLAY`; the desktop
  later set the user manager's to `/run/user/UID/keyring/ssh`, another
  agent. At the first sample, under a second after the start, the keyring
  was unlocked and `DISPLAY` was set in the user manager. Notifications
  were available about 7 seconds after the start.
- Shutdown: a service that got SIGTERM still reached a stand-in consumer,
  itself being stopped but made to serve 8 more seconds, which finished 3
  seconds of work. Starting a new service failed; the keyring, the desktop's
  SSH agent and notifications were already gone. A real
  consumer, ordered after `default.target`, was stopped before both, which were
  ordered before it, and did its last work by itself.
- TPM 2.0, age-plugin-tpm 1.0.1, access granted to the
  user for the test: decryption works with age 1.2.1, 1.3.0 and 1.4.0 in
  about 0.7 seconds, also in a user service without a terminal, identity
  and bundle both passed through pipes. For the plugin's default
  recipients (`age1tag1...`), age 1.4.0 writes `p256tagv2`, which the
  plugin cannot open, and age 1.2.1 needs `age-plugin-tag` to encrypt. The
  older `age1tpm1...` form worked in every combination tried: sealed by
  1.2.1, 1.3.0 or 1.4.0, opened by 1.2.1 or 1.4.0.
- Formats (OpenSSH 10.0, throwaway keys): a header with its signature at the
  end verifies with the signature in an in-memory file; altered text, an
  unknown signer, another namespace and text inserted before the block are
  all rejected, but text after the block is not. The env file quoting of
  5.1 gives identical values in bash, dash and a systemd service, with
  quotes, `$`, backquotes, backslashes and non-ASCII text.
- The public signing key can be read from an SSH signature, and
  `ssh-keygen -Y check-novalidate` accepts the intact text and rejects an
  altered one, as `join` (9.2) needs.
- Loop images: a FAT image attached with `udisksctl loop-setup` was mounted
  and could be written and unmounted by the user without root. It has a
  filesystem UUID but no serial. One open file made the unmount fail with
  "target is busy".
- Stop order (systemd 257, all units stopped in one transaction):
  with the target, stand-in programs stopped before every drive's service in 3
  of 3 runs, also for a drive that came later. With the real service, a program
  still read its file 2 seconds into its stop. With an order in both
  directions systemd deleted stop jobs. Session scopes are `After=user@UID`, so
  they end before the user manager stops anything.
- Trial with the real udevmon, a real stick and a real logout and login:
  udevmon started the service at the mount; the logout
  withdrew everything within a second, the credentials still being there for the
  `withdrawing` program; the login published again. It showed one mistake, since
  corrected and tried again the same way: at the second login the user manager still named the agent of the first
  one, gnome-keyring's, which lives on, while the desktop then started an
  `ssh-agent` of its own. The key had gone to the wrong one.
  Pulling the stick without ejecting it withdrew everything as well.
- Opening a named pipe hangs a plain reader, and a
  non-blocking open sees that it is no regular file; for one key under two
  names on two lines `find-principals` prints only the first;
  `systemd-run` fails with "was already loaded" while a unit of that name is
  still ending; removing a key that was added to an agent twice removes it.
- A service waiting on a drive's lock got it when the holder was killed, and
  before the killed service's `ExecStopPost` did.
- A disk image detached and attached again got the same mount id, but
  another disk sequence number. Killing a hook's process group also stopped
  a worker it had started.
- `serve` with a real mount (FAT image): nothing was open on the drive, the
  unmount succeeded at once and everything was withdrawn within 0.1 seconds.
- Real systemd, logind and mounts (FAT image): the launcher
  returned in 0.1 to 0.2 seconds; a second start for the same mount left one
  service; a killed service was cleaned up and published the drive again;
  unmount and `systemctl --user stop` left nothing. A keyring daemon on a
  private bus: missing, empty, unlocked and locked are told apart without a
  password prompt.

## 14. Test plan

Tests never use the real configuration, keyring entries or signing key: temporary
folders, throwaway keys, a stand-in consumer.

1. **Automated, no devices** (every change): plain folders as drives and a
   simulated `lsblk`.
   - Every refusal in 3.1, 5.1 and 9.1, including text after the signature.
   - Seal, then open, with the real age and `ssh-keygen`; `join` and
     `approve` with right and wrong codes.
   - The journal: a kill at every step, then cleanup, must leave nothing
     behind, and running cleanup twice changes nothing.
   - Hooks: order, failure, timeout; `withdrawing` before `arrived` on a
     quick re-plug.
   - Secrets never appear in logs, error messages or command lines.
2. **Loop images** (locally, no root): mount and unmount through udisks, a
   quick remount, two drives with the same destination, a sealed drive
   copied to an image with another UUID, and that boundvault never makes an
   unmount fail.
3. **Virtual machine** (QEMU with an emulated USB stick that has a serial):
   pulled while mounted; login with the stick in; logout, also with a
   leftover process; shutdown; a killed service. Debian 13 and Ubuntu 22.04.
4. **A real stick**, before each release: plug, unplug, pull out.

## 15. Files that a drive unlocks

**Purpose.** A file stays on this computer, encrypted, and is readable only while
a drive is in. The drive carries
the key that unlocks it, not the file. An example is the key file of a KeePass database.

| Word | Meaning |
|---|---|
| **locked file** | a file on this computer, encrypted with age to one unlocking key |
| **unlocking key** | an age key pair. Private half: in a bundle. Public half: on the computer that has the locked file |
| **source key** | an age key pair that protects the source folder. Its private half is encrypted with a passphrase |

### 15.1 Unlocking

**On the drive**, a new item type in a bundle:

```toml
[[item]]
type = "unlock-key"
name = "keepass"
source = "keepass.key"        # the private half, an age identity
recipient = "age1..."         # its public half; `seal` refuses one that does not belong to it
```

`source show` gives `name` and `recipient` of such an item, so that a registration for
another key is noticed without the passphrase.

It is kept in memory while the drive is processed, and never published, shown or
recorded. Two bundles of one drive may not have the same key name (`seal` refuses
it; a host that opens both refuses both, as for destinations).

**On the computer**, one file for each locked file, as for actions:
`~/.config/boundvault/locked.d/NAME.toml`

```toml
key = "keepass"               # which unlocking key opens it
recipient = "age1..."         # its public half, to encrypt with
file = "~/.config/kp-sync/database.key.age"
dest = "kp-sync/database.key" # below $XDG_RUNTIME_DIR/boundvault/
```

- So the computer alone decides which file is opened and where it appears. A
  drive can only bring a key with a name.
- After the items of the bundles, and before any `arrived` program, boundvault
  opens each locked file whose key the drive brought, and publishes it as a
  `file` item is: owner, journal, withdrawal, takeover, `kept`.
- **The drive does not bring the key:** nothing happens and nothing is reported.
  This is normal for other drives. A misspelt key name shows only in `check`.
- **Missing, damaged, or for another key:** reported with NAME. Everything
  else goes on, and `result` is `incomplete`.
- **A bundle on the drive wants the same `dest`,** or a path inside or above it:
  the locked file is not published and is reported; the bundle's item stays.
  Two registrations with overlapping `dest`: both are refused, with their names.
- A wrong registration spoils only itself.
- The encrypted file must belong to the user or root, not be writable by others,
  and have at most 1 MiB.
- **A changed locked file:** after a new one is written, `boundvault MOUNTPOINT`
  exchanges only that published file, and runs no program: who wrote it knows.
  Everything else stays as it is, so a running merge is not stopped. Without that
  call the old one stays until the next arrival. If the new one cannot be opened,
  the published one stays and the problem is reported. A changed registration (`key`,
  `dest`) is a changed configuration, with the reason `resealed`.
- A computer without `locked.d` and without such a bundle notices nothing.
- An older boundvault skips the item as unknown and reports the bundle as
  incomplete: install the new version before sealing such a bundle for a
  computer. The bundle format stays 1, so drives of today keep working.

**JSON.** `inspect`, `start --wait` and `status` (per drive) get `locked`, a list
of the locked files whose key the drive brought: `name`, `dest`, `state` (`ok` or
`unusable`) and `problem`. `inspect` opens the file to say so and publishes
nothing. A published one is in `files` of `status` and can be in `kept`, as any
other file.

**Promises for other programs,** held by tests:

- A name that is missing from `locked` in `inspect` means that the drive does not
  bring its key, provided that every bundle for this computer could be opened.
- A published file appears complete, by a move into its place. It is an ordinary
  file, not a link. It goes by unlink, and is never emptied or written in place.

### 15.2 Commands for locked files

```
boundvault locked add NAME [--replace] [--json] < TABLE    JSON with key, recipient, file, dest
boundvault locked list [--json]
boundvault locked remove NAME               forget it; the encrypted file stays
boundvault locked write NAME [FILE] [--replace] [--json]
boundvault locked check NAME [--against FILE] [--json] MOUNTPOINT
```

- **`add`** with the same table again succeeds and changes nothing, so an
  interrupted setup can be repeated. A different one under that name is refused
  (`exists`) without `--replace`.
- **`list --json`** has for each `name`, `key`, `recipient`, `file`, `path` (the
  absolute place of `dest`), `exists` and `previous` (whether the encrypted file and
  FILE.previous are there), and `problem`.
- **`write`** encrypts FILE, or standard input, to `recipient` and writes it to
  `file`. It needs no passphrase, no drive and no key.
  - Never a readable temporary file; the encrypted one is written beside its
    place, flushed, read back and then moved there.
  - If there is one already it is refused (`result` `exists`), unless
    `--replace` is given. The one before is then kept as `FILE.previous`: a program can fail between writing the new key and using it. The
    command says that it is there: if the key was changed because the old one
    leaked, FILE.previous must go too.
  - **While there is a FILE.previous, `--replace` is refused** (`exists`). Otherwise, if A is
    in use and the use of B failed, writing C would replace A, the only key that opens
    the database.
  - To take back a write, delete `file`; to be done with a change, delete
    FILE.previous. The caller may do both itself: nothing else refers to them. There
    is no command for it, as it can destroy the last way to a database.
  - FILE is never changed or deleted, and the command says that it is still there.
  - Empty input is refused: it is more likely a failed pipe than a wish.
- **`check`** does what an arrival does, without publishing: verifies the drive,
  gets the host key, takes the unlocking key and opens the encrypted file. With
  `--against FILE` (`-` for standard input) it also compares. It answers yes or
  no, never contents or where they differ (`result` `ok` or `different`).
  `write` cannot find a wrong `recipient`, `check` does: use it **before** the
  readable original is deleted. If the drive brings no key of that name, it says so
  and names those that it does bring.
  Its own results, all with exit status 1: `key-not-on-drive`, `not-registered`,
  `not-written` (no encrypted file yet), `unusable`, `different`. And `incomplete` if a
  bundle for this computer cannot be opened, as the key could be in it.
- `exists` and `different` have exit status 1.

### 15.3 The source folder encrypted

Without this, the unlocking key could be read in the source folder, on the same
disk as the locked file.

```
source.key                      the source key's private half, encrypted with a passphrase
source.pub                      its public half
bundles/cloud/bundle.toml       readable, as now
bundles/cloud/rclone.conf.age   a payload; `source = "rclone.conf"` stays as it is
```

- **Only the payloads are encrypted.** Names of computers, drives, bundles, items
  and their places stay readable, so `source show` and `source apply` work
  without the passphrase.
- **Adding or replacing a secret needs no passphrase,** as the public half is
  enough, once this computer has seen that it is the right one. Whoever can write
  to the folder, or to a copy that is brought back, could put their own there and
  read what is stored from then on. So `source-keys.json` in the state folder
  has the public half of each folder that the passphrase has opened. `put` and
  `new-key` ask for it once if there is none, and refuse another one, or a
  folder whose `source.key` has gone. Otherwise only `seal`, the migration and recovery by hand open
  anything.
- **age does it all,** without boundvault: `age -d source.key | age -d -i -
  bundles/cloud/rclone.conf.age`. Tried with age 1.0.0 and 1.2.1.
- A folder without `source.key` works as today.

**What cannot be told without the passphrase.** Whether a variable's value or an
SSH key is valid, and whether a bundle is too large. `source put` checks that when
the secret is added, if its item is there already, and `seal` before it writes.
`source show`, `source apply` and `seal --dry-run` say so with `contents_checked`
false in JSON.

**Must it be sealed again?** Each seal also records a digest of the payload files
as they are stored, and for a bundle with encrypted payloads only that: a digest of its
contents would let a thief of the disk guess a weak secret without the passphrase. The same
goes for the digest of a payload that is only readable, so a bundle that has one gets none, and
whether it changed is not known. If they and `bundle.toml` are the same, the contents are. A
change of `bundle.toml` that only touches a comment counts too. A
secret that was stored again with the same contents counts as changed: that costs
a seal, and never hides one. For the older record see the migration.

```
boundvault source encrypt [--delete-readable] [--json]
boundvault source put BUNDLE NAME [FILE] [--replace] [--json]
boundvault source new-key NAME BUNDLE [--json]
```

- **`encrypt`, the migration.** Makes the source key if there is none (asks for a
  new passphrase twice), and writes an encrypted file beside each readable
  payload. Then it opens each through `source.key`, with the passphrase as typed,
  and compares. It changes and deletes nothing that was there, can be
  interrupted, and goes on where it was. It carries the record of the last seal
  over, so that drives need not be sealed because of it.
- **`encrypt --delete-readable`** is the explicit second step. It asks for the
  passphrase, opens and compares each once more, and deletes only what is equal.
  Of a link it deletes the link and names the file that stays readable. It names files
  that had a second hard link too. It says
  that backups, snapshots and the disk's free space can still have the old
  contents: only a changed credential is surely safe.
- **Between the two,** a payload is there twice. `source show` lists the readable
  ones in `readable`. `seal` uses them if they are equal, and refuses if they
  differ (`different`), as it cannot know which is meant. Without the passphrase
  such a bundle counts as not checked.
- **An interrupted write** leaves at most `.boundvault.new` in the bundle's folder,
  which every command ignores and the next write replaces. The key gets its name
  last, after it was opened with the passphrase.
- **An encrypted folder cannot have payloads `x` and `x.age`,** and is refused.
- **`put`** stores FILE or standard input as payload NAME of a bundle. An existing
  one needs `--replace`. In a folder without `source.key` it stores it readable, and
  says so. It refuses while a readable copy is beside the encrypted one. The item in `bundle.toml` is written by hand, as now.
- **`new-key`** makes an unlocking key with `age-keygen`, whose output goes through
  a pipe into the encryption, and adds its item to the end of `bundle.toml`,
  comments kept. A bundle that is not there is made. It shows the public half
  (`recipient` in JSON). It refuses a
  source folder that is not encrypted, and a name that exists.

**The passphrase.** `age -p` reads it only from a terminal. So boundvault asks, by
the rules of today: a window if there is an askpass program, else the terminal;
with `--json` never the terminal, and 10 minutes at most. It answers age on a
private pseudo-terminal that nobody else sees. The passphrase is then in the memory
of boundvault, which it was not before: not in arguments, variables or files, and
not after the command ends. `no-passphrase` (9) if it is wrong or not given; the
message says which one was asked. It cannot be empty, have control characters or
more than 1000 bytes, which age's terminal would not take as typed.

**It must not depend on what it recovers.** With it the KeePass key file is recovered, so
a passphrase that is only in that database is lost together with it. A password manager is
all right if its database opens without this passphrase and without a drive that only this
folder can seal, and if a copy of the database and of all that opens it is elsewhere.
`encrypt` asks for a copy that needs neither this computer nor a drive.

**One passphrase or two.** Sealing needs the source key and the signing key.
boundvault asks for the source folder's first and tries the same one for the
signing key. It asks a second time only if that does not fit. The try is silent, answers no other question
(a token's PIN) and adds nothing to the SSH agent; tried with OpenSSH 8.9 and 10.0. So the owner types
**one** if both are the same. Whoever has the folder's passphrase has
every credential already; a second one would only keep them from signing. The price:
the signing key's file can be used to try passphrases too, and is quicker to try than
age's, so the passphrase must be a good one. The try is made
without the SSH agent: some agents offer a key that they then refuse to sign with, and
ssh-keygen does not go on to the file. If the passphrases differ, a signing key in the
agent works as before.

**Declined:** encrypting to the signing key itself. age can, but then a lost signing
key loses every secret, a key of a hardware token would not do, and one key would
sign and decrypt. The desktop keyring for the passphrase: it is open while the owner
is logged in, so the folder would be too.

### 15.4 What it protects

| Who has | Can read the locked file |
|---|---|
| the disk (stolen while switched off, a backup, a snapshot) | no, unless the passphrase is guessed |
| the drive | no: the bundle needs the host key, and the file is not on it |
| the disk and the drive | **yes**, the host key is on the disk |
| the disk and the passphrase | **yes**, through the source folder |
| a program running as the user, drive in | **yes**, as any published file |

The source folder of a running computer stays readable to nobody without the
passphrase, but a program running as the user can wait for it to be typed.

### 15.5 When something is lost

**The encrypted file is worth nothing without the unlocking key, and the key
nothing without the file. If both ways to the KeePass key file are lost, so is
the database.** So before the readable original is deleted there must be a copy that
needs neither this computer, nor a stick, nor the database.

| Lost | What to do |
|---|---|
| One stick | Nothing for the file. The others still open it |
| All sticks | Seal a new one from the source folder, with the passphrase |
| The computer's disk | Copies of the source folder and of the encrypted file, both safe to keep elsewhere, and the passphrase. Or the independent copy |
| The passphrase (keep a copy that needs neither this computer nor a stick) | While a stick still opens the file: a new source folder with a new unlocking key, `locked write --replace` from the published file, seal every stick. The other credentials come from their providers, or from what is published |
| The passphrase and all sticks | Only the independent copy |
| A stick **and** the disk, to a thief | Change the KeePass key file and the credentials, and delete FILE.previous |

A new unlocking key does not lock older copies of the encrypted file: whoever has one,
and the old key, can still open it.

### 15.6 Features

| Part | Features |
|---|---|
| The source folder encrypted | `source-encrypt`, `source-put` |
| Unlocking, and the key for it | `locked-files`, `source-new-key` |
| Writing and checking locked files | `locked-write`, `locked-check` |

Later, if wanted: changing the passphrase by command; a variable for a locked file.
