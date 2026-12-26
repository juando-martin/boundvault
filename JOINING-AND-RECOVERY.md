# Adding a computer, and what to do when something is lost

Written for doing it by hand, step by step. Three things matter:

| | Where it is | What it does |
|---|---|---|
| **host key** `host.key` | on each computer that opens credentials, one of its own | opens the credentials on a stick |
| **signing key** `boundvault_sign` | only on the computer that seals | makes a stick that your computers accept |
| **source folder** `~/boundvault-source` | only on the computer that seals | the credentials themselves, **readable** unless you [encrypted the folder](#if-the-source-folder-is-encrypted) |

Never copy a host key or a signing key to another computer: each makes its own.

## When must credentials be changed at the provider?

Sealing again changes only the stick in your hand. Whoever copied an older stick
still has the old credentials, locked with the old keys. So if a key that opens
them gets out, only the provider (cloud, server) can make them worthless.

| What happened | Change the credentials? | Go to |
|---|---|---|
| Stick lost or stolen | No, unless a host key got out too | [1](#1-a-stick-is-lost) |
| Host key lost (disk broken, deleted) | No | [2](#2-a-host-key-is-lost-or-leaked) |
| **Host key leaked, or its computer stolen** | **Yes**, all that this computer could open | [2](#2-a-host-key-is-lost-or-leaked) |
| **A computer is given away or no longer trusted** | **Yes**, all that it could open | [3](#3-a-computer-leaves) |
| Signing key lost | No | [4](#4-the-signing-key-is-lost-or-leaked) |
| Signing key leaked | No, but be quick: remove it from every computer first | [4](#4-the-signing-key-is-lost-or-leaked) |
| Sealing computer broken | No | [5](#5-another-computer-takes-over-the-sealing) |
| **Sealing computer stolen, or its source folder or an open copy of it leaked** | **Yes, all of them** | [5](#5-another-computer-takes-over-the-sealing) |

A stolen computer counts as leaked even if its disk is encrypted, unless you are
sure that it was switched off.

To change credentials: revoke the old ones at the provider, make new ones, put them
into `~/boundvault-source/bundles/` (`boundvault source put BUNDLE NAME FILE --replace`), and [seal every stick](#seal-every-stick).

## Words used below

`STICK` is where the stick is mounted. Set it once in each terminal:

```sh
STICK=/media/$USER/KEYS          # see: ls /media/$USER
```

"S" is the computer that seals, "N" the new one. Names of computers and sticks
have small letters, digits and `-` only.

### Once, on S: let it trust itself

`inspect` works on S only if S trusts its own signing key, like every other computer. Do steps
3 and 4 of [Adding a computer](#adding-a-computer) on S itself, once, before the first seal.
Without it, `inspect` says `there is no trusted signers ...`.

### Seal every stick

On S. List the sticks, then do each one, spare ones too:

```sh
boundvault source show           # a line "drive NAME" for each stick
boundvault seal "$STICK"
boundvault inspect "$STICK"
```

You should see `sealed and read back: ...`, then `trusted: signed by ...` with S's name.
`not for this computer` is normal there, if S opens no credentials itself. Unmount the stick
before you pull it. A stick that is forgotten keeps its old contents.

## Adding a computer

**1. On N: make its host key.** Needs `age`. With age 1.4 or later use `age-keygen -pq=false`.

```sh
umask 077
mkdir -p ~/.config/boundvault && cd ~/.config/boundvault
age-keygen -o host.key
cat > config.toml <<END
[host]
recipients = ["$(age-keygen -y host.key)"]
identity = ["file"]

[source.file]
type = "file"
path = "~/.config/boundvault/host.key"
END
age-keygen -y host.key
```

You should see a line `age1...`. It is public: send it to S by any way.
(If N only runs actions and opens no credentials, skip steps 1 and 2; step 5 then says
`no bundles` or `not for this computer`, which is right.)

**2. On S: allow N to open a bundle.** Compare the `age1...` line on both screens first:
whoever swaps it gets the credentials. Here N is called `laptop` and may open `cloud`:

```sh
cat > ~/boundvault-source/hosts/laptop.toml <<END
recipients = ["age1..."]
bundles = ["cloud"]
END
boundvault source show
```

You should see `host laptop: cloud`. Then [seal every stick](#seal-every-stick) that N is to use.

**3. On S: show the public signing key** and its fingerprint:

```sh
cat ~/.config/boundvault/boundvault_sign.pub
ssh-keygen -lf ~/.config/boundvault/boundvault_sign.pub
```

**4. On N: trust it.** One line: a name for S, then the first two words of what S showed:

```sh
echo 'desktop namespaces="boundvault" ssh-ed25519 AAAA...' >> ~/.config/boundvault/allowed_signers
ssh-keygen -lf <(cut -d' ' -f3- ~/.config/boundvault/allowed_signers)
```

The last `SHA256:...` must be the same as on S (one line for each key that N trusts).
If not, delete the line that you added.

**5. On N: try the stick.**

```sh
boundvault inspect "$STICK"
```

You should see `trusted: signed by desktop` and `bundle cloud: can be opened`.
If instead:

- `signed by a key this computer does not trust`: step 4;
- `not for this computer`: step 2, or the stick was not sealed after it;
- `cannot be decrypted with this computer's key`: `recipients` in `config.toml` does not belong to `host.key`.

**6. On N: start by itself.** `boundvault udevmon install`, then what the programs that
use the stick need.

## 1. A stick is lost

The finder cannot open it without one of your host keys. They can read the names on it.
Other files on it (a KeePass database) are not protected by boundvault.

1. On S: see what the lost one carried, and note its `bundles` and `actions`. Then delete it:

   ```sh
   cat ~/boundvault-source/drives/NAME.toml
   rm ~/boundvault-source/drives/NAME.toml
   ```

2. Set up another stick with the same. Here the lost one had `bundles = ["cloud"]` and
   `actions = ["kp-sync"]`; without the actions, no program is told when the stick arrives.
   On S, with the new one plugged in:

   ```sh
   echo '[{"do": "drive-add", "name": "daily2", "mountpoint": "'"$STICK"'"},
          {"do": "drive-set", "name": "daily2", "add_bundles": ["cloud"],
           "add_actions": ["kp-sync"]}]' | boundvault source apply
   boundvault seal "$STICK"
   ```

   You should see `add bundle cloud, add action kp-sync`, then `sealed and read back: ...`.
   
3. If the old stick turns up: your computers still accept it, with its old contents. Seal it
   again, or delete its `boundvault` folder.

## 2. A host key is lost or leaked

On the computer that had it, still in your hands:

1. Move the old key away, if it is there: `mv ~/.config/boundvault/host.key ~/old-host.key`
2. Do step 1 of [Adding a computer](#adding-a-computer). It writes `config.toml` anew:
   if yours has more in it, as on S, leave out that part and change only `recipients` by hand.
3. On S: put the new `age1...` line in place of the old one in `~/boundvault-source/hosts/NAME.toml`.
4. **Leaked: now change the credentials** that this computer could open. After step 3, not before.
5. On S: [seal every stick](#seal-every-stick).
6. On this computer: `boundvault inspect "$STICK"` says `can be opened`. Delete `~/old-host.key`.

If the computer itself is gone, do [3](#3-a-computer-leaves) instead.

## 3. A computer leaves

1. On S: `rm ~/boundvault-source/hosts/NAME.toml`
   (`no host receives bundle ...` later means that only this computer used it: take the bundle
   out of the files in `drives/` too.)
2. **Change the credentials** that it could open.
3. On S: [seal every stick](#seal-every-stick).
4. On the computer that leaves, if you have it: `boundvault cleanup`, `boundvault udevmon remove`,
   then `rm -r ~/.config/boundvault ~/.local/state/boundvault`. If it also seals, do
   [5](#5-another-computer-takes-over-the-sealing) first.

## 4. The signing key is lost or leaked

Whoever has it can make a stick that your computers accept: it can give them wrong files and
start the registered actions, but cannot read your credentials.

1. **Leaked: first**, on every computer, delete its line from `~/.config/boundvault/allowed_signers`.
   Your sticks stop working until they are sealed again. One that is in at that moment is
   withdrawn within some seconds: `boundvault status` must no longer show it as signed by that key.
   (Lost: leave the line for now.)
2. On S: a new key, with a passphrase of its own or that of the source folder:

   ```sh
   mv ~/.config/boundvault/boundvault_sign ~/.config/boundvault/boundvault_sign.old          # if it is there
   ssh-keygen -t ed25519 -C boundvault -f ~/.config/boundvault/boundvault_sign
   ```

3. On every computer, S too: steps 3 and 4 of [Adding a computer](#adding-a-computer), with a new
   name, for example `desktop2`.
4. On S: [seal every stick](#seal-every-stick). `inspect` must say `signed by desktop2`.
5. Lost: now delete the old line on every computer. A stick that was forgotten is refused from
   now on, until it is sealed. Delete `~/.config/boundvault/boundvault_sign.old`.

## 5. Another computer takes over the sealing

Also when the old one is gone. "T" is the one that takes over. From now on change and seal
nothing on the old one.

1. On T: bring over the source folder, from [the encrypted copy](#the-encrypted-copy-of-the-source-folder).
2. On T: a signing key of its own, and where both are:

   ```sh
   ssh-keygen -t ed25519 -C boundvault -f ~/.config/boundvault/boundvault_sign
   cat >> ~/.config/boundvault/config.toml <<END

   [seal]
   source = "~/boundvault-source"
   key = "~/.config/boundvault/boundvault_sign"
   END
   boundvault source show
   ```

   You should see your computers, bundles and sticks. If `config.toml` had a `[seal]` part
   already, change that one instead.
3. On every computer, T too: steps 3 and 4 of [Adding a computer](#adding-a-computer), with T's key and
   name. Leave the old line, unless the old computer was stolen: then delete it now.
   If T did not trust the old computer yet, give it that line too (not if it was stolen): each seal
   of a stick has a number, which then goes on instead of starting again at 1.
4. **Old computer stolen: change all credentials**, and do step 1 of [3](#3-a-computer-leaves) for it.
5. On T: [seal every stick](#seal-every-stick). `inspect` must say `signed by` and T's name.
6. On every computer: delete the old line from `allowed_signers`, then try each stick once more.
7. On the old computer, if you have it: delete `~/boundvault-source`, `~/.config/boundvault/boundvault_sign` and the
   `[seal]` part of its `config.toml`. It can still open the sticks like any other computer;
   if it must not, do [3](#3-a-computer-leaves).

## The encrypted copy of the source folder

Without a copy, a broken disk on S means getting every credential anew from its provider.
Make one now and **after every change** in the folder:

```sh
cd ~ && tar -czh boundvault-source | age -p > ~/boundvault-source.tar.gz.age
```

It asks for a passphrase twice. Type one: if you only press Enter, age makes one up and shows
it once. (`-h` puts the files into the copy that the folder only links to.)
Keep the file on another disk or in a cloud. Keep the passphrase where you can reach it **without**
this computer, the stick and that cloud, for example on paper. For a password manager the same
conditions hold as [below](#if-the-source-folder-is-encrypted). The signing key is not in it:
a new one is made instead.

Try it. This only lists the names, and is the proof that file and passphrase are good:

```sh
age -d ~/boundvault-source.tar.gz.age | tar -tz
```

To bring it back, put the file into the home folder of a computer that has no
`~/boundvault-source`, then:

```sh
umask 077
cd ~ && age -d ~/boundvault-source.tar.gz.age | tar -xz && chmod 700 boundvault-source
```

## If the source folder is encrypted

After `boundvault source encrypt` there is a `source.key` in the folder, and the secrets in it
can be read only with its passphrase.

- **Keep a copy of the passphrase that needs neither this computer nor a stick,** for example on
  paper. A password manager will do if its database opens without this passphrase and without a
  stick that only this folder can seal, and if there is a copy of the database, and of all that
  opens it, somewhere else. If not, both are lost together.
- The copy of the folder is still needed: `source.key` is in it, and without that file the
  passphrase opens nothing. It works as above, and so does moving to another computer.
- **Passphrase lost:** nobody can read the secrets in the folder, or seal from it. The sticks go on
  working. Get the credentials anew from their providers, or, for files, copy them from
  `$XDG_RUNTIME_DIR/boundvault/` while a stick is in. Then move `source.key`, `source.pub` and the
  `.age` files of `bundles/` to another place, put the readable secrets in, and do
  `boundvault source encrypt` again.
- **Passphrase leaked, or computer stolen:** as before, change all credentials. A thief can also try
  passphrases on the folder for as long as they like.
- **By hand, without boundvault,** in the folder:

  ```sh
  age -d source.key | age -d -i - bundles/cloud/rclone.conf.age
  ```

## If a drive unlocks a file (`boundvault locked`)

The encrypted file is on the computer, its key on the sticks and in the source folder.
**Keep a copy of the file itself that needs none of them,** and try it, before you delete the
readable original. For a KeePass key file it must not be inside that KeePass database.

| Lost | What to do |
|---|---|
| One stick | Nothing for the file: the others still open it |
| All sticks | [Seal a new one](#1-a-stick-is-lost), with the passphrase of the source folder |
| The computer's disk | Bring back the source folder and the encrypted file from their copies, or use the independent copy |
| The passphrase, but a stick still works | Plug it in and copy the readable file from `$XDG_RUNTIME_DIR/boundvault/` to a safe place first. Then as in "Passphrase lost" above, with a new key (`source new-key`), `locked add --replace`, `locked write --replace`, and seal every stick |
| The passphrase and all sticks | Only the independent copy is left |
| **A stick and the computer, stolen** | Change what the file opens: a new KeePass key file. Delete `FILE.previous` afterwards |

After any change: `boundvault locked check NAME --against FILE "$STICK"` with every stick.
