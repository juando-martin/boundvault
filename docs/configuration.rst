Configuration and files
=======================

Everything is a text file. Unknown keys and wrong values are errors, so a
typing mistake is noticed. Paths in settings must be absolute or start with
``~/``.

.. list-table::
   :header-rows: 1
   :widths: 48 52

   * - File
     - What it is
   * - ``~/.config/boundvault/config.toml``
     - Settings of this computer (optional).
   * - ``~/.config/boundvault/allowed_signers``
     - The signing keys that this computer trusts.
   * - ``~/.config/boundvault/actions.d/NAME.toml``
     - One registered action. Written by ``boundvault action add``.
   * - ``~/.config/boundvault/locked.d/NAME.toml``
     - A file that a drive unlocks.
   * - ``~/boundvault-source/``
     - The source folder, only where drives are sealed. You choose the place.

If ``XDG_CONFIG_HOME`` is set, it is used in place of ``~/.config``, and
``XDG_STATE_HOME`` in place of ``~/.local/state``.

config.toml
-----------

Other users must not be able to write to it. A complete example:

.. code-block:: toml

   [host]
   recipients = ["age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p"]
   identity = ["keyring", "file"]
   wait = 30

   [source.keyring]
   type = "secretservice"
   attributes = { application = "boundvault", host = "{hostname}" }

   [source.file]
   type = "file"
   path = "~/.config/boundvault/host.key"

   [seal]
   source = "~/boundvault-source"
   key = "~/.config/boundvault/boundvault_sign"

   [[hook]]
   when = "arrived"
   run = ["my-program", "{drive_id}", "{mountpoint}"]
   timeout = 120
   drives = ["1111222233334444:AB12-CD34"]

``[host]``: opening drives
~~~~~~~~~~~~~~~~~~~~~~~~~~

.. list-table::
   :header-rows: 1
   :widths: 18 14 68

   * - Key
     - Default
     - Meaning
   * - ``recipients``
     - none
     - This computer's own public keys (``age1...``). They tell which
       bundles are for it, before any key is asked for.
   * - ``identity``
     - none
     - Names of the ``[source.NAME]`` tables to try for the host key, in this
       order. The first that has it is used.
   * - ``wait``
     - 30
     - Seconds, 0 to 600, to wait at login for the desktop, its keyring and
       its SSH agent.
   * - ``askpass``
     - none
     - The program that asks for passphrases in a window: a path, or a name that the services
       of systemd find too. It gets the question as its only argument and writes the answer to
       its output. For the host key the default is ``SSH_ASKPASS`` of the user manager, then
       OpenSSH's usual program. For other passphrases ``SSH_ASKPASS`` goes first.
   * - ``passphrase_wait``
     - 120
     - Seconds, 10 to 600, to wait for the passphrase of the host key, for all attempts
       together, when a drive asks. The ``arrived`` programs wait as long. It does not count
       for ``boundvault unlock``.

``[source.NAME]``: where the host key is
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

NAME is yours to choose. ``type`` decides the other keys:

``type = "file"``
   ``path`` is a file made by ``age-keygen``. It must be yours and have mode
   600.

``type = "secretservice"``
   The desktop keyring. ``attributes`` are the texts under which the key is
   stored; ``{hostname}`` becomes this computer's name. boundvault never makes
   the keyring ask for its password: while it is locked, it looks again
   later. To store a key with the attributes of the example::

      secret-tool store --label="boundvault host key" \
          application boundvault host "$(hostname)" < host.key

.. _host-key-passphrase-setup:

Giving the host key a passphrase
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

With a readable ``host.key``, a drive and a copy of this computer's disk are enough to read
what the drive has. With a strong passphrase they are not.

.. code-block:: sh

   boundvault host-key encrypt
   boundvault unlock                               # try it, best with a drive too
   boundvault host-key encrypt --delete-readable

* Let a password generator make the passphrase: whoever has a copy of the file can guess
  without limit and needs no drive.
* Keep it on paper too. Do not keep it only in a password database that needs this host key to
  open. If it is lost, no secret is lost: make a new host key and seal the drives for it.
* Old backups can still have the readable key. If one may have got out, make a new host key
  instead.
* If the passphrase leaked, make a new host key as well: a copy of the file from before the
  change still opens with the old passphrase.

The window is that of the program in ``askpass``. Services do not have the variables of your
shell, so set it if ``boundvault status`` notes that no program was found.

If that program can store passphrases, saving this one means that no window appears once the
desktop's keyring is open. The host key is then only as safe as your login password. To go
back, delete the stored passphrase in the keyring's own program, or give the key a new one.

``[seal]``: sealing drives
~~~~~~~~~~~~~~~~~~~~~~~~~~

.. list-table::
   :header-rows: 1
   :widths: 18 82

   * - Key
     - Meaning
   * - ``source``
     - The source folder. The option ``--source`` replaces it.
   * - ``key``
     - The SSH signing key, with its public half beside it in a ``.pub``
       file. The option ``--key`` replaces it. Best not in ``~/.ssh``, where
       the desktop's agent may take it over (:doc:`troubleshooting`).

``[[hook]]``: programs that run for drives
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

A hook runs for every trusted drive, whatever actions it names. There can be
several; they run in the file's order, before the actions.

.. list-table::
   :header-rows: 1
   :widths: 18 14 68

   * - Key
     - Default
     - Meaning
   * - ``when``
     - required
     - ``"arrived"`` or ``"withdrawing"``.
   * - ``run``
     - required
     - The program and its arguments, as a list. No shell is used. The
       placeholders are in :doc:`integration`.
   * - ``timeout``
     - 120
     - Seconds, 1 to 3600, before it is stopped.
   * - ``drives``
     - all
     - Only for these drives, each as ``SERIAL:FS_UUID``.

allowed_signers
---------------

One line for each trusted key, in OpenSSH's format. Other users must not be
able to write to it:

.. code-block:: text

   desktop namespaces="boundvault" ssh-ed25519 AAAAC3Nza...

The first word is a name of your choice, which ``inspect`` shows. Each key
must have exactly one name. Delete a line to stop trusting a key: what its drives have
published here is then withdrawn within some seconds.

Actions
-------

``actions.d/NAME.toml`` says what the action NAME runs on this computer.
Register it with ``boundvault action add`` (:doc:`commands`), or write it by
hand:

.. code-block:: toml

   arrived = ["/usr/local/bin/my-sync", "up", "{mountpoint}"]
   withdrawing = ["/usr/local/bin/my-sync", "down", "{reason}"]
   timeout = 120

``arrived`` or ``withdrawing`` may be left out, but not both. The program must
be an absolute path. A wrong file spoils only its own action.

.. _source-folder:

The source folder
-----------------

It has the credentials, so it must be yours alone (mode 700). They are readable
until you encrypt them with ``boundvault source encrypt``; see
:ref:`encrypted-source`. Keep the folder on an encrypted disk.

.. code-block:: text

   hosts/laptop.toml             a computer, and the bundles that it may open
   drives/daily.toml             a drive, and what it carries
   bundles/cloud/bundle.toml     what is in the bundle "cloud"
   bundles/cloud/rclone.conf     a file of that bundle

Names of computers, drives, bundles and actions have 1 to 32 small letters,
digits and hyphens, with no hyphen at either end. The names of bundles and
actions can be read by anyone who holds the drive.

**hosts/NAME.toml**

.. code-block:: toml

   recipients = ["age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p"]
   bundles = ["cloud"]

**drives/NAME.toml**, which ``boundvault source apply`` writes for you:

.. code-block:: toml

   bundles = ["cloud"]
   actions = ["kp-sync"]

   [drive]
   serial = "1111222233334444"
   fs_uuid = "AB12-CD34"

``actions`` is optional. ``bundles`` may be empty: the drive is then sealed
only so that computers recognise it.

**bundles/NAME/bundle.toml** has one ``[[item]]`` for each thing to publish:

.. code-block:: toml

   [[item]]
   type = "file"
   source = "rclone.conf"
   dest = "kp-sync/rclone.conf"

   [[item]]
   type = "file"
   source = "restic-password"
   dest = "backup/restic-password"
   env = "RESTIC_PASSWORD_FILE"

   [[item]]
   type = "env"
   name = "API_TOKEN"
   source = "token"

   [[item]]
   type = "ssh-agent"
   source = "id_backup"

.. list-table::
   :header-rows: 1
   :widths: 18 18 64

   * - Key
     - For
     - Meaning
   * - ``source``
     - all
     - A file beside ``bundle.toml``. It may be a link to a file elsewhere.
   * - ``dest``
     - ``file``
     - The path below ``$XDG_RUNTIME_DIR/boundvault/``, up to 4 levels. Let
       the first say for whom it is.
   * - ``env``
     - ``file``
     - Optional: a variable that is set to the file's full path.
   * - ``name``
     - ``env``
     - The variable. Its value is the text in ``source``, on one line.

An SSH key must have no passphrase. Every file in the folder must be used by
an item.

Limits: 16 bundles and 16 actions for each drive, 64 items and nearly 4 MiB
for each bundle.

.. _encrypted-source:

The source folder encrypted
---------------------------

.. code-block:: text

   source.key                       the folder's key, encrypted with your passphrase
   source.pub                       its public half, to add secrets with
   bundles/cloud/bundle.toml        readable, as before
   bundles/cloud/rclone.conf.age    a secret

To change to it, in three steps::

   boundvault source encrypt                     # asks for a new passphrase
   boundvault seal MOUNTPOINT                    # see that sealing works with it
   boundvault source encrypt --delete-readable

``source`` in ``bundle.toml`` stays ``"rclone.conf"``, without ``.age``. Names of
computers, drives, bundles and files stay readable. To add or change a secret use
``boundvault source put``, which needs no passphrase.

You need the passphrase to seal. If the signing key has the same one, you type it
once. Choose a good one: whoever has a copy of the folder can try passphrases.

.. _passphrase-place:

Where to keep the passphrase
~~~~~~~~~~~~~~~~~~~~~~~~~~~~

Paper in a safe place is always right. A password manager is right too, if both are
true:

* Its database opens **without** this passphrase, and without a drive that only this
  source folder can seal. Otherwise the two lock each other in: with the last such drive
  lost, neither can be opened.
* There is a copy of the database, and of everything that opens it (a key file, say),
  **somewhere else**. Otherwise the disk of this computer takes all of it along.

The same goes for everything that opens the database: a passphrase or a key that is needed
for that must not be only in the database.

If the passphrase is in the database, whoever opens the database can also open a copy of
the source folder.

Only ``age`` is needed to read a secret by hand::

   age -d source.key | age -d -i - bundles/cloud/rclone.conf.age

An older boundvault does not know the encrypted files and refuses to seal from such
a folder.

.. _locked-files:

Files that a drive unlocks
--------------------------

A file can stay on this computer, encrypted, and be readable only while a drive is
in. The drive brings the key, not the file. Whoever has only the disk or only
the drive cannot read it; whoever has both can.

Where the drives are sealed, make the key, list the new bundle for the computer
and for the drives, and seal them::

   boundvault source new-key keepass unlock

It is an item of its bundle:

.. code-block:: toml

   [[item]]
   type = "unlock-key"
   name = "keepass"
   source = "keepass.key"
   recipient = "age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p"

On the computer that has the file, ``boundvault locked add NAME`` writes
**~/.config/boundvault/locked.d/NAME.toml**:

.. code-block:: toml

   key = "keepass"
   recipient = "age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p"
   file = "~/.config/kp-sync/database.key.age"
   dest = "kp-sync/database.key"

``file`` is an age file of at most 1 MiB, for ``recipient``. It is opened when a
drive brings the key ``key``, and appears at ``dest`` before any program runs. If
it is missing, damaged or for another key, that is reported and everything else goes
on. A drive that does not bring the key is no error.

A computer with an older boundvault skips the key and says so. Install the new
version there first.

Encrypt the file and try it, with each of your drives::

   boundvault locked write database ~/database.key
   boundvault locked check database --against ~/database.key MOUNTPOINT

**The encrypted file is worth nothing without the key.** Keep a copy of the file
that opens without a drive and without this computer, before you delete the readable
one.

Files that boundvault keeps itself
----------------------------------

None of them holds a secret, except what is published. There is nothing to
edit here.

.. list-table::
   :header-rows: 1
   :widths: 48 52

   * - Path
     - What it is
   * - ``$XDG_RUNTIME_DIR/boundvault/``
     - What is published, and ``env`` with the variables. In memory: gone
       after a restart.
   * - ``.../state/shared.json``
     - Which drive published what, and how to undo it.
   * - ``.../locks/``
     - So that two services do not work on the same drive.
   * - ``~/.local/state/boundvault/keys.json``
     - The SSH keys (public halves) that boundvault added to an agent.
   * - ``~/.local/state/boundvault/sequences.json``
     - The number of the last seal of each drive.
   * - ``~/.local/state/boundvault/sealed.json``
     - What was last sealed, with digests of the files as they are stored, so that
       ``source show`` can tell which drive must be sealed again.
   * - ``~/.config/systemd/user/boundvault.target``
     - Installed by ``boundvault udevmon install``.
