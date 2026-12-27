For other programs
==================

A program can use boundvault in three ways: read what it publishes, be run by
it, or call its commands. There is no Python interface; the modules in
:doc:`internals` may change at any time.

Reading what is published
-------------------------

* A file is at ``$XDG_RUNTIME_DIR/boundvault/DEST``, where DEST is chosen in
  the bundle. Agree on a name whose first part is your program's, such as
  ``kp-sync/rclone.conf``.
* Variables are in ``$XDG_RUNTIME_DIR/boundvault/env``, one ``NAME="value"``
  on each line. Shells can load it, and systemd with ``EnvironmentFile=``. A
  variable replaces the user's own setting wherever the file is loaded:
  ``RCLONE_CONFIG`` would hide their whole rclone configuration. Use the
  file's path instead if your program accepts one.
* Any of this can go at any moment. Keep a private copy if your program needs
  it for its last work, and delete that copy afterwards.

Being run by boundvault
-----------------------

Register an action with ``boundvault action add NAME`` (:doc:`commands`). It
runs for the drives that name it. A ``[[hook]]`` in the user's configuration
runs for every drive (:doc:`configuration`). Programs run one after the other:
first the hooks, in the file's order, then the actions, in the order in which the
drive names them.

``arrived`` runs when a trusted drive is there and its contents are published.
It does **not** promise that a credential is there: a bundle may be damaged or
the key missing. Look for the file. ``withdrawing`` runs before the contents
are removed, and boundvault waits for it.

The arguments can have these placeholders. Each stays inside its own argument,
and no shell is involved:

.. list-table::
   :header-rows: 1
   :widths: 22 78

   * - Placeholder
     - Value
   * - ``{drive_id}``
     - ``SERIAL:FS_UUID``
   * - ``{mountpoint}``
     - Where the drive is, or was, mounted.
   * - ``{runtime}``
     - ``$XDG_RUNTIME_DIR/boundvault``
   * - ``{reason}``
     - Why it runs, see below.

.. list-table::
   :header-rows: 1
   :widths: 16 42 42

   * - Reason
     - ``arrived``
     - ``withdrawing``
   * - ``mounted``
     - The drive was plugged in.
     -
   * - ``login``
     - The user logged in, and the drive was there.
     -
   * - ``unmounted``
     -
     - The drive has gone.
   * - ``logout``
     -
     - The user logged out.
   * - ``stopped``
     -
     - ``boundvault stop``, cleanup, shutdown, or the drive is no longer accepted or no
       longer names the action.
   * - ``resealed``
     - It was sealed again, or the configuration changed, while the drive was
       published. Also when ``boundvault start`` was then run by hand.
     - The same. The drive is still there.
   * - ``recovered``
     - The service had crashed.
     - The same. The drive is still there.

What your program must accept:

* ``resealed`` and ``recovered`` are temporary: ``arrived`` normally follows at
  once. If it does not, ``withdrawing`` runs once more with the final reason,
  and the published files are gone by then. So do your last work with them at
  the temporary reason already, or keep a copy.
* ``withdrawing`` can run twice, or without its ``arrived``, after a crash. It
  must be safe to repeat.
* It is stopped when its timeout is over. If the drive goes while ``arrived``
  runs, it has 10 more seconds.
* A failure is reported and not tried again. It does not keep boundvault from
  removing the contents.
* The variables ``DISPLAY``, ``WAYLAND_DISPLAY``, ``XAUTHORITY``,
  ``DBUS_SESSION_BUS_ADDRESS`` and ``SSH_AUTH_SOCK`` are those of the desktop at
  that moment.

Published files
---------------

* A published file appears whole: it is moved into its place. It is an ordinary
  file, never a link.
* It goes by being deleted. It is never emptied or written in place. A program that
  has it open keeps what it opened.
* That is so too for a file that a drive unlocks (:ref:`locked-files`).
* Nothing in boundvault refers to a file that ``locked write`` made, or to its
  ``FILE.previous``, except the registration's ``file``. Your program may delete both
  itself, if it is sure that nothing needs them.

Stopping in the right order
---------------------------

If your program is a systemd user service and needs the credentials for its
last work at shutdown, put this in its unit::

   [Unit]
   After=boundvault.target

systemd then stops it before anything is withdrawn. ``boundvault udevmon
install`` installs the target. Never order boundvault's own services after
yours as well: systemd would break that loop by leaving out a stop.

Answering the questions for a passphrase
----------------------------------------

boundvault asks through a program, with the question as its only argument. It takes the first
of these that is set:

* for the host key, when a drive comes: ``askpass`` in ``[host]`` of ``config.toml``,
  ``SSH_ASKPASS`` of the user manager, OpenSSH's usual program;
* for everything else: ``SSH_ASKPASS``, ``askpass`` in ``[host]``, OpenSSH's usual program.

Such a program may answer from a password manager. It can rely on these three questions. Each is a regular expression for the whole question, without
line breaks:

.. code-block:: text

   boundvault: passphrase of the source folder (/.+), (to [^,]+):
   boundvault: passphrase of the signing key (/.+), (to [^,]+):
   boundvault: passphrase of the host key (/.+), (to [^,]+):

The first group is the absolute path of the folder or key, the second says what for, such
as ``to seal drive daily``. A comma in a drive's serial number becomes ``_`` there. More purposes may come.

* For a **new** passphrase the question begins with ``boundvault: new passphrase`` or
  ``boundvault: the same new passphrase``. Never answer it with a stored one.
* Any other question, such as for the PIN of a hardware key, begins with
  ``boundvault, to``. Leave it to the user.
* For the source folder and the signing key a command asks at most once, and ends if the
  answer is wrong. So the same question again comes from a new command.
* For the **host key** the same process asks up to three times, with the same words. The
  same question again **from the same process** means that the last answer was wrong: do not
  give a stored one again. After that, or if you do not answer, the next question comes from a
  new process.
* An empty answer, or an exit status other than 0, means that the user does not answer.
* In a terminal without a desktop there is no such program: boundvault or ``ssh-keygen``
  asks there.

Calling the commands
--------------------

* Use ``--json`` and the exit statuses (:doc:`commands`). The other output is
  for people and may change.
* Test for a name in ``features`` of ``boundvault version --json``, not for a
  version:

.. list-table::
   :header-rows: 1
   :widths: 26 74

   * - Feature
     - What it promises
   * - ``actions``
     - Drives can name actions.
   * - ``action-reason``
     - The placeholder ``{reason}``.
   * - ``action-command``
     - ``action add``, ``list`` and ``remove``.
   * - ``inspect-json``
     - ``inspect --json``.
   * - ``inspect-files``
     - ``files`` in its bundles.
   * - ``status-json``
     - ``status --json``.
   * - ``start-wait``
     - ``start --wait``.
   * - ``start-json``
     - ``start --wait --json``.
   * - ``kept``
     - ``kept`` in ``status`` and ``start``.
   * - ``exit-statuses``
     - The exit statuses from 3 on.
   * - ``key-retry``
     - A host key that was not available is looked for again.
   * - ``udevmon-action``
     - ``udevmon install`` and ``remove``.
   * - ``target``
     - ``boundvault.target``.
   * - ``source-show``
     - ``source show``.
   * - ``source-self``
     - ``self`` in its hosts.
   * - ``source-apply``
     - ``source apply``.
   * - ``seal-json``
     - ``seal --json``.
   * - ``source-encrypt``
     - ``source encrypt``, and a source folder with encrypted files.
   * - ``source-put``
     - ``source put``.
   * - ``source-new-key``
     - ``source new-key``.
   * - ``locked-files``
     - Items of type ``unlock-key``, ``locked add``, ``list`` and ``remove``, and
       ``locked`` in ``inspect``, ``start`` and ``status``.
   * - ``locked-write``
     - ``locked write``.
   * - ``locked-check``
     - ``locked check``.
   * - ``status-others``
     - ``others`` and ``configuration`` in ``status``, and ``sequence``,
       ``sealed_again`` and ``problem`` for each of its drives.
   * - ``seal-in-use``
     - ``in_use`` in ``seal``. Sealing changes nothing in what is published.
   * - ``seal-new-keys``
     - ``new_keys`` in ``seal``.
   * - ``older-seal``
     - ``older_than`` in ``status``, ``start`` and ``inspect``.
   * - ``source-drive-remove``
     - The step ``drive-remove`` in ``source apply``.
   * - ``expect``
     - ``--expect`` of ``seal``, ``start`` and ``stop``, and ``expect`` in ``drive-add``.
   * - ``source-remove``
     - ``source remove``, and ``expect`` in ``drive-remove``.
   * - ``seal-gone``
     - ``seal_gone`` in ``status``. Without it, ``sealed_again`` is also true for a drive on
       which nothing is sealed any more. In both cases what is published stays as it is.
   * - ``stop``
     - ``stop``.
   * - ``status-details``
     - ``key`` and ``automatic`` in ``status``, ``name`` and ``label`` of every drive, ``hooks``
       of those in use and ``signer_key`` of the others.
   * - ``seal-several``
     - ``seal`` with several mount points.
   * - ``seal-progress``
     - ``seal --json --progress``, and ``cancelled``.
   * - ``status-watch``
     - ``status --watch``.
   * - ``unlock``
     - A host key can have a passphrase: ``unlock``, the question for it, and ``key`` in
       ``status --json``.
   * - ``lock``
     - ``lock``.
   * - ``host-key-encrypt``
     - ``host-key encrypt``.
   * - ``questions``
     - The wording of the questions for a passphrase, below.

* To set up a drive: ``source show --json --drive MOUNTPOINT`` to see what is
  there, ``source apply`` to change the source folder, ``seal --json`` to write
  the drive. If the seal fails, the source folder stays changed; ``source show``
  says that the drive must be sealed, and doing both again puts it right.
