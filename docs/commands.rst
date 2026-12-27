Commands
========

::

   boundvault COMMAND [OPTIONS] [MOUNTPOINT]

MOUNTPOINT is the folder where the drive is mounted, such as
``/media/me/KEYS``. ``boundvault COMMAND --help`` shows a short help, and
:doc:`cli` has all of these texts. ``boundvault --version`` shows the version
alone.

.. list-table::
   :header-rows: 1
   :widths: 38 62

   * - To do this
     - Use
   * - Check or write a drive
     - ``seal``, ``source show``, ``source apply``, ``source remove``
   * - Keep the secrets of the source folder encrypted
     - ``source encrypt``, ``source put``, ``source new-key``
   * - Keep a file encrypted here until a drive is in
     - ``locked add``, ``locked list``, ``locked remove``, ``locked write``,
       ``locked check``
   * - See what a drive has
     - ``inspect``
   * - Publish it, see it, withdraw it
     - ``start``, ``serve``, ``status``, ``stop``, ``cleanup``
   * - Open or close a host key that has a passphrase
     - ``host-key encrypt``, ``unlock``, ``lock``, ``keeper``
   * - Say what programs run
     - ``action add``, ``action list``, ``action remove``
   * - Start by itself
     - ``udevmon``
   * - See and seal in a window
     - ``gui``
   * - Ask for the version and features
     - ``version``

.. _exit-statuses:

Exit statuses
-------------

``result`` is the word for the same thing in the JSON output.

.. list-table::
   :header-rows: 1
   :widths: 10 28 62

   * - Status
     - ``result``
     - Meaning
   * - 0
     - ``ok``
     - Done.
   * - 1
     - ``failed``
     - Something else went wrong; the message says what.
   * - 1
     - ``incomplete``
     - The drive is trusted, but a bundle or locked file for this computer cannot
       be used, or only in part. ``stop``: some things could not be withdrawn.
   * - 1
     - ``action-failed``
     - Everything was published, but a hook or action failed.
   * - 1
     - ``exists``
     - There is one already, and you did not say that it may be replaced.
   * - 1
     - ``different``
     - Two things that must be the same differ: a readable file of the source
       folder and its encrypted copy, two copies of the host key, or what ``locked check``
       compares.
   * - 1
     - ``not-registered``
     - ``locked``: there is no file of that name.
   * - 1
     - ``not-written``
     - ``locked check``: the encrypted file is not there yet.
   * - 1
     - ``key-not-on-drive``
     - ``locked check``: the drive does not bring the unlocking key. The message
       names those that it brings.
   * - 1
     - ``other-drive``
     - Another drive is mounted there than ``--expect`` or ``expect`` says. Nothing was done.
   * - 1
     - ``not-done``
     - ``seal`` with several drives: another one was refused, so this one was not sealed.
   * - 1
     - ``unusable``
     - ``locked``: the registration is wrong, or the encrypted file does not open
       with the drive's key.
   * - 2
     -
     - Wrong usage.
   * - 3
     - ``not-sealed``
     - The drive has nothing of boundvault.
   * - 4
     - ``not-trusted``
     - The signature, the header or the drive's identity is not right.
   * - 5
     - ``not-for-this-computer``
     - The drive is trusted, but no bundle is for this computer.
   * - 6
     - ``key-not-available``
     - The host key cannot be had now. If it has a passphrase, run ``boundvault unlock``.
   * - 7
     - ``not-listed``
     - The source folder does not have this drive.
   * - 8
     - ``cannot-seal``
     - This computer has no source folder or no signing key.
   * - 9
     - ``no-passphrase``
     - A passphrase (of the signing key or the source folder) was wrong, not
       given, or could not be asked for.
   * - 130
     - ``cancelled``
     - Interrupted with Ctrl-C. Only ``seal`` says so in JSON: nothing was changed on the drive.

JSON output
-----------

With ``--json`` a command prints one JSON value, for programs. It has names
and places, never contents. Ignore fields that you do not know: new ones may
come.

``inspect`` and ``start --wait`` print their **whole answer** for every trusted
drive, also when the exit status is not 0. That is so for these values of
``result``: ``ok``, ``incomplete``, ``action-failed``,
``not-for-this-computer`` and ``key-not-available``.

``seal`` with several mount points does so too, whatever its ``result``, and ``stop`` when it
is ``incomplete``.
With any other ``result``, and for the other commands whenever they fail, there
are only ``result`` and ``error`` (the message), and the message goes to
standard error too. ``status``, ``version``, ``action list`` and ``locked list`` have no
``result`` when they succeed; the two lists are JSON lists.

boundvault seal
---------------

::

   boundvault seal [--source DIR] [--key FILE] [--dry-run] [--expect SERIAL:UUID]
                   [--json [--progress]] MOUNTPOINT...

Encrypts what the source folder lists for this drive, signs it, writes it and
reads it back. It first shows what the drive will carry, by name.

With several mount points the drives are sealed one after another, and each passphrase is
asked for once, for all of them. All drives are checked first: if one is refused, none is
sealed, and the others get ``not-done``. If a drive fails later, the next ones are sealed all
the same. A signing key on a hardware token asks for every drive.

``--source DIR``
   The source folder. Default: ``source`` in ``[seal]`` of the configuration.

``--key FILE``
   The SSH signing key. Default: ``key`` in ``[seal]``.

``--dry-run``
   Check everything and show it, but write nothing. Needs no signing key.

``--expect SERIAL:UUID``
   Do nothing, and say ``other-drive``, if another drive is mounted there. It is compared with
   the drive that the command then holds until the end. With several mount points give it once
   for each, in their order.

``--json``
   Print JSON. The passphrase is then asked for only by the SSH agent or in a
   window (an askpass program), never in the terminal, and for at most 10
   minutes.

``--progress``
   With ``--json``: a line of JSON on standard error at each step, with ``step`` and
   ``mountpoint``. The steps are ``passphrase`` (one may be asked for now; ``mountpoint`` is
   null if it is for several drives), ``writing``, ``reading-back`` and ``done``. Other lines
   there are messages. If ``writing`` cannot be told because the reader has gone, the
   drive is not written.

Ctrl-C and SIGTERM end the command with ``cancelled`` as long as nothing was written to the
drive. A drive that is being written is finished and read back first; the next ones are not
begun.

Sealing changes only the drive. If this computer has it in use, it goes on with what
it had before, and ``seal`` says so: ``boundvault MOUNTPOINT`` then takes the new contents.

The new files are read back before the earlier seal is given up. If one is not as it was
written, or the drive is full, the new files are deleted and the earlier seal stays. boundvault
asks the kernel to read from the drive for this and not from memory, but cannot force it, and a
drive can answer from a memory of its own.

``NEW KEYS`` lists the host keys that this computer has not sealed for before; drives that you
took off the list do not count, so after a change of your only drive all are new. If one is not of
a computer that you added, stop: somebody changed the source folder, and could open the drive.

Do not pull the drive before you see ``sealed and read back``. While ``seal``
waits for the passphrase the drive cannot be unmounted.

Without ``--json``, the passphrase is asked for in a window if the desktop has
an askpass program, and otherwise in the terminal.

If the source folder is encrypted, its passphrase is asked for first, and tried
for the signing key too. You are asked a second time only if the signing key has
another one. A dry run asks for nothing, so it cannot check what is inside the
encrypted files; ``contents_checked`` is then false.

JSON:

* ``dry_run``: whether it was one.
* ``drive``: ``id``, ``serial``, ``fs_uuid`` and ``name``.
* ``bundles``: ``name``, ``hosts`` and ``items`` (texts for people).
* ``new_keys``: the host keys under ``NEW KEYS``, without this computer's own. Each
  has ``name``, the computer it is listed for, and ``recipient``.
* ``actions``: a list of names.
* ``sequence`` and ``sealed`` (the time): both null after a dry run.
* ``contents_checked``: false if the contents of encrypted files were not looked at.
* ``in_use``: true if this computer still has the drive's earlier contents in use, null if that
  cannot be told.

With several mount points there are only ``dry_run`` and ``drives``, one for each in their
order. Each has ``mountpoint``, its own ``result`` and ``error``, and the rest of the above if
its ``result`` is ``ok``. The ``result`` of the whole is ``ok`` if all are, ``cancelled``, or
that of the first drive that failed. The exit status goes with it.

boundvault source show
----------------------

::

   boundvault source show [--drive MOUNTPOINT] [--source DIR] [--key FILE] [--json]

Shows the computers, bundles and drives of the source folder, and for each
drive whether it must be sealed again and why. It asks for no passphrase and
shows no contents. On a computer that does not seal it says so, which is no
error.

``--drive MOUNTPOINT``
   Look at the drive mounted there and compare with what is on it. Without
   this option the comparison is with what this computer sealed last.

``--source DIR``, ``--key FILE``
   As for ``seal``.

``--json``
   Print JSON.

JSON:

* ``can_seal``, and ``problem`` if it is false; ``source``, the folder.
* ``hosts``: ``name``, ``bundles`` and ``self``, true for the computer on
  which you run it.
* ``bundles``: ``name``, ``hosts``, ``items`` (``type``, ``dest``, ``env``, and
  for an ``unlock-key`` ``name`` and ``recipient``) and ``problem``.
* ``drives``: ``name``, ``serial``, ``fs_uuid``; ``now`` and ``after`` (what
  the drive has, and what it would have after a seal, null if not known), each
  with ``actions`` and ``bundles`` (``name``, ``hosts`` and ``other_keys``, the
  number of keys that belong to no listed computer); ``seal_needed``, true,
  false or null if not known; ``reasons``; ``problem``.
* ``encrypted``: whether the folder is; ``contents_checked``, false if there are
  contents that only the passphrase could show, or a bundle with a problem;
  ``readable``, the files of an encrypted folder that are still readable.
* ``drive``: null, or with ``--drive`` its ``serial``, ``fs_uuid`` and
  ``name`` (null if it is not listed).

boundvault source apply
-----------------------

::

   boundvault source apply [--source DIR] [--key FILE] [--dry-run] [--json] < STEPS

Changes the drives of the source folder. STEPS is a JSON list on standard
input. All steps are made or none, and a result that ``seal`` would refuse is
refused here. No drive is written: seal it afterwards.

.. code-block:: json

   [{"do": "drive-add", "name": "daily", "mountpoint": "/media/me/KEYS"},
    {"do": "drive-set", "name": "daily",
     "add_bundles": ["cloud"], "remove_bundles": [],
     "add_actions": ["kp-sync"], "remove_actions": []}]

``drive-add`` lists the drive mounted at ``mountpoint``, an absolute path, under
``name``. With ``expect``, a ``SERIAL:UUID``, it is refused with ``other-drive`` if another
drive is mounted there.
``drive-set`` changes what a listed drive carries; leave out the lists that
you do not need.
``drive-remove`` has a ``name``: the drive is taken off the list, as when it was lost. With
``expect`` it is refused with ``other-drive`` if another drive is listed under that name.
Its number of the last seal is kept, in case it comes back. Nothing on the drive changes, and
your computers would still accept it.
What is so already is left alone.

``--source DIR``, ``--key FILE``
   As for ``seal``.

``--dry-run``
   Check and show the change, write nothing.

``--json``
   Print JSON.

JSON: ``dry_run``; ``contents_checked``, as in ``seal``; ``changes``, each with ``do``, ``name``, ``changed`` and
``text``; ``drives``, every drive that a step names and that is still listed, changed or not, as in
``source show``; ``seal_again``, the names of those that must be sealed. So
after a seal that failed, the same steps again tell whether the drive must still
be sealed.

boundvault source remove
------------------------

::

   boundvault source remove [--source DIR] [--key FILE] [--dry-run] [--json] NAME

Takes a drive off the list of the source folder: the step ``drive-remove`` of ``source apply``
for one drive. It is no error if there is none of that name.

Nothing on the drive changes: what was sealed on it stays there, and your computers still
accept it. If you have the drive, delete its folder ``boundvault``, or format it. If another
program is told of the drive by an action and has a step of its own for giving up a drive, do
that first.

``NAME``
   The drive, as ``source show`` names it. It need not be plugged in.

``--source DIR``, ``--key FILE``
   As for ``seal``.

``--dry-run``
   Check and show the change, write nothing.

``--json``
   Print JSON, as ``source apply`` does.

boundvault source encrypt
-------------------------

::

   boundvault source encrypt [--delete-readable] [--source DIR] [--json]

Encrypts the secrets of the source folder with a passphrase. It writes an
encrypted file beside each readable one, and compares the two. It deletes
nothing. If it is interrupted, call it again.

The first time it makes the folder's key and asks for a new passphrase, twice.
**Without the passphrase nobody can read the folder, you neither.** Keep a
copy that needs neither this computer nor a drive: :ref:`passphrase-place`.

``--delete-readable``
   The second step: ask for the passphrase, compare everything once more, and
   delete the readable files. If one differs, nothing is deleted. Of a link only
   the link is deleted, and the file that stays readable is named. If a file had another name
   on the disk (a hard link), that is said too: find it with ``find -samefile`` before you
   delete, as its contents stay readable there. What an
   interrupted ``source put`` left unfinished is deleted too.

``--source DIR``
   As for ``seal``.

``--json``
   Print JSON. The passphrase is then asked for only in a window.

Backups, snapshots and the free space of the disk can still have the old
contents. Only a credential that you change is surely safe.

Drives need not be sealed again because of this.

JSON: ``created``, true if the folder's key was made now; ``encrypted`` and
``deleted``, what was done; ``readable``, the readable files that are still
there; ``remaining``, the files to which deleted links pointed; ``linked``, the deleted
files that had another name on the disk.

boundvault source put
---------------------

::

   boundvault source put [--replace] [--source DIR] [--json] BUNDLE NAME [FILE]

Stores FILE, or standard input, as the secret NAME of a bundle. In an encrypted
source folder it is encrypted. In another one it is stored readable, and the
command says so.

The passphrase of an encrypted folder is asked for only the first time that this computer uses
the folder, to check that ``source.pub`` belongs to it. After that it is refused if
``source.pub`` is another one, or if ``source.key`` has gone.

``BUNDLE``
   The name of the bundle.

``NAME``
   The name of the secret: what ``source`` says in the bundle's
   ``bundle.toml``. That item you write yourself, before or after.

``FILE``
   What to store. It stays where it is. Default: standard input.

``--replace``
   Replace the secret if there is one. Otherwise that is refused, with
   ``exists``.

``--source DIR``
   As for ``seal``.

``--json``
   Print JSON.

JSON: ``stored``, the file; ``encrypted``; ``replaced``; ``used``, whether an
item of the bundle uses it already.

boundvault source new-key
-------------------------

::

   boundvault source new-key [--source DIR] [--json] NAME BUNDLE

Makes an unlocking key, puts it into a bundle and shows its public half. The
private half is encrypted at once and never readable on the disk, so the source
folder must be encrypted. The passphrase is asked for as in ``source put``. Seal the drives that are to bring it afterwards.

``NAME``
   The name of the key. Computers register their files with it.

``BUNDLE``
   The bundle that brings it. If there is none of that name it is made; then list
   it for a computer in ``hosts/`` and for the drives.

``--source DIR``
   As for ``seal``.

``--json``
   Print JSON.

JSON: ``name``; ``bundle``; ``recipient``, the public half; ``stored``, the
encrypted private half; ``created``, whether the bundle is new.

boundvault inspect
------------------

::

   boundvault inspect [--signers FILE] [--json] MOUNTPOINT

Verifies a drive and lists by name what this computer could open. It
publishes and writes nothing, so it is the way to try a drive.

``--signers FILE``
   Trust the keys in this file instead of
   ``~/.config/boundvault/allowed_signers``.

``--json``
   Print JSON.

The exit status tells whether this computer can open what is for it.

JSON: ``drive`` with ``id``, ``serial`` and ``fs_uuid``; ``signer``,
``sequence``, ``older_than`` as in ``status``, and ``sealed``; ``bundles``, each with ``name``, ``state``,
``problem``, ``items`` (texts for people) and ``files`` (where it would put
files; also empty when the bundle cannot be opened, so look at ``state``
first); ``actions``, each with ``name``, ``registered`` and ``error``.

``locked`` lists the locked files of this computer whose unlocking key the drive
brings: ``name``, ``dest``, ``state`` (``ok`` or ``unusable``) and ``problem``. If a
name is missing there, the drive does not bring its key, provided that every
bundle for this computer is ``ok``.

.. _bundle-states:

``state`` is ``ok``, ``unusable`` (``problem`` says why), ``other-computer``,
or, once published, ``partly``.

boundvault start
----------------

::

   boundvault start [--wait] [--timeout SECONDS] [--json] MOUNTPOINT
   boundvault /MOUNTPOINT

Starts the service of a drive and returns. The short form does the same and is
what udevmon runs; the path must be absolute. A drive that is not sealed is
ignored without a message.

If the drive is served already, its service looks at the drive and the
configuration again. If neither changed, everything stays as it is: no program
runs, and ``--wait`` shows the results of the earlier run. If only an encrypted
file of ``boundvault locked`` changed, that published file is exchanged and nothing
else happens. If the drive or the configuration
changed, everything is withdrawn and published anew, and the programs get the
reason ``resealed``, also when you run ``start`` by hand.

``--wait``
   Return only when everything is published and the ``arrived`` programs have
   run, and show the result. A drive that is not sealed is then an error
   (status 3).

``--timeout SECONDS``
   How long ``--wait`` waits. Default: 180. The time in which a window asks for the passphrase
   of the host key does not count.

``--expect SERIAL:UUID``
   Do nothing, and say ``other-drive``, if another drive is mounted there.

``--json``
   Print JSON. Needs ``--wait``.

JSON: ``id``, ``mountpoint``, ``signer``, ``sequence`` and ``older_than`` as in ``status``; ``bundles`` as in
``inspect``, without ``files``; ``actions``, each with ``name``,
``registered``, ``status`` (the program's exit status, null if none ran or it
did not finish) and ``error``; ``hooks``, each with ``program``, ``status`` and
``error``; ``locked`` as in ``inspect``; ``kept`` as in ``status``; ``target``, whether systemd knows
``boundvault.target``.

boundvault stop
---------------

::

   boundvault stop [--expect SERIAL:UUID] [--json] MOUNTPOINT

Stops the drive's service and withdraws what it has published, after its ``withdrawing``
programs have run with the reason ``stopped``. The drive stays mounted. It is used again after
``start``, or the next time it is mounted. If it was not in use, nothing happens. It works with
a broken configuration too. For a drive that has gone and left something behind, use
``cleanup``.

``--expect SERIAL:UUID``
   Do nothing, and say ``other-drive``, if another drive is mounted there.

``--json``
   Print JSON.

JSON: ``drives``, usually one, each with ``id`` and ``left``: null, or what could not be
withdrawn, as ``files``, ``variables`` and ``ssh_keys``. ``result`` is then ``incomplete``.

boundvault serve
----------------

::

   boundvault serve [--notify] [--drive KEY] MOUNTPOINT

Does the work itself and stays in the foreground until the drive goes. This is
what the service of ``start`` runs. By hand it is useful to watch what
happens; Ctrl-C withdraws everything.

``--notify``
   Show problems as desktop notifications too, not only on standard error.

``--drive KEY``
   Refuse any other drive. systemd uses it; KEY is an internal name.

boundvault host-key encrypt
---------------------------

::

   boundvault host-key encrypt [--delete-readable] [--json]

Gives this computer's key a new passphrase, which is asked for twice. If it has one, the old
one is asked for first. It works for a key in a file (``type = "file"``) and tries the
encrypted key before it replaces the readable one. Drives need no new seal.

The first time, the readable key stays beside it as ``host.key.readable``. Try ``boundvault
unlock``, then delete that copy with the second call. :ref:`host-key-passphrase-setup` has all
steps.

``--delete-readable``
   Ask for the passphrase, compare both keys, and delete the readable one.

``--json``
   Print JSON, and never ask on the terminal.

JSON: ``file``; without ``--delete-readable`` also ``changed`` (it had a passphrase before)
and ``readable`` (the readable copy that is still there, else empty); with it ``deleted``, a
list of paths.

boundvault unlock
-----------------

::

   boundvault unlock [--json]

Asks for the passphrase of this computer's key, in a window or on the terminal, three times
at most, and keeps the key open until you log out or run ``lock``. Drives that wait for the
key are opened then. If a drive has a window open for the same passphrase, that one is
closed. If the key is open already, or has no passphrase, it changes nothing.

You need this command only to unlock earlier, after you closed the window, or without a
desktop: the first drive that needs the key asks by itself.

``--json``
   Print JSON, and never ask on the terminal.

JSON: ``key``, ``unlocked`` or ``open`` (it has no passphrase), and ``changed``.

boundvault lock
---------------

::

   boundvault lock [--json]

Forgets the key and returns once it has gone. What is published stays until its drive goes.
The next drive that comes asks again.

``--json``
   Print JSON.

JSON: ``changed``, whether the key, or a question for it, was open.

boundvault keeper
-----------------

::

   boundvault keeper

Keeps the unlocked key, asks for its passphrase when a drive needs it, and opens bundles for
the other commands. It gives the key to no program but ``age`` (:doc:`security`). ``unlock`` and the services of the drives
start it as ``boundvault-key.service``; you need not. It ends when you log out.

boundvault status
-----------------

::

   boundvault status [--json]
   boundvault status --watch

Shows by name what is published and by which drive, who signed it and its sequence
number. ``SEALED AGAIN`` means that the drive has another seal than the one in use.
``NOTHING IS SEALED ON IT`` means that the folder ``boundvault`` was deleted, or the drive
formatted, while it was in use: what it brought stays until it is unplugged or stopped.

It also shows the drives that are in and not in use, why, and what to do. Drives without
anything of boundvault are among them if they can be unplugged. For this it reads the
headers of the drives, and nothing else on them.

``LEFT BEHIND`` means that
a service ended without withdrawing everything: run ``boundvault cleanup``. In
JSON such a drive is listed too, with ``running`` false. Its ``id`` and
``mountpoint`` are null if they are not known any more.

``--watch``
   Instead, print a line of JSON now and whenever something may have changed, until nobody
   reads it any more: ``{"changed": ["mounts", "state"]}``. Ask ``status`` or ``source show``
   then for what is new. The words are ``start`` (the first line), ``mounts``, ``state`` (what
   is published, and what was last sealed here), ``source`` (the source folder) and
   ``configuration``. Files elsewhere, to which a link in the source folder leads, count only if
   they are changed in a way that the folder shows, and udevmon's configuration does not.

``--json``
   Print JSON.

JSON:

* ``configuration``: what is wrong with ``config.toml``, empty if nothing is.
* ``key``, this computer's own key: ``none`` if ``config.toml`` names none, ``open`` if it can
  be had now, ``locked`` or ``unlocked`` if it has a passphrase, ``missing`` if there is none,
  null if the configuration cannot be used.
* ``askpass``: the program that asks for that passphrase when a drive comes, null if none was
  found.
* ``automatic``: whether udevmon has boundvault's action, null if it does not say.
* ``target``: as in ``start``.
* ``ssh_keys_problem``: why it is not known which SSH keys boundvault added, empty if it is.
* ``drives`` and ``others``: see below.

``drives`` are those in use, and those that left something behind. A drive whose host key is
missing, or that has nothing for this computer, is in use too. Each has:

* ``id`` and ``mountpoint``.
* ``name``: in the source folder, null if there is none or it does not list the drive.
* ``label``: of the file system, null if it has none or the drive has gone.
* ``running``: whether its service runs.
* ``ready``: whether everything was published and the programs ran.
* ``signer`` and ``sequence``: who signed it, and the number of the seal.
* ``older_than``: the highest number that this computer has seen on the drive, if it is higher
  than ``sequence``: somebody put an older seal back. Else null.
* ``sealed_again``: whether the drive has another seal now, null if that cannot be told.
* ``seal_gone``: whether nothing is sealed on it any more, null if that cannot be told.
  ``sealed_again`` is false then.
* ``problem``: why the host key is missing, else empty.
* ``bundles``, ``actions``, ``hooks`` and ``locked``: as in ``start``.
* ``files``, ``variables`` and ``ssh_keys`` (public halves): what it has published.
* ``kept``: what it would publish if another drive did not have it. Each has ``type``
  (``file`` or ``env``), ``name``, ``drive`` (who has it, null if that drive has gone) and
  ``differs`` (whether the contents differ, null if that cannot be told).

``others`` are the drives that are in and not in use, null if they cannot be listed. Each has:

* ``id``: null if it has none.
* ``mountpoint``, and ``name`` and ``label`` as above.
* ``state``: ``not-sealed``, ``not-trusted``, ``failed`` (such as a seal that was interrupted,
  or a drive that does not answer within 5 seconds) or ``not-started`` (it is trusted, but no
  service runs for it).
* ``problem`` and ``advice``: texts for people.
* ``signer_key``: the fingerprint of the key that a ``not-trusted`` drive names, else null.
  Nobody has verified it.

boundvault cleanup
------------------

::

   boundvault cleanup [--drive KEY]

Stops the services of all drives and withdraws everything. The
``withdrawing`` programs run first, those of several drives at the same time. The drives stay mounted; to publish one
again run ``boundvault MOUNTPOINT``. It works with a broken configuration too.
Status 1 means that something could not be withdrawn; it is tried again by the
next service or cleanup.

``--drive KEY``
   Only what an ended service of this drive left. systemd uses it.

boundvault action add
---------------------

::

   boundvault action add NAME < TABLE

Registers what the action NAME runs on this computer, or replaces it. TABLE is
JSON on standard input:

.. code-block:: json

   {"arrived": ["/usr/local/bin/my-sync", "up", "{mountpoint}"],
    "withdrawing": ["/usr/local/bin/my-sync", "down", "{reason}"],
    "timeout": 120}

``arrived`` or ``withdrawing`` may be left out, but not both. Programs need an
absolute path. ``timeout`` is in seconds for each program, 1 to 3600, and 120
if left out. For the placeholders, and what a program must accept, see :doc:`integration`.

``NAME``
   The action, as drives name it.

boundvault action list
----------------------

::

   boundvault action list [--json]

Shows the registered actions, and what is wrong with one that cannot be used.

``--json``
   Print a JSON list, each entry with ``name``, ``problem``, and
   ``arrived``, ``withdrawing`` and ``timeout`` where they are set.

boundvault action remove
------------------------

::

   boundvault action remove NAME

Forgets an action. It is no error if there is none.

``NAME``
   The action, as drives name it.

boundvault locked add
---------------------

::

   boundvault locked add [--replace] [--json] NAME < TABLE

Registers a file that stays encrypted on this computer. While a drive is in that
brings its unlocking key, the file can be read below
``$XDG_RUNTIME_DIR/boundvault/``. See :ref:`locked-files`. TABLE is JSON on
standard input:

.. code-block:: json

   {"key": "keepass",
    "recipient": "age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p",
    "file": "~/.config/kp-sync/database.key.age",
    "dest": "kp-sync/database.key"}

The same table again changes nothing and is no error. A different one is refused
with ``exists``.

``NAME``
   How this computer calls the file.

``--replace``
   Replace a different registration.

``--json``
   Print JSON.

JSON: ``name``; ``changed``, false if it was registered so already.

boundvault locked list
----------------------

::

   boundvault locked list [--json]

Shows the registered files.

``--json``
   Print a JSON list.

JSON: for each ``name``, ``key``, ``recipient``, ``dest``; ``file``, the
encrypted file, and ``exists``, whether it is there; ``previous``, whether there
is a ``FILE.previous`` beside it; ``path``, where the readable file appears, empty if
there is no runtime folder; ``problem``, empty if the registration is right.

boundvault locked remove
------------------------

::

   boundvault locked remove NAME

Forgets a registration. The encrypted file stays. It is no error if there is
none.

``NAME``
   How this computer calls the file.

boundvault locked write
-----------------------

::

   boundvault locked write [--replace] [--json] NAME [FILE]

Encrypts FILE, or standard input, as the registered file. It needs no drive and no
passphrase, and never writes the contents in readable form.

``NAME``
   How this computer calls the file.

``FILE``
   What to encrypt. It stays where it is. Default: standard input.

``--replace``
   Replace the encrypted file. The one before is kept beside it as
   ``FILE.previous``. While there is such a file, another replacement is refused with
   ``exists``: it may be the only key to something. Without this option an
   encrypted file that is there is refused with ``exists`` too.

``--json``
   Print JSON.

If a drive with the key is in, run ``boundvault MOUNTPOINT`` afterwards, for each
such drive: the published file is then exchanged.

To take back what you have just written, delete the encrypted file yourself. If the
content was changed because the old one leaked, delete ``FILE.previous`` as well.

JSON: ``name``; ``file``, the encrypted file; ``replaced``; ``previous``, where the
one before is, empty if there was none.

boundvault locked check
-----------------------

::

   boundvault locked check [--against FILE] [--json] NAME MOUNTPOINT

Says whether the encrypted file opens with this drive, as when the drive arrives.
Nothing is published, and no contents are shown. Do this with every drive
before you delete the readable original.

``NAME``
   How this computer calls the file.

``--against FILE``
   Also compare with FILE, or with standard input: ``-``. If they are not the same
   the answer is ``different``.

``--json``
   Print JSON.

If a bundle for this computer cannot be opened, the answer may be
``incomplete``: the key could be in it.

JSON: ``name``; ``compared``, whether it was compared too.

boundvault udevmon
------------------

::

   boundvault udevmon install|remove [--dry-run] [--config FILE]

``install`` has udevmon run boundvault for every drive that is mounted, and
installs ``boundvault.target``, which other services use to stop in the right
order. ``remove`` takes both away. boundvault changes udevmon's configuration
only through udevmon's own commands, in a file of its own.

``--dry-run``
   Show the change, make none.

``--config FILE``
   udevmon's configuration file, if it is not the usual one.

boundvault gui
--------------

::

   boundvault gui [--menu-entry]

Opens the window: :doc:`window`.

``--menu-entry``
   Only add it to the applications menu of the desktop
   (``$XDG_DATA_HOME/applications``, or ``~/.local/share/applications`` if that is not set).

boundvault version
------------------

::

   boundvault version [--json]

Shows the version and a list of feature names. Programs should test for a
feature, not compare versions.

``--json``
   Print JSON with ``version`` and ``features``.
