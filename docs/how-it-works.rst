How it works
============

The parts
---------

**The drive** carries a ``boundvault`` folder with a signed *header* and one
encrypted file for each *bundle*. Everything else on the drive is left
alone, and boundvault does not protect it.

**A bundle** is a named set of things that belong together, such as
``cloud``. You decide which computers can open it. It holds *items* of
three types:

.. list-table::
   :header-rows: 1
   :widths: 18 82

   * - Type
     - What a computer gets
   * - ``file``
     - A file below ``$XDG_RUNTIME_DIR/boundvault/``, which is in memory
       and private to you. A variable can be set to its path.
   * - ``env``
     - A variable in the file ``$XDG_RUNTIME_DIR/boundvault/env``.
   * - ``ssh-agent``
     - An SSH key in the agent of your desktop.

**An action** is a name that a drive carries, such as ``kp-sync``. Each
computer decides which program that name runs there. A drive never carries
a program or a command.

Three things decide who can do what:

.. list-table::
   :header-rows: 1
   :widths: 22 30 48

   * - What
     - Where it is
     - What it is for
   * - Host key
     - One on each computer that opens credentials
     - Opens the bundles that are for that computer (``age``).
   * - Signing key
     - Only on the computer that seals
     - Makes a drive that your computers accept (an SSH key).
   * - Source folder
     - Only on the computer that seals
     - The credentials themselves, readable, and the lists of computers,
       drives and bundles.

One computer can have all three.

Sealing a drive
---------------

``boundvault seal MOUNTPOINT`` runs on the computer that has the source
folder:

1. It finds the drive's serial number and file system UUID, and looks for a
   drive with both in the source folder.
2. It checks everything that it is going to write. Nothing has changed yet
   if it refuses something.
3. It encrypts each bundle for the computers that may open it.
4. It writes the header: the drive's identity, a number that goes up with
   every seal, the names of the actions, and the name, size, hash and
   recipients of each bundle. Your signing key signs all of it.
5. It writes the new files beside the old ones and swaps the headers. The
   old files are deleted last. If you pull the drive before it has
   finished, the old contents normally stay usable; if not, seal it again.
6. It reads the drive back and verifies it as another computer would.

Because the identity is signed, a copy of the files on another stick is
refused.

When a drive is plugged in
--------------------------

udevmon, or any other program that notices a mount, runs
``boundvault MOUNTPOINT`` for every drive. A drive without a sealed header is
ignored without a message. For the others boundvault starts one systemd user
service for each drive, which does this:

1. It waits until you are logged in.
2. It reads the header and **verifies the signature before it uses
   anything in it**. The key must be in this computer's
   ``allowed_signers``, and the identity must be this drive's.
3. It reads the bundles that are for this computer, closes the drive and
   checks their hashes. The drive can be unmounted at any time.
4. It gets the host key and opens the bundles in memory. If the desktop
   keyring is still locked, it waits a little and then tries again every
   15 seconds. If the key has a passphrase and is locked, a window asks for it,
   once for all drives (:ref:`host-key-passphrase`).
5. It publishes the items.
6. It runs the ``arrived`` hooks of the computer and the ``arrived``
   programs of the actions that the drive names. They run even if a bundle
   could not be opened.

.. _host-key-passphrase:

A host key with a passphrase
~~~~~~~~~~~~~~~~~~~~~~~~~~~~

The first drive that needs the key makes a window ask for its passphrase. A small process
then keeps the key and opens the bundles of every drive, until you log out or run
``boundvault lock``. It writes the key to no file, and gives it to ``age`` only.

* The ``arrived`` programs wait for your answer, for two minutes in all
  (``passphrase_wait``). After that, if you close the window, or after three wrong
  passphrases they run without the credentials of the drive.
* boundvault does not ask again by itself. It asks when you plug a drive in, log in with a
  drive in, or run ``start``. ``boundvault unlock`` opens the drives that wait at once.
* ``boundvault lock`` withdraws nothing. What is published stays until its drive goes.

A bundle that is missing, damaged or cannot be opened is skipped and
reported. The others are still used.

When it goes
------------

These count as a departure:

* the drive is unmounted or pulled;
* you log out, even if the drive stays: it is published again at the next
  login;
* the service is stopped: at shutdown, by ``boundvault stop`` or ``boundvault cleanup``, or
  because the drive was sealed again.

When the computer **sleeps** with the drive plugged in, everything stays
published. After waking up, boundvault checks for about 10 seconds that it is
still the same drive. If it was pulled or exchanged, its contents are
withdrawn.

First the ``withdrawing`` programs run, while everything is still there.
Then boundvault removes the files, the variables and the SSH keys. Before
each step it notes in a journal how to undo it. So a cleanup also works
after the service crashed or was killed: systemd starts one, and any later
boundvault service finishes what is left.

A program that has made its own copy keeps it. boundvault can only take
back what it published.

At **shutdown** the order matters: programs that still need the credentials
for their last work must stop first. They do if they declare
``After=boundvault.target`` (:doc:`integration`).

Several drives
--------------

If two drives have the same file or variable, the one that came first keeps
the place and the other waits. When the first goes, the other takes over.
``boundvault status`` shows what a drive waits for. An SSH key that two
drives carry stays in the agent until both are gone.

Sealed again while it is plugged in
-----------------------------------

``boundvault MOUNTPOINT`` makes the running service look at the drive and at
the configuration again. If either changed, it withdraws everything and
publishes the new contents. If not, no program runs and everything stays, except that a file
which a drive unlocks (:ref:`locked-files`) is exchanged if its encrypted file changed.
