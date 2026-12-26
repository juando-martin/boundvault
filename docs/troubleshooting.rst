Troubleshooting
===============

Start with these. The first two change nothing::

   boundvault status                      # what is published now, and why a drive is not used
   boundvault inspect "$STICK"            # what is wrong with a drive
   boundvault start --wait "$STICK"       # publish it, and show the result
   journalctl --user -u 'boundvault-*'    # what the services said

The drive cannot be used
------------------------

.. list-table::
   :header-rows: 1
   :widths: 45 55

   * - Message
     - What to do
   * - ``there is no trusted signers ...``
     - This computer trusts nobody yet: write ``allowed_signers``
       (:doc:`configuration`).
   * - ``signed by a key this computer does not trust``
     - The key of the computer that sealed it is not in ``allowed_signers``.
   * - ``the header was sealed for another drive``
     - The files were copied from another drive, or the drive was formatted
       again. Seal it. After formatting, first correct ``fs_uuid`` in
       ``drives/NAME.toml``.
   * - ``bundle ...: not for this computer``
     - The bundle is not in this computer's ``hosts/NAME.toml``, the drive was
       not sealed after that change, or ``recipients`` in ``config.toml`` is
       missing. It is right if this computer is not to open it.
   * - ``cannot be decrypted with this computer's key``
     - ``recipients`` in ``config.toml`` does not belong to the host key.
   * - ``this computer's key is not available``
     - The keyring is locked or does not have the key, or the key file is
       missing. The message names each place that was tried.
   * - ``sealing this drive was interrupted``
     - Seal it again.
   * - ``is open to other users: chmod ...``
     - Do what the message says. boundvault does not use such a file.

Sealing does not work
---------------------

.. list-table::
   :header-rows: 1
   :widths: 45 55

   * - Message
     - What to do
   * - ``this drive is not listed in ...``
     - Add it with ``boundvault source apply`` (:doc:`commands`).
   * - ``no host receives bundle ...``
     - No file in ``hosts/`` has this bundle: add it to one, or take it from
       the drive.
   * - ``is not a classic age key``
     - The recipient was made with a newer kind of key. Make the host key
       with ``age-keygen -pq=false``.
   * - ``the signing key needs its passphrase, but ...``
     - The rest of the message says why it was not asked for or was wrong.
   * - ``agent refused operation``
     - The desktop's SSH agent offers the signing key but does not sign with it.
       GNOME's agent does so with keys in ``~/.ssh`` that have a ``.pub`` file
       beside them. Move both files to ``~/.config/boundvault/`` and change ``key``
       in ``[seal]``. Your drives stay valid.
   * - ``cannot keep secrets in memory``
     - This system lacks ``memfd_create``. boundvault does not write secrets
       to a disk instead.

Something is published that should not be, or the reverse
---------------------------------------------------------

``LEFT BEHIND`` in ``boundvault status``
   A service ended without withdrawing everything. Run
   ``boundvault cleanup``.

A file or variable is ``not from here``
   Another drive has the same one and came first. It changes over when that
   drive goes.

A program does not find the credentials
   Publishing a file changes nothing for a program that was not told its
   path. A variable is only in ``$XDG_RUNTIME_DIR/boundvault/env``, until you
   load that file.

No window asks for the passphrase of the host key
   ``boundvault status`` says why. If no program was found, set ``askpass`` in
   ``config.toml``. ``boundvault unlock`` works without a window, on a terminal.

``no passphrase was given`` although you did not cancel
   The program that asks may have failed. boundvault does not repeat what it wrote. Run it
   by hand with any word, such as ``ssh-askpass test``, to see that.

A drive still has its old contents after a seal
   Sealing changes only the drive. ``boundvault status`` says ``SEALED AGAIN``: run
   ``boundvault MOUNTPOINT``, or plug the drive in again.

Nothing happens when a drive is plugged in
   ``boundvault status`` says why. If it says that no service runs for the drive, look
   with ``boundvault udevmon install --dry-run`` and ``udevmon check`` whether udevmon is
   set up and runs. A drive that is not sealed is ignored on purpose.

``systemd does not know boundvault.target``
   At shutdown, programs could lose their credentials before their last work.
   Run ``boundvault udevmon install``.

``SSH keys that boundvault added may still be in the agent``
   The record of those keys cannot be read. Look with ``ssh-add -l``. When
   none of them is left there, delete the file that the message names.
