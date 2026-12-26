More computers, and when something is lost
==========================================

:download:`JOINING-AND-RECOVERY.md <../JOINING-AND-RECOVERY.md>` has the exact
steps, to follow by hand. This page says what is in it and why.

Adding a computer
-----------------

The two computers exchange two **public** keys, one in each direction:

.. list-table::
   :header-rows: 1
   :widths: 34 33 33

   * - Key
     - Made on
     - Goes to
   * - Recipient, ``age1...``
     - the new computer
     - ``hosts/NAME.toml`` in the source folder of the one that seals
   * - Signing key, ``ssh-ed25519 ...``
     - the computer that seals
     - ``allowed_signers`` on the new one

Compare both on the two screens. Whoever swaps the first gets the
credentials; whoever swaps the second can make drives that the new computer
accepts. Host keys and signing keys themselves are never copied.

Then seal every drive that the new computer is to open. A drive that was
sealed before does not know it.

A computer that opens no credentials and only runs actions needs no host key
and no ``config.toml``: ``allowed_signers`` and the registered action are
enough.

When something is lost
----------------------

Sealing again changes only the drive in your hand. An older copy can still be
opened with the old keys. So the question is always whether a **host key** or
the **source folder** got out. If one of them may have, change the credentials at their
provider: all that this host key opens, or all that the source folder has. If neither did, as
when only a drive is lost, you need not.

The file begins with a table of what to do in each case. It has the steps for each case, for moving the sealing to another
computer, and for the encrypted copy of the source folder.
