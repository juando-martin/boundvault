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
the **source folder** got out:

.. list-table::
   :header-rows: 1
   :widths: 60 40

   * - What happened
     - Change the credentials at the provider?
   * - A drive is lost or stolen
     - No, unless a host key got out too
   * - A host key is lost
     - No
   * - A host key leaked, or its computer was stolen
     - **Yes**, all that this computer could open
   * - A computer is given away or no longer trusted
     - **Yes**, all that it could open
   * - The signing key is lost
     - No
   * - The signing key leaked
     - No, but first remove it from ``allowed_signers`` on every computer
   * - The computer that seals is broken
     - No
   * - The computer that seals was stolen, or the source folder leaked
     - **Yes, all of them**

The file has the steps for each case, for moving the sealing to another
computer, and for the encrypted copy of the source folder.
