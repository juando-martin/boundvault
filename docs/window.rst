The window
==========

::

   boundvault gui

It shows whether your sticks are all right and what to do next. On the computer
that seals, it also seals sticks and sets up new ones. It runs the same commands as
you do in a terminal, and everything works without it.

From the window you can also:

* stop using one stick, or all of them (in the menu);
* unlock this computer's key, if it has a passphrase;
* have boundvault start by itself (**Set it up…**), if udevmon is there and does not have it yet;
* withdraw what a stick left behind (**Clean up**);
* put a new stick in the place of a lost one: **Set up this stick** can take the lost one off
  the list;
* take any stick off the list (below).

It needs GTK 3 and PyGObject for the Python that runs boundvault: ``python3-gi`` and
``gir1.2-gtk-3.0`` on Debian, Ubuntu and Mint. In an environment of its own (``uv``,
``pipx``) boundvault does not see the system's PyGObject. Install it there, or make the
environment with access to the system's packages (``--system-site-packages``).
``boundvault gui --menu-entry`` adds the window to the applications menu.

What you see
------------

Each stick has a sign, a sentence and at most one button, the next useful step:

.. list-table::
   :header-rows: 1
   :widths: 40 60

   * - The window says
     - What it means
   * - In use
     - Everything for this computer is published and every program ran well.
   * - Must be sealed again
     - Something changed in the source folder, or in who may open it, since the last seal.
       **Seal** shows what will be written before it asks for anything.
   * - What is on the stick is not what is in use
     - It was sealed while it was in. **Read it again** looks first whether the new
       contents can be trusted.
   * - An older seal than before is on the stick
     - This computer has seen a newer one on it. It is used all the same. If you did not put
       the older one back, somebody else may have: **Seal** it again.
   * - Nothing is sealed on the stick any more
     - Its folder ``boundvault`` was deleted while it was in use. What it brought stays until
       you press **Stop using** or pull it. If you gave it up, take it off the list (below).
       Other files on it, if any, are still there, and boundvault does not protect them.
   * - Listed here, but nothing is sealed on it
     - **Seal** it, or take it off the list if you do not need it any more.
   * - Needs this computer's key
     - The host key cannot be had. The reason is below.
   * - In use, but something failed
     - A bundle, a file or a program. The reason is below, the rest under **Details**.
   * - Another stick already provides some of it
     - The first stick keeps its place. **OTHER CONTENTS** means that what you use now
       is not what this stick has.
   * - Not trusted
     - The signature or the identity is not right. Nothing on it was used.
   * - Not a boundvault stick
     - On the computer that seals, **Set up this stick** lists it and goes on to its seal.
   * - Not known
     - boundvault could not find out. It is never shown as all right then.

Sticks that are not plugged in are listed on the computer that seals. What it says of
them is what this computer sealed last: a stick that another computer sealed since can
be different.

Sealing
-------

Passphrases are asked for in a window of the desktop's askpass program, never in this
one. Wait for ``Sealed and read back``, then press **Eject** before you pull the stick. A seal
can be cancelled until it begins to write. After that it is finished, also if the window is
closed or dies.

If several sticks that are in must be sealed, **Seal these** does them one after the other
and asks for the passphrase once.

Taking a stick off the list
---------------------------

When you give up a stick or have lost it, open **Details** below it and press **Take off the
list**. It need not be plugged in. A page first shows what it carried, and nothing changes
before you press the button there. A stick that is listed to carry nothing says that you can
do this.

It changes only the list in your source folder. **The stick stays as it is, and your computers
still accept it.**

* If you have the stick, delete the folder ``boundvault`` on it, which leaves its other files,
  or format it, which deletes everything on it. The window does neither. Sealing it empty first is not needed: that would ask for your passphrase and do no
  more than deleting the folder.
* If it is lost, whoever finds it cannot open what boundvault sealed without one of your
  computers' keys. If such a key may have got out too, change the credentials:
  :doc:`more-computers`. The other files on the stick are not protected by boundvault.
* If a program is told of the stick, it may have its own step for giving one up. Do that first.
  The page names the programs.

The window lists the sticks of the source folder only if this computer can seal. Without a
signing key, ``boundvault source remove NAME`` takes one off.

What it does not do
-------------------

Adding computers, changing secrets and bundles, the trusted signers and files that a
drive unlocks: see :doc:`more-computers`, :doc:`commands` and :doc:`configuration`.
