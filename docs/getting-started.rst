Getting started
===============

This sets up one computer that seals a drive and also opens it. To let
another computer open the drive too, continue with :doc:`more-computers`.

What you need
-------------

* Linux with Python 3.10 or later. On Python 3.10 also the ``tomli``
  package.
* ``age``, ``ssh-keygen`` from OpenSSH 8.2 or later, and ``lsblk``.
* To start by itself: systemd, and udevmon or anything else that runs
  ``boundvault MOUNTPOINT`` after a mount.
* For a host key in the desktop keyring: ``secret-tool`` (package
  ``libsecret-tools``) and ``busctl``, which is part of systemd.
* To be told of problems on the desktop: ``notify-send`` (package ``libnotify-bin``).
* An encrypted disk and encrypted swap. The source folder has your
  credentials in readable form. boundvault does not check this.

Install
-------

Install it into an environment of its own, for example with ``uv`` or ``pipx``::

   uv tool install boundvault
   boundvault version

There are two man pages, ``boundvault(1)`` for the commands and ``boundvault(5)``
for the configuration. ``pipx`` 1.3 or later puts them where ``man`` looks. After ``uv``
make two links, once::

   mkdir -p ~/.local/share/man/man1 ~/.local/share/man/man5
   pages=$(uv tool dir)/boundvault/share/man
   ln -s "$pages/man1/boundvault.1" ~/.local/share/man/man1/
   ln -s "$pages/man5/boundvault.5" ~/.local/share/man/man5/

From its source tree it is ``uv tool install /path/to/boundvault``. You can also run it
from there without installing it::

   python3 -I /path/to/boundvault/src/boundvault/__main__.py version

Do not use ``python3 -m boundvault`` for that: it looks in the current folder first, and every
sealed drive has a folder ``boundvault``

1. Make the host key
--------------------

It opens the credentials on this computer. With age 1.4 or later, use
``age-keygen -pq=false``: boundvault takes classic keys only.

.. code-block:: sh

   umask 077
   mkdir -p ~/.config/boundvault && cd ~/.config/boundvault
   age-keygen -o host.key

You can give it a passphrase later (:ref:`host-key-passphrase-setup`).

2. Make the signing key
-----------------------

It makes the drives that your computers accept. Give it a passphrase, and
use it for nothing else. Do not put it into ``~/.ssh``: some agents of the desktop
offer every key that they find there, ask for its passphrase in a window of their own,
and may then refuse to sign.

.. code-block:: sh

   ssh-keygen -t ed25519 -C boundvault -f ~/.config/boundvault/boundvault_sign

3. Write the configuration
--------------------------

``[host]`` is for opening, ``[seal]`` for sealing. Both belong in the same
file on a computer that does both:

.. code-block:: sh

   cat > ~/.config/boundvault/config.toml <<END
   [host]
   recipients = ["$(age-keygen -y ~/.config/boundvault/host.key)"]
   identity = ["file"]

   [source.file]
   type = "file"
   path = "~/.config/boundvault/host.key"

   [seal]
   source = "~/boundvault-source"
   key = "~/.config/boundvault/boundvault_sign"
   END

4. Trust your own signature
---------------------------

This computer must trust the signing key like any other computer. Here it is
called ``desktop``:

.. code-block:: sh

   echo "desktop namespaces=\"boundvault\" $(cut -d' ' -f1,2 ~/.config/boundvault/boundvault_sign.pub)" \
       >> ~/.config/boundvault/allowed_signers

5. Fill the source folder
-------------------------

One file for this computer, and one folder for a bundle called ``cloud``
that has an rclone configuration. ``kp-sync`` stands for the program that is to use it:

.. code-block:: sh

   mkdir -p ~/boundvault-source/hosts ~/boundvault-source/bundles/cloud
   chmod 700 ~/boundvault-source
   cat > ~/boundvault-source/hosts/desktop.toml <<END
   recipients = ["$(age-keygen -y ~/.config/boundvault/host.key)"]
   bundles = ["cloud"]
   END
   cp ~/.config/rclone/rclone.conf ~/boundvault-source/bundles/cloud/
   cat > ~/boundvault-source/bundles/cloud/bundle.toml <<END
   [[item]]
   type = "file"
   source = "rclone.conf"
   dest = "kp-sync/rclone.conf"
   END

Plug in the drive and look where it is mounted (``ls /media/$USER``). Then
add it to the source folder, here under the name ``daily``:

.. code-block:: sh

   STICK=/media/$USER/KEYS
   echo '[{"do": "drive-add", "name": "daily", "mountpoint": "'"$STICK"'"},
          {"do": "drive-set", "name": "daily", "add_bundles": ["cloud"]}]' |
       boundvault source apply

6. Seal the drive
-----------------

.. code-block:: sh

   boundvault seal --dry-run "$STICK"     # check everything, write nothing
   boundvault seal "$STICK"

It asks for the passphrase of the signing key and ends with
``sealed and read back: 1 bundle, sequence 1``. Do not pull the drive before
that. Afterwards unmount it before you pull it.

7. Look at it, then use it
--------------------------

.. code-block:: sh

   boundvault inspect "$STICK"            # publishes nothing
   boundvault start --wait "$STICK"       # publishes it
   boundvault status

``inspect`` should say ``trusted: signed by desktop`` and
``bundle cloud: can be opened``. After ``start`` the file is at
``$XDG_RUNTIME_DIR/boundvault/kp-sync/rclone.conf``. A program uses it only if
you tell it that path, for example::

   rclone --config "$XDG_RUNTIME_DIR/boundvault/kp-sync/rclone.conf" listremotes

Unmount the drive, and ``boundvault status`` says ``nothing is published``.

8. Start by itself
------------------

.. code-block:: sh

   boundvault udevmon install --dry-run   # show the change
   boundvault udevmon install

From now on every sealed drive is published when it is plugged in. Without
udevmon, have another program run ``boundvault MOUNTPOINT`` after each mount.

9. Make a copy of the source folder
-----------------------------------

If this computer's disk breaks, the source folder is gone, and nobody can
seal your drives as before. The section "The encrypted copy of the source
folder" in :download:`JOINING-AND-RECOVERY.md <../JOINING-AND-RECOVERY.md>`
has the commands.
