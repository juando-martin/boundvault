Security
========

boundvault uses ``age`` to encrypt and OpenSSH to sign. It has no cryptography
of its own. It was made for its author's own computers and nobody outside has
audited it.

What is protected
-----------------

.. list-table::
   :header-rows: 1
   :widths: 40 60

   * - What happens
     - Result
   * - A drive is lost, stolen or copied
     - The contents stay encrypted. The names of bundles and actions, their
       sizes, the public keys and the drive's identity can be read.
   * - Somebody changes the header
     - Refused before anything in it is used.
   * - Somebody changes, removes or swaps a bundle
     - Noticed, and that bundle is not used.
   * - The files are copied to another stick
     - Refused, unless that stick imitates the serial number and the UUID.
   * - Somebody has the disk, or the drive, and a file is locked with
       ``boundvault locked``
     - Neither alone opens it. Both together do, and so does the disk with the
       passphrase of the source folder.
   * - The service crashes or is killed
     - What it published is removed by the next cleanup, which systemd starts.

What is not protected
---------------------

* **An older seal of the same drive.** Somebody who puts an older set of
  boundvault's files, that you sealed yourself for that drive, back on it is
  not noticed.
* **Programs that run as you** while a drive is plugged in. They can read the
  published files and use the SSH agent.
* **Copies.** Withdrawing removes what boundvault published, not what a
  program has read or copied.
* **A stolen signing key.** Your computers accept what it signs and run the
  actions that are registered there. It cannot open your credentials. But where a shell or a
  service loads boundvault's ``env`` file, it can also run a program of its own: some variables,
  such as ``BASH_ENV``, name a file to run, and the drive chooses the names and the files.
* **The computer that seals.** It has every secret: in readable form, or, after
  ``boundvault source encrypt``, for whoever has or guesses the passphrase. A program that
  runs as you can wait until you type it.
* **Swap and hibernation without encryption.** Secrets in memory can reach
  the disk that way. The unlocked host key is kept out of the swap if the system allows it,
  but not its copies while ``age`` works, and nothing keeps it out of a hibernation image.
* **A program that runs as you, while the host key is unlocked.** It can have bundles opened,
  and read what is published. It can take the key itself too: ``age`` has it in memory while it
  opens a bundle. The small process that keeps the key makes this harder, not impossible.
* **Other files on the drive**, such as a KeePass database.
* **A future quantum computer**, together with a copy of the drive made
  today.

Rules that the program keeps
----------------------------

* boundvault runs nothing that is on a drive. A drive can only name actions that the computer
  has registered itself. What a program does with a published file or variable is up to it.
* Nothing on a drive is used before its signature has been verified. Its files
  are opened without following links, and read once with a size limit.
* Secrets go through pipes and files in memory: never into arguments, logs,
  messages or files on a disk. The source folder and a host key file, which
  you made yourself, are the exceptions; both can have a passphrase.
* Published files are private (mode 600) and in memory. If ``XDG_RUNTIME_DIR`` is on a disk,
  nothing is published.
* What is kept to tell whether a drive must be sealed again says nothing about the contents of an
  encrypted source folder.

Not tried yet
-------------

It was tried on systems based on Debian 13 and Ubuntu 22.04, with a virtual FAT stick:
shutdown, logout, suspend, pulling the stick and a power cut. Suspend was tried on real
computers too. A window for the host key's passphrase was tried on Debian 13 with X11, not yet
on Wayland or Ubuntu 22.04. Files that a drive unlocks (:ref:`locked-files`) are in daily use with a real
stick since December 2026. Not tried: one stick used by two computers at once. The format may
still change; every drive must then be sealed again.
