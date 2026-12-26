boundvault documentation
========================

boundvault keeps credentials on a removable drive, a USB stick for example.
You sign the drive, only the computers that you choose can open it, and what
it carries is on a computer only while the drive is plugged in.

Typical contents are an rclone configuration for cloud syncs, SSH keys,
backup passwords and API tokens. They travel with the drive instead of
living on every computer.

.. warning::

   Early development. Do not rely on it for real credentials yet:
   :doc:`security` says why, and what is protected and what is not.

New to it? Read :doc:`how-it-works`, then follow :doc:`getting-started`.

.. list-table::
   :widths: 30 70

   * - :doc:`how-it-works`
     - What happens when you seal, plug in and pull out a drive.
   * - :doc:`getting-started`
     - Install it and seal a first drive on one computer.
   * - :doc:`window`
     - See, seal and set up sticks without the terminal.
   * - :doc:`more-computers`
     - Add a computer, and what to do when something is lost.
   * - :doc:`commands`
     - Every command with its options, exit statuses and JSON output.
   * - :doc:`configuration`
     - Every setting and every file that boundvault reads or writes.
   * - :doc:`troubleshooting`
     - Messages that you may see, and what to do.
   * - :doc:`integration`
     - For programs that use the credentials or call boundvault.

.. toctree::
   :maxdepth: 2
   :hidden:

   how-it-works
   getting-started
   window
   more-computers
   commands
   configuration
   troubleshooting
   security
   integration
   cli
   internals
   modules
   contributing
