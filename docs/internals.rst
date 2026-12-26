Implementation reference
========================

For people who work on boundvault. None of this is a public interface.
:download:`DESIGN.md <../DESIGN.md>` is the authoritative design. Numbers in
brackets in the texts below, such as (6.2), are its sections.

How the modules work together
-----------------------------

.. code-block:: text

   source   cli -> encrypting -> source, agecrypt, signing (asks)
   seal     cli -> source -> sealing -> agecrypt, signing, header -> drive
   start    cli -> launching -> systemd-run ... serve
   serve    cli -> serving -> opening -> header, signing, agecrypt, bundle
                           -> publishing -> state, agent
                           -> watching, sessions, desktop

``rules`` has every name rule and limit, for both directions. Every other
program is run by ``child``, which gives it a time limit and stops it when the
drive goes. The one exception is ``ssh-keygen`` when it asks for a passphrase
in the terminal.

The shared lock is held only for short changes of the published state. The lock
of a drive is taken before it and held for as long as its service runs.

Sealing
-------

.. automodule:: boundvault.source
   :members:

.. automodule:: boundvault.encrypting
   :members:

.. automodule:: boundvault.sealing
   :members:

.. automodule:: boundvault.batch
   :members:

On the drive
------------

.. automodule:: boundvault.drive
   :members:

.. automodule:: boundvault.header
   :members:

.. automodule:: boundvault.bundle
   :members:

.. automodule:: boundvault.locked
   :members:

.. automodule:: boundvault.signing
   :members:

.. automodule:: boundvault.opening
   :members:

The service
-----------

.. automodule:: boundvault.launching
   :members:

.. automodule:: boundvault.units
   :members:

.. automodule:: boundvault.keeper
   :members:

.. automodule:: boundvault.hostkey
   :members:

.. automodule:: boundvault.serving
   :members:

.. automodule:: boundvault.publishing
   :members:

.. automodule:: boundvault.state
   :members:

.. automodule:: boundvault.observing
   :members:

.. automodule:: boundvault.watching
   :members:
