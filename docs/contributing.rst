Documentation and tests
=======================

Tests
-----

::

   python3 tests/run.py              # all, in several processes
   python3 tests/run.py seal agent   # only those with one of these words

They need ``age`` and ``ssh-keygen``, use throwaway keys only, and never reach
your real desktop session, agent or drives.

Building this manual
--------------------

Only the manual needs Sphinx, in the ``docs`` extra. Put it into an environment
of its own::

   python3 -m venv /path/to/venv
   /path/to/venv/bin/python -m pip install 'sphinx>=8,<10'
   /path/to/venv/bin/python tools/docs.py build
   /path/to/venv/bin/python tools/docs.py serve --port 8000

The result is in ``docs/_build/html``, which git ignores. Any warning is an
error. The preview listens only on this computer; stop it with Ctrl-C.

Man pages
---------

``man/boundvault.1`` and ``man/boundvault.5`` are written from ``docs/commands.rst``
and ``docs/configuration.rst``. Do not edit them. After a change in one of the two,
or of the version::

   python3 tools/man.py
   man -l man/boundvault.1        # look at it

It needs only Python. It knows only the markup that these two pages use, and stops
at anything else.

What to change with the code
----------------------------

``tests/test_documentation.py`` fails if one of these is forgotten:

* a command, argument or option that is not in ``docs/commands.rst``;
* an exit status or a ``result`` word that is not there;
* a feature name or a placeholder that is not in ``docs/integration.rst``;
* a setting that is not in ``docs/configuration.rst``, or an example there that
  the program does not accept;
* a public function, class or method without a docstring, or a public constant
  or field without a ``#:`` comment;
* the man pages, after a change in the pages that they are written from;
* a warning when the manual is built (only where Sphinx is installed).

Every test that reads a command's JSON output also fails if a field of it is not in
``docs/commands.rst``. ``tests/test_recovery.py`` runs the commands of
``JOINING-AND-RECOVERY.md`` on throwaway computers.

Docstrings are short, and say what a caller cannot see from the name: what is
refused, what is written, what is secret. Code in them is in single backquotes.
A new module appears in :doc:`modules` by itself.

A change that a user or another program would notice gets a line in ``CHANGES.md``.

Releasing
---------

1. In ``src/boundvault/__init__.py`` set ``__version__`` to ``X.Y.Z``, and write the man
   pages again.
2. In ``CHANGES.md`` put ``## X.Y.Z - YYYY-MM-DD`` below ``## Unreleased``, which stays,
   empty.
3. Read the manual, the README and the docstrings of what is new against the code. The
   tests find what is missing, not what is wrong.
4. Run the tests, commit as ``Release X.Y.Z`` and tag:
   ``git tag -a vX.Y.Z -m "boundvault X.Y.Z"``.
5. Push the branch and the tag. The tag starts ``.github/workflows/release.yml``, which
   compares it with the version, tests, builds and publishes to PyPI. A version is
   never uploaded twice.
6. Set ``__version__`` to the next ``X.Y.Z.dev0``.
