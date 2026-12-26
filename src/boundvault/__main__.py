# SPDX-License-Identifier: GPL-3.0-or-later
"""`python3 -m boundvault`, and what the systemd services run by its path."""
import os
import sys

if not __package__:         # run by path with -I: find the package it is in
    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from boundvault.cli import main  # noqa: E402

sys.exit(main())
