# SPDX-License-Identifier: GPL-3.0-or-later
"""Sphinx configuration. Importing it reads no user configuration and starts nothing."""

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "docs" / "_ext"))

from boundvault import __version__  # noqa: E402

project = "boundvault"
copyright = "2026, the boundvault authors"
release = __version__
extensions = [
    "sphinx.ext.autodoc",
    "sphinx.ext.viewcode",
    "cli_help",
    "module_reference",
]
default_role = "code"           # the docstrings write code in single backquotes
html_theme = "classic"
html_static_path = ["_static"]
html_css_files = ["layout.css"]
exclude_patterns = ["_build"]
autodoc_mock_imports = ["gi"]        # the window needs GTK, its description does not
autodoc_member_order = "bysource"
autodoc_typehints = "none"
