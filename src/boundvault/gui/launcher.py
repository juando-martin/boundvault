# SPDX-License-Identifier: GPL-3.0-or-later
"""Starts the window. No GTK is imported before it is known to be there."""
import os
import sys

from .. import units

APP_ID = "io.github.juando_martin.Boundvault"
PACKAGES = "gir1.2-gtk-3.0 and python3-gi (Debian, Ubuntu, Mint), or gtk3 and python-gobject (Fedora, Arch)"
MANUAL = "https://boundvault.readthedocs.io/"


def problem():
    """Why the window cannot be shown here, or None."""
    try:
        import gi
        gi.require_version("Gtk", "3.0")
        from gi.repository import Gtk
    except (ImportError, ValueError):
        return f"the window needs GTK 3 and PyGObject for {sys.executable}: install {PACKAGES}"
    if not Gtk.init_check(sys.argv[:1])[0]:
        return "no graphical display: start it from your desktop"
    return None


def desktop_file():
    """The menu entry for this installation."""
    program = os.path.abspath(sys.argv[0]) if os.path.basename(sys.argv[0]) == "boundvault" else ""
    words = [program] if program else units.own_command()
    quoted = " ".join('"' + "".join("\\\\" + c if c in '"`$\\' else c for c in w).replace("%", "%%") + '"'
                      for w in words)
    return ("[Desktop Entry]\nType=Application\nName=boundvault\nGenericName=Credentials on a stick\n"
            f"Comment=See, seal and set up your sticks\nExec={quoted} gui\nIcon=drive-removable-media\n"
            "Terminal=false\nCategories=Utility;Security;\nKeywords=usb;stick;drive;credentials;seal;\n"
            "StartupNotify=true\n")


def desktop_path():
    base = os.environ.get("XDG_DATA_HOME") or os.path.expanduser("~/.local/share")
    return os.path.join(base, "applications", f"{APP_ID}.desktop")


def run():
    from .window import Application
    return Application().run([])
