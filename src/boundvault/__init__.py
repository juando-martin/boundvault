# SPDX-License-Identifier: GPL-3.0-or-later
"""boundvault: credentials bound to a removable drive (see DESIGN.md)."""

__version__ = "0.1.0.dev0"


class Refused(Exception):
    """Something was refused or failed. The message never contains a secret."""
    status, result = 1, "failed"            # exit status, and `result` in JSON


class NotSealed(Refused):
    """The drive carries nothing of boundvault's."""
    status, result = 3, "not-sealed"


class NotTrusted(Refused):
    """A sealed drive whose signature, header or binding does not hold."""
    status, result = 4, "not-trusted"


class OtherSigner(NotTrusted):
    """Signed by a key that is not among the signers asked for."""


class NotListed(Refused):
    """The source folder has no such drive."""
    status, result = 7, "not-listed"


class OtherDrive(Refused):
    """Not the drive that the caller had in mind is mounted there."""
    result = "other-drive"


class NotDone(Refused):
    """Nothing was wrong with this one, but another one was refused first."""
    result = "not-done"


class CannotSeal(Refused):
    """This computer has no source folder or no signing key."""
    status, result = 8, "cannot-seal"


class Exists(Refused):
    """There is one already, and nobody said that it may be replaced."""
    result = "exists"


class Different(Refused):
    """Two things that must be equal are not."""
    result = "different"


class KeyNotAvailable(Refused):
    """This computer's own key cannot be had now."""
    status, result = 6, "key-not-available"


class Incomplete(Refused):
    """A bundle for this computer cannot be used, so the answer is not known."""
    result = "incomplete"


class NotRegistered(Refused):
    """There is no locked file of that name."""
    result = "not-registered"


class NotWritten(Refused):
    """The encrypted file of a registration is not there yet."""
    result = "not-written"


class KeyNotOnDrive(Refused):
    """The drive does not bring the unlocking key."""
    result = "key-not-on-drive"


class Unusable(Refused):
    """A registration is wrong, or its file does not open with the drive's key."""
    result = "unusable"


class NoPassphrase(Refused):
    """A passphrase was wrong, not given or not to be asked."""
    status, result = 9, "no-passphrase"
