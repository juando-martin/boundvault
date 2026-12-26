# SPDX-License-Identifier: GPL-3.0-or-later
"""Access to a drive: its identity, and reading files that may be hostile."""
import contextlib
import dataclasses
import json
import os
import typing

from . import NotSealed, OtherDrive, Refused, child, files, rules, watching

#: boundvault's folder on a drive.
FOLDER = "boundvault"
#: The signed header in it.
HEADER = "header"
#: The next header while a seal writes it. Nothing reads it.
HEADER_NEW = "header.new"


@dataclasses.dataclass(frozen=True)
class Identity:
    """What ties a header to one drive. As text it is SERIAL:FS_UUID."""
    serial: str         #: the disk's serial number, empty if it reports none
    fs_uuid: str        #: the file system's UUID

    def __str__(self):
        return f"{self.serial}:{self.fs_uuid}"


class Mounted(typing.NamedTuple):
    """A mounted file system on a disk, with the texts as lsblk has them, perhaps empty."""
    place: str          #: its mount point
    serial: str         #: the disk's serial number
    fs_uuid: str        #: the file system's UUID
    removable: bool     #: whether the disk can be unplugged, as far as is known
    label: str          #: the file system's label


def mounted():
    """A Mounted for each file system on a disk that is mounted (lsblk)."""
    status, out, _ = child.run(
        ["lsblk", "--json", "--tree", "--output",
         "SERIAL,UUID,LABEL,HOTPLUG,RM,TRAN,MOUNTPOINTS"],
        timeout=10)
    try:
        # A label can have any bytes, and lsblk hands them on. One odd stick must not spoil this.
        text = out.decode("utf-8", "surrogateescape")
        devices = json.loads(text)["blockdevices"] if status == 0 else None
    except (ValueError, KeyError, TypeError):
        devices = None
    if devices is None:
        raise Refused("cannot list the mounted drives with lsblk")
    found = []

    def carries_system(device):
        return "/" in (device.get("mountpoints") or []) or \
            any(carries_system(inner) for inner in device.get("children") or [])

    def walk(device, parent, removable):
        # HOTPLUG alone is not enough: it is off if the computer does not know what kind of
        # USB port it is, and inside an encrypted partition. TRAN only the disk itself has.
        removable = removable or bool(device.get("hotplug") or device.get("rm")) or \
            device.get("tran") == "usb"
        serial = (device.get("serial") or parent or "").strip()
        found.extend(Mounted(place, serial, device.get("uuid") or "",
                             removable and not system, device.get("label") or "")
                     for place in device.get("mountpoints") or [] if place)
        for inner in device.get("children") or []:
            walk(inner, serial, removable)

    for device in devices:
        system = carries_system(device)         # the running one: that disk stays where it is
        walk(device, None, False)
    return found


def identity(mountpoint):
    """The serial and file system UUID of the drive mounted there."""
    wanted = os.path.realpath(mountpoint)
    found = {(one.serial, one.fs_uuid) for one in mounted() if one.place == wanted}
    if not found:
        raise Refused(f"no drive is mounted at {mountpoint}")
    if len(found) > 1:
        raise Refused(f"more than one drive is mounted at {mountpoint}")
    serial, uuid = found.pop()
    if not uuid:
        raise Refused("the drive's file system has no UUID")
    return Identity(rules.serial(serial), rules.fs_uuid(uuid))


def expect(found, wanted):
    """Refused with OtherDrive unless `found` is the drive `wanted`, as SERIAL:FS_UUID. None
    expects nothing."""
    if wanted is not None and str(found) != wanted:
        raise OtherDrive(f"another drive is mounted there: {found}, not {wanted}")


@contextlib.contextmanager
def held(mountpoint):
    """(a descriptor of the drive's top folder, its identity). What is done
    through the descriptor reaches this very drive, or fails if it has gone, even
    if another one is mounted at the same place by then."""
    before = watching.mount(mountpoint)
    try:
        top = os.open(mountpoint, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    except OSError as exc:
        raise Refused(f"cannot open {mountpoint}: {exc.strerror}") from None
    try:
        found = identity(mountpoint)
        if watching.mount(mountpoint) != before:
            raise Refused(f"another drive was mounted at {mountpoint} just now: try again")
        yield top, found
    finally:
        os.close(top)


def open_folder(place):
    """A descriptor of the drive's boundvault folder (not through a link).
    `place` is where the drive is mounted, or a descriptor from `held`."""
    top = place if isinstance(place, int) else None
    try:
        return os.open(FOLDER if top is not None else os.path.join(place, FOLDER),
                       os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=top)
    except FileNotFoundError:
        raise NotSealed("nothing of boundvault" + (f" at {place}" if top is None else
                                                   " on the drive")) from None
    except OSError as exc:
        raise Refused(f"cannot open the drive's {FOLDER} folder: {exc.strerror}") from None


def read(folder, name, limit):
    """Read a file of the drive's folder; links are not followed."""
    return files.read_regular(name, limit, dir_fd=folder, follow=False)


def read_header(folder):
    """The header's bytes, not verified yet. NotSealed if there is none, Refused if a seal was
    interrupted."""
    try:
        return read(folder, HEADER, rules.MAX_HEADER)
    except FileNotFoundError:
        names = os.listdir(folder)
        if any(n == HEADER_NEW or rules.BUNDLE_FILE.fullmatch(n) for n in names):
            raise Refused("sealing this drive was interrupted: seal it again") from None
        raise NotSealed("the drive has no header") from None
