# SPDX-License-Identifier: GPL-3.0-or-later
"""The bundle archive, TOML writing and the rules, without other programs."""
import datetime
import io
import tarfile
import unittest

import helpers  # noqa: F401  (finds the package)

from boundvault import Refused, bundle, rules, tomlfile

ITEM = {"type": "file", "source": "p", "dest": "x"}


def archive(*members, tail=b""):
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w", format=tarfile.PAX_FORMAT) as tar:
        for name, data, kind in members:
            info = tarfile.TarInfo(name)
            info.type, info.size = kind, len(data)
            info.linkname = "/etc/passwd" if kind in (tarfile.SYMTYPE, tarfile.LNKTYPE) else ""
            tar.addfile(info, io.BytesIO(data))
    return out.getvalue() + tail


class Archive(unittest.TestCase):
    MANIFEST = tomlfile.dumps({"format": 1, "item": [ITEM]}).encode()

    def refused(self, data, text):
        with self.assertRaisesRegex(Refused, text):
            bundle.unpack(data)

    def test_round_trip(self):
        result = bundle.unpack(bundle.pack([ITEM], {"p": b"\0data"}))
        self.assertEqual(result.payloads, {"p": b"\0data"})
        self.assertNotIn("data", repr(result))

    def test_malformed(self):
        manifest, payload = ("manifest.toml", self.MANIFEST, tarfile.REGTYPE), \
            ("p", b"x", tarfile.REGTYPE)
        self.assertEqual(bundle.unpack(archive(manifest, payload)).payloads, {"p": b"x"})
        self.refused(b"", "malformed")
        self.refused(b"x" * 2000, "malformed")
        self.refused(archive(manifest, payload)[:1100], "malformed|missing")
        self.refused(archive(payload, manifest), "start with its manifest")
        self.refused(archive(manifest, payload, payload), "malformed")
        for kind in (tarfile.SYMTYPE, tarfile.LNKTYPE, tarfile.DIRTYPE, tarfile.FIFOTYPE,
                     tarfile.CHRTYPE, tarfile.GNUTYPE_SPARSE):
            self.refused(archive(manifest, ("p", b"", kind)), "plain files|malformed")
        for name in ("../p", "/p", "a/p", ".p", "-p", "ä", "p" * 101):
            self.refused(archive(manifest, (name, b"x", tarfile.REGTYPE)), "not valid|plain files")
        self.refused(archive(manifest), "missing")
        self.refused(archive(*[manifest] + [(f"p{i}", b"", tarfile.REGTYPE)
                                            for i in range(rules.MAX_MEMBERS + 1)]), "malformed")

    def test_manifest(self):
        for text, wanted in ((b"format = 2\nitem = []", "does not know"),
                             (b"format = 1\nitem = []", "item must be"),
                             (b"format = 1", "missing item"),
                             (b"format = 1\nitem = 3", "item must be"),
                             (b"format = 1\nnew = 1\nitem = []", "unknown 'new'"),
                             (b"\xff", "UTF-8"), (b"a = [" * 5000, "not valid TOML")):
            self.refused(archive(("manifest.toml", text, tarfile.REGTYPE)), wanted)

    def test_item_of_a_newer_version_is_kept_as_unknown(self):
        text = tomlfile.dumps({"format": 1, "item": [ITEM, {"type": "gpg", "source": "k"}]})
        result = bundle.unpack(archive(("manifest.toml", text.encode(), tarfile.REGTYPE),
                                       ("p", b"x", tarfile.REGTYPE), ("k", b"y", tarfile.REGTYPE)))
        self.assertEqual([i.known for i in result.items], [True, False])


class Toml(unittest.TestCase):
    def test_what_is_written_reads_back(self):
        data = {"n": 7, "b": True, "s": 'q"\\\n\t\x7f é €', "l": ["a", "b"],
                "d": datetime.datetime(2026, 1, 2, 3, 4, 5, tzinfo=datetime.timezone.utc),
                "t": {"x": "y"}, "many": [{"a": 1}, {"a": 2}]}
        self.assertEqual(tomlfile.loads(tomlfile.dumps(data).encode(), "x"), data)


class Rules(unittest.TestCase):
    def test_names(self):
        for good in ("a", "ssh-backup", "a1", "x" * 32):
            rules.name(good)
        for bad in ("", "-a", "a-", "A", "a_b", "a/b", "a\n", "x" * 33, "ä", None, 3):
            with self.subTest(bad), self.assertRaises(Refused):
                rules.name(bad)

    def test_destinations(self):
        for good in ("x", "a/b/c/d", "id_rsa.pub", "dir/env"):
            rules.destination(good)
        for bad in ("", "/x", "x/", "a//b", ".", "..", "a/../b", ".ssh", "env", "journal/x", None):
            with self.subTest(bad), self.assertRaises(Refused):
                rules.destination(bad)

    def test_numbers(self):
        for bad in (True, 1.0, "1", 0, 11, None):
            with self.subTest(bad), self.assertRaises(Refused):
                rules.integer(bad, 1, 10, "n")


if __name__ == "__main__":
    unittest.main()
