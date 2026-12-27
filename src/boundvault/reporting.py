# SPDX-License-Identifier: GPL-3.0-or-later
"""How a drive is doing, as fixed words and exit statuses (8.2)."""
import json

#: What `version` lists, so that programs can test for it. Names are only added.
FEATURES = ("actions", "action-reason", "action-command", "inspect-json", "status-json",
            "start-wait", "start-json", "exit-statuses", "key-retry", "udevmon-action",
            "target", "source-show", "source-apply", "seal-json",
            "inspect-files", "source-self", "kept", "source-encrypt", "source-put",
            "locked-files", "source-new-key", "locked-write", "locked-check", "questions",
            "status-others", "seal-in-use", "source-drive-remove", "expect", "stop",
            "status-details", "seal-several", "seal-progress",
            "status-watch", "source-remove", "seal-gone", "unlock", "lock", "host-key-encrypt",
            "seal-new-keys", "older-seal")
#: The exit status for each `result` word.
STATUS = {"ok": 0, "incomplete": 1, "action-failed": 1, "failed": 1, "exists": 1,
          "different": 1, "not-registered": 1, "not-written": 1, "key-not-on-drive": 1,
          "unusable": 1, "other-drive": 1, "not-done": 1, "not-sealed": 3,
          "not-trusted": 4, "not-for-this-computer": 5, "key-not-available": 6, "not-listed": 7,
          "cannot-seal": 8, "no-passphrase": 9, "cancelled": 130}


def result(bundles, actions=(), locked=()):
    """The most telling word for a verified drive."""
    mine = [b for b in bundles if b["state"] != "other-computer"]
    if any(b["problem"] == "key not available" for b in mine):
        return "key-not-available"
    if any(b["state"] != "ok" for b in [*mine, *locked]):
        return "incomplete"
    if any(a["error"] for a in actions):
        return "action-failed"
    return "not-for-this-computer" if bundles and not mine else "ok"


def plain(text):
    """Without control characters: a drive chooses the name of its mount point."""
    return "".join(c if c.isprintable() or c == "\n" else "?" for c in text)


def show(data):
    """Print the JSON answer of a command."""
    print(json.dumps(data, indent=1))
