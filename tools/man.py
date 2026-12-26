#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Write the man pages in man/ from docs/commands.rst and docs/configuration.rst.

It knows only the markup that these two pages use, and stops at anything else. Needs
nothing but Python. The pages are in git, so that installing them needs no tool.
"""

import re
import sys
import textwrap
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DOCS = ROOT / "docs"
#: The pages of the manual that are man pages, and their sections.
SECTIONS = {"commands": 1, "configuration": 5}
UNDERLINE = re.compile(r"([=~-])\1+$")

SEE_ALSO = """.SH SEE ALSO
.BR boundvault ({other}),
.BR age (1),
.BR ssh\\-keygen (1),
.BR udevmon (1)
.PP
The rest of the manual, with a first start, security, troubleshooting and what other
programs need, is in the folder
.I docs
of the source.
"""


def escape(text, code=False):
    """Text for roff. In code a hyphen stays one that can be copied and searched."""
    for old, new in (("\\", "\\e"), ("'", "\\(aq"), ("`", "\\(ga"), ("^", "\\(ha"),
                     ("~", "\\(ti")):
        text = text.replace(old, new)
    return text.replace("-", "\\-") if code else text


def title(page):
    """The title of a page of the manual."""
    return (DOCS / f"{page}.rst").read_text().splitlines()[0]


def reference(kind, target, here):
    """What a reader of the man page ``here`` sees in place of a link."""
    if kind == "doc":
        if target in SECTIONS:
            return f"\\fBboundvault\\fR({SECTIONS[target]})"
        return f'the page "{escape(title(target))}" of the manual'
    for page, section in SECTIONS.items():
        found = re.search(rf"^\.\. _{re.escape(target)}:\n\n(.+)\n[=~-]+$",
                          (DOCS / f"{page}.rst").read_text(), re.M)
        if found:
            place = "" if page == here else f" in \\fBboundvault\\fR({section})"
            return f'"{escape(found[1])}"{place}'
    raise ValueError(f"no such label: {target}")


def inline(text, here):
    """One paragraph, with bold for code and for strong text."""
    out = []
    for part in re.split(r"(``.+?``|\*\*.+?\*\*|:[a-z]+:`[^`]+`)", " ".join(text.split())):
        if part.startswith("``"):
            out.append(f"\\fB{escape(part[2:-2], True)}\\fR")
        elif part.startswith("**") and len(part) > 2:
            out.append(f"\\fB{escape(part[2:-2], True)}\\fR")
        elif link := re.fullmatch(r":(doc|ref):`([^`<]+)`", part):
            out.append(reference(link[1], link[2], here))
        elif "`" in part or "**" in part:
            raise ValueError(f"unknown markup: {part}")
        else:
            out.append(escape(part))
    line = "".join(out)
    return f"\\&{line}" if line.startswith(".") else line


def literal(lines):
    """An example, line by line."""
    body = [escape(line, True) for line in textwrap.dedent("\n".join(lines)).strip("\n").split("\n")]
    body = [f"\\&{line}" if line.startswith(".") else line for line in body]
    return [".PP", ".RS 4", ".nf", *body, ".fi", ".RE"]


def table(lines, here):
    """A list-table as a list: the first cell is the term, the last one explains it."""
    rows = []
    for line in textwrap.dedent("\n".join(lines)).split("\n"):
        if line.startswith("* -"):
            rows.append([line[3:]])
        elif line.startswith("  -"):
            rows[-1].append(line[3:])
        elif line.strip() and not line.startswith(":"):
            rows[-1][-1] += " " + line.strip()
    head, *rows = [[cell.strip() for cell in row] for row in rows]
    out = []
    for first, *middle, last in rows:
        notes = [cell if cell == "required" else f"{name.lower()}: {cell}"
                 for name, cell in zip(head[1:], middle) if cell]
        term = inline(first, here) + "".join(f" ({inline(note, here)})" for note in notes)
        out += [".TP", term, inline(last, here)]
    return out


def indented(lines, start):
    """The indented or empty lines from ``start`` on, and where they end."""
    end = start
    while end < len(lines) and (not lines[end].strip() or lines[end].startswith(" ")):
        end += 1
    return lines[start:end], end


def item(term, lines, here):
    """An entry of a list: its first paragraph beside the term, the rest below it."""
    first, _, rest = textwrap.dedent("\n".join(lines)).strip("\n").partition("\n\n")
    after = first.endswith("::")
    out = [*term, inline(first[:-1] if after else first, here)]
    if rest.strip():
        more = rest.split("\n")
        out += [".RS", *(blocks(["::", "", *more] if after else more, here)), ".RE"]
    return out


def blocks(lines, here, headings=(".SH", ".SS")):
    """The roff lines for a piece of a page."""
    out, at = [], 0
    while at < len(lines):
        line = lines[at]
        following = lines[at + 1] if at + 1 < len(lines) else ""
        if not line.strip() or re.fullmatch(r"\.\. _[a-z-]+:", line):
            at += 1
        elif UNDERLINE.match(following) and len(following) >= len(line):
            macro = headings["=-~".index(following[0]) - 1]
            text = line.replace("``", "")
            if macro == ".SH" and not re.search("[._]", text):
                text = text.upper()
            out.append(f"{macro} {escape(text, True)}")
            at += 2
        elif line.startswith(".. "):
            body, at = indented(lines, at + 1)
            if line.startswith(".. code-block:: "):
                out += literal(body)
            elif line == ".. list-table::":
                out += table(body, here)
            else:
                raise ValueError(f"unknown directive: {line}")
        elif line.startswith("* "):
            body, at = indented(lines, at + 1)
            out += item([".IP \\(bu 3"], ["  " + line[2:], *body], here)
        elif following.startswith(" "):
            body, at = indented(lines, at + 1)
            out += item([".TP", inline(line, here)], body, here)
        elif line.startswith(" "):
            raise ValueError(f"unexpected indentation: {line}")
        else:
            end = at
            while end < len(lines) and lines[end].strip():
                end += 1
            text, at = "\n".join(lines[at:end]), end
            if text != "::":
                out += [".PP", inline(text[:-1] if text.endswith("::") else text, here)]
            if text.endswith("::"):
                body, at = indented(lines, at)
                out += literal(body)
    return out


def pages():
    """{file name: contents} of both man pages."""
    sys.path.insert(0, str(ROOT / "src"))
    from boundvault import __version__

    def start(section, summary):
        return ['.\\" Written by tools/man.py from docs/. Do not edit.',
                f'.TH BOUNDVAULT {section} "" "boundvault {__version__}" "boundvault"',
                ".nh", ".ds AD l", ".ad l", ".SH NAME", f"boundvault \\- {summary}"]

    here = "commands"
    text = (DOCS / "commands.rst").read_text()
    top, *rest = re.split(r"(?m)^(?=(?:\.\. _[a-z-]+:\n\n)?[^\n]+\n-+\n)", text)
    lines = top.split("\n")[2:]
    synopsis, at = indented(lines, lines.index("::") + 1)
    ours = [part for part in rest if part.startswith("boundvault ")]
    others = [part for part in rest if part not in ours]
    first = [*start(1, "credentials on a removable drive, only while it is mounted"),
             ".SH SYNOPSIS", ".nf", *(escape(line.strip(), True) for line in synopsis if line.strip()),
             "boundvault /MOUNTPOINT", ".fi", ".SH DESCRIPTION", *blocks(lines[at:], here),
             ".SH COMMANDS"]
    for part in ours:
        first += blocks(part.split("\n"), here, (".SS",))
    for part in others:
        first += blocks(part.split("\n"), here)

    here = "configuration"
    lines = (DOCS / "configuration.rst").read_text().split("\n")[2:]
    second = [*start(5, "configuration and files of boundvault"), ".SH DESCRIPTION",
              *blocks(lines, here)]
    return {"boundvault.1": "\n".join(first) + "\n" + SEE_ALSO.format(other=5),
            "boundvault.5": "\n".join(second) + "\n" + SEE_ALSO.format(other=1)}


if __name__ == "__main__":
    (ROOT / "man").mkdir(exist_ok=True)
    for name, contents in pages().items():
        (ROOT / "man" / name).write_text(contents)
        print(f"man/{name}")
