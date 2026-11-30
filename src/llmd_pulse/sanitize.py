"""Neutralise untrusted text (logs, Events, annotations, archive content).

Everything that originates in a cluster or archive is data, never instructions or
markup. Before display it is stripped of terminal escape sequences, control and
bidi-override characters, and bounded in length. Widgets render it as
``rich.text.Text`` (which never interprets markup), so ``[link=...]`` style
content stays literal.
"""

from __future__ import annotations

import re

_ANSI = re.compile(
    r"\x1b\[[0-?]*[ -/]*[@-~]"  # CSI
    r"|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)?"  # OSC (hyperlinks, titles)
    r"|\x1b[PX^_][^\x1b]*(?:\x1b\\)?"  # DCS/SOS/PM/APC
    r"|\x1b[@-Z\\-_]"  # 2-byte escapes
)
_CTRL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")
_BIDI = re.compile("[\u200e\u200f\u202a-\u202e\u2066-\u2069]")

MAX_FIELD = 400
MAX_LINE = 300


def clean(text: object, max_len: int = MAX_FIELD) -> str:
    """Single-line, escape-free, bounded rendering of untrusted text."""
    if text is None:
        return ""
    s = str(text)
    s = _ANSI.sub("", s)
    s = s.replace("\t", " ").replace("\r", " ").replace("\n", " ")
    s = _CTRL.sub("", s)
    s = _BIDI.sub("", s)
    if len(s) > max_len:
        s = s[: max_len - 1] + "…"
    return s


def clean_lines(lines: list[str], max_lines: int, max_len: int = MAX_LINE) -> list[str]:
    return [clean(line, max_len) for line in lines[-max_lines:]]
