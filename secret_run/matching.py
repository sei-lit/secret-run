"""The forms that programs commonly write a secret in, and where they are in data: shared by the relay, the scan and the hook."""

from __future__ import annotations

import base64
import json
import shlex
import urllib.parse
from collections.abc import Iterable, Mapping

MIN_LENGTH = 8
MIN_LINE_LENGTH = 16

Span = tuple[int, int, str]


def forms(value: bytes) -> list[bytes]:
    """The value, eight forms of it, and each long line of a text value on its own; longest first."""
    if len(value) < MIN_LENGTH:
        return []
    found = [
        value,
        base64.b64encode(value),
        base64.urlsafe_b64encode(value).rstrip(b"="),
        urllib.parse.quote_from_bytes(value, safe="").encode(),
        value.hex().encode(),
    ]
    try:
        text = value.decode()
    except UnicodeDecodeError:
        text = None
    if text is not None:
        found += [
            text.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n").encode(),
            json.dumps(text)[1:-1].encode(),
            shlex.quote(text).encode(),
            text.replace("\\n", "\n").encode(),
        ]
    # Only text has lines: the newline bytes of a binary value would cut it into thousands of forms.
    lines = value.replace(b"\\n", b"\n").split(b"\n") if text is not None else []
    if len(lines) > 1:
        # Armor lines (-----BEGIN ...-----) are skipped: they are in every key file, not only this one.
        found += [line for line in lines if len(line) >= MIN_LINE_LENGTH and not line.startswith(b"-----")]
    return sorted({form for form in found if len(form) >= MIN_LENGTH}, key=len, reverse=True)


class Finder:
    """Where the forms of some secrets are in data."""

    def __init__(self, forms_of: Mapping[str, Iterable[bytes]]):
        pairs = [(form, name) for name, found in forms_of.items() for form in found]
        self.pairs = sorted(pairs, key=lambda pair: len(pair[0]), reverse=True)
        self.longest = len(self.pairs[0][0]) if self.pairs else 0

    def find(self, data: bytes) -> list[Span]:
        """(start, end, secret) for each place in data that holds a form."""
        spans = []
        for form, name in self.pairs:
            i = data.find(form)
            while i != -1:
                spans.append((i, i + len(form), name))
                i = data.find(form, i + len(form))
        return spans

    def names_in(self, data: bytes) -> set[str]:
        return {name for form, name in self.pairs if form in data}

    def start_of_a_value(self, data: bytes) -> int:
        """The length of the longest end of data that a form starts with, which more data may complete."""
        longest = 0
        for form, _ in self.pairs:
            # The first 8 bytes, not the first byte: one byte turns up every few hundred, and each is compared at length.
            head, lowest = form[:MIN_LENGTH], max(len(data) - len(form) + 1, 0)
            i = data.find(head, lowest)
            while i != -1 and len(data) - i > longest:
                if form.startswith(data[i:]):
                    longest = len(data) - i
                    break
                i = data.find(head, i + 1)
            for i in range(max(len(data) - len(head) + 1, lowest), len(data) - longest):
                if head.startswith(data[i:]):
                    longest = len(data) - i
                    break
        return longest


def merged(spans: Iterable[Span]) -> list[Span]:
    """The spans in order, each joined with those it overlaps under the name of the first."""
    joined: list[list] = []
    for start, end, name in sorted(spans, key=lambda span: (span[0], -span[1])):
        if joined and start < joined[-1][1]:
            joined[-1][1] = max(joined[-1][1], end)
        else:
            joined.append([start, end, name])
    return [(start, end, name) for start, end, name in joined]


def replace(data: bytes, spans: Iterable[Span]) -> bytes:
    """data with each of the spans, joined with those it overlaps, replaced with [REDACTED:NAME]."""
    out, done = [], 0
    for start, end, name in merged(spans):
        out += [data[done:start], b"[REDACTED:%s]" % name.encode()]
        done = end
    out.append(data[done:])
    return b"".join(out)
