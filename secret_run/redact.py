"""Replacing secret values, and the forms programs commonly write them in, with [REDACTED:NAME]."""

from __future__ import annotations

import base64
import json
import shlex
import urllib.parse
from collections.abc import Iterable, Mapping

MIN_LENGTH = 8
MIN_LINE_LENGTH = 16


def variants(value: bytes) -> list[bytes]:
    """The value, eight forms of it, and each long line of a text value on its own; longest first."""
    if len(value) < MIN_LENGTH:
        return []
    forms = [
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
        forms += [
            text.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n").encode(),
            json.dumps(text)[1:-1].encode(),
            shlex.quote(text).encode(),
            text.replace("\\n", "\n").encode(),
        ]
    # Only text has lines: the newline bytes of a binary value would cut it into thousands of forms.
    lines = value.replace(b"\\n", b"\n").split(b"\n") if text is not None else []
    if len(lines) > 1:
        # Armor lines (-----BEGIN ...-----) are skipped: they are in every key file, not only this one.
        forms += [line for line in lines if len(line) >= MIN_LINE_LENGTH and not line.startswith(b"-----")]
    return sorted({form for form in forms if len(form) >= MIN_LENGTH}, key=len, reverse=True)


class Redactor:
    """Redacts a stream that arrives in chunks, including a value cut in two by a chunk boundary."""

    def __init__(self, needles: Mapping[str, Iterable[bytes]]):
        pairs = [(form, name) for name, forms in needles.items() for form in forms]
        self._pairs = sorted(pairs, key=lambda pair: len(pair[0]), reverse=True)
        self._held = b""
        self.found: set[str] = set()

    def feed(self, chunk: bytes) -> bytes:
        data = self._held + chunk
        cut = self._outside_values(data, len(data) - self._start_of_a_value(data))
        self._held = data[cut:]
        return self._replace(data[:cut])

    def flush(self) -> bytes:
        rest, self._held = self._held, b""
        return self._replace(rest)

    def _replace(self, data: bytes) -> bytes:
        for form, name in self._pairs:
            if form in data:
                data = data.replace(form, b"[REDACTED:%s]" % name.encode())
                self.found.add(name)
        return data

    def _start_of_a_value(self, data: bytes) -> int:
        longest = 0
        for form, _ in self._pairs:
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

    def _outside_values(self, data: bytes, cut: int) -> int:
        # Held bytes are not replaced (a key's line waits for the whole key), so the cut must not split a complete value.
        moved = True
        while moved:
            moved = False
            for form, _ in self._pairs:
                i = data.find(form, max(cut - len(form) + 1, 0), cut + len(form) - 1)
                if i != -1 and i < cut:
                    cut, moved = i, True
        return cut
