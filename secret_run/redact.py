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
    """The value, eight forms of it, and each long line of it on its own; longest first."""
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
    lines = value.replace(b"\\n", b"\n").split(b"\n")
    if len(lines) > 1:
        # Armor lines (-----BEGIN ...-----) are skipped: they are in every key file, not only this one.
        forms += [line for line in lines if len(line) >= MIN_LINE_LENGTH and not line.startswith(b"-----")]
    return sorted({form for form in forms if len(form) >= MIN_LENGTH}, key=len, reverse=True)


def json_strings(value: bytes) -> list[bytes]:
    """Every string value in a JSON document, for a secret whose fields are secrets on their own.

    Not the keys: they are field names ("email"), the same in every such secret and in the text around it.
    """
    found: list[bytes] = []

    def walk(item) -> None:
        if isinstance(item, str):
            found.append(item.encode())
        elif isinstance(item, list):
            for element in item:
                walk(element)
        elif isinstance(item, dict):
            for element in item.values():
                walk(element)

    walk(json.loads(value))
    return found


def secret_forms(value: bytes, json_fields: bool = False) -> list[bytes]:
    """The forms to redact for one secret: those of its value, and with json_fields those of each string in it."""
    if not json_fields:
        return variants(value)
    forms = {form for part in (value, *json_strings(value)) for form in variants(part)}
    return sorted(forms, key=len, reverse=True)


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
            i = data.find(form[:1], max(len(data) - len(form) + 1, 0))
            while i != -1 and len(data) - i > longest:
                if form.startswith(data[i:]):
                    longest = len(data) - i
                    break
                i = data.find(form[:1], i + 1)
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
