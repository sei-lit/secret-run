"""The forms that programs commonly write a secret in, and where they are in data: shared by the relay, the scan and the hook."""

from __future__ import annotations

import base64
import bisect
import json
import re
import shlex
import urllib.parse
from collections.abc import Iterable, Iterator, Mapping

MIN_LENGTH = 8
MIN_LINE_LENGTH = 16
SEPARATORS = b" \t\r\n\f\v:"
_ENTITY = rb"&(?:amp|lt|gt|quot|apos|#(?:1[01][0-9]|12[0-7]|[0-9]{1,2})|#x[0-7]?[0-9a-fA-F]);"
_ESCAPE = _ENTITY + rb"|\\(.)"
_ESCAPES = re.compile(_ESCAPE, re.DOTALL)
_AN_ENTITY = re.compile(_ENTITY)
_BACKSLASH_ESCAPES = re.compile(rb"\\(.)", re.DOTALL)
_TOKENS = re.compile(_ESCAPE + rb"|[ \t\r\n\f\v:]+", re.DOTALL)
_PARTIAL_ENTITY = re.compile(rb"&#?[0-9A-Za-z]{0,5}\Z")
_ENTITIES = {b"amp": b"&", b"lt": b"<", b"gt": b">", b"quot": b'"', b"apos": b"'"}
_PEM_BODY = re.compile(rb"-----BEGIN [^\n-]*-----(.*?)-----END ", re.DOTALL)
_WHITESPACE_ESCAPES = {b"n": b"\n", b"r": b"\r", b"t": b"\t", b"f": b"\f", b"v": b"\v"}

Span = tuple[int, int, str]


def normalize(data: bytes) -> bytes:
    """data with XML entities and backslash escapes undone, and then without white space and colons."""
    # Not always the pattern of both: one that starts with either of two bytes is searched for several times slower.
    if _AN_ENTITY.search(data):
        data = _ESCAPES.sub(_unescaped, data)
    elif b"\\" in data:
        data = _BACKSLASH_ESCAPES.sub(_unescaped, data)
    return data.translate(None, SEPARATORS)


def _unescaped(match: re.Match) -> bytes:
    if match.group(1) is not None:
        return _WHITESPACE_ESCAPES.get(match.group(1), match.group(1))
    name = match.group()[1:-1]
    if name in _ENTITIES:
        return _ENTITIES[name]
    return bytes([int(name[2:], 16) if name.startswith(b"#x") else int(name[1:])])


def unfinished(data: bytes) -> int:
    """The length of the escape that data ends in the middle of, which the next bytes may complete."""
    if _backslashes_before(data, len(data)) % 2:
        return 1
    match = _PARTIAL_ENTITY.search(data, max(len(data) - 7, 0))
    if match is None or _backslashes_before(data, match.start()) % 2:
        return 0
    return len(data) - match.start()


def _backslashes_before(data: bytes, end: int) -> int:
    start = end
    while start and data[start - 1] == 0x5C:
        start -= 1
    return end - start


class View:
    """data normalized, and where in data each byte of that came from."""

    def __init__(self, data: bytes):
        pieces, self._runs, at, done = [], [], 0, 0
        for match in _TOKENS.finditer(data):
            if match.start() > done:
                pieces.append(data[done : match.start()])
                self._runs.append((at, done, 1))
                at += match.start() - done
            if match.group()[:1] in (b"&", b"\\") and (byte := _unescaped(match)) not in SEPARATORS:
                pieces.append(byte)
                self._runs.append((at, match.start(), match.end() - match.start()))
                at += 1
            done = match.end()
        if done < len(data):
            pieces.append(data[done:])
            self._runs.append((at, done, 1))
        self.normalized = b"".join(pieces)
        self._starts = [run[0] for run in self._runs]

    def start(self, i: int) -> int:
        """Where in data the normalized byte i starts."""
        at, start, _ = self._runs[bisect.bisect_right(self._starts, i) - 1]
        return start + i - at

    def end(self, i: int) -> int:
        """Where in data the normalized byte i ends."""
        at, start, width = self._runs[bisect.bisect_right(self._starts, i) - 1]
        return start + i - at + width


def start_of_last(data: bytes, length: int) -> int:
    """Where in data the last length bytes of normalize(data) start, without normalizing more of data than that takes."""
    window = 8 * length + 64
    while True:
        start = max(len(data) - window, 0)
        # Not inside a run of backslashes: the view would pair them with other bytes than the whole data does.
        start -= _backslashes_before(data, start)
        view = View(data[start:])
        # Not just length: an escape cut at the start of the window changes the first few bytes of the view.
        if start == 0 or len(view.normalized) >= length + 8:
            return start + view.start(len(view.normalized) - length)
        window *= 4


def forms(value: bytes) -> list[bytes]:
    """The value, its forms, and the forms of each part of it that a program may write on its own; longest first."""
    return sorted({form for form in _forms(value) if len(form) >= MIN_LENGTH}, key=len, reverse=True)


def _forms(value: bytes) -> set[bytes]:
    if len(value) < MIN_LENGTH:
        return set()
    found = set(_encodings(value))
    try:
        text = value.decode()
    except UnicodeDecodeError:
        text = None
    if text is not None:
        found |= {
            text.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n").encode(),
            json.dumps(text)[1:-1].encode(),
            shlex.quote(text).encode(),
            text.replace("\\n", "\n").encode(),
            text.encode("utf-16-le"),
            text.encode("utf-16-be"),
        }
        unescaped = value.replace(b"\\n", b"\n")
        found |= {b"".join(body.split()) for body in _PEM_BODY.findall(unescaped)}
        fields = _fields(text)
        if fields is not None:
            for field in fields:
                found |= _forms(field.encode())
        else:
            # Armor lines (-----BEGIN ...-----) are skipped: they are in every key file, not only this one.
            lines = unescaped.split(b"\n")
            found |= {line for line in lines if len(lines) > 1 and len(line) >= MIN_LINE_LENGTH and not line.startswith(b"-----")}
    if value.strip() != value:
        found |= _forms(value.strip())
    return found


def _encodings(value: bytes) -> list[bytes]:
    found = [value, urllib.parse.quote_from_bytes(value, safe="").encode(), value.hex().encode(), value.hex().upper().encode()]
    for encode in (base64.b64encode, base64.urlsafe_b64encode):
        found += [encode(value), encode(value).rstrip(b"=")]
        # After k bytes of something else, as in the base64 of user:value: only the characters made of the value alone.
        found += [encode(bytes(k) + value)[k and k + 1 : (k + len(value)) // 3 * 4] for k in range(3)]
    return found


def _fields(text: str) -> list[str] | None:
    """The strings in a JSON object or array, at any depth, that may be secret on their own; None for other text."""
    try:
        data = json.loads(text)
    except ValueError:
        return None
    if not isinstance(data, (dict, list)):
        return None
    strings = [string for string in _strings(data) if len(string.encode()) >= MIN_LENGTH]
    # Not every string when some look made by a program: the others (a kind, an address) are the same in other files.
    made = [string for string in strings if _looks_made(string) or "-----BEGIN " in string]
    return made or strings


def _strings(data) -> Iterator[str]:
    if isinstance(data, dict):
        data = list(data.values())
    if isinstance(data, list):
        for item in data:
            yield from _strings(item)
    elif isinstance(data, str):
        inner = _fields(data)
        yield from [data] if inner is None else inner


def _looks_made(string: str) -> bool:
    """Whether letters and digits alternate as in a token or an id, not as in a name, an address or a word."""
    changes = sum(1 for a, b in zip(string, string[1:]) if a.isdigit() != b.isdigit() and (a + b).isalnum())
    return changes >= max(2, len(string) // 8)


def needles(found: Iterable[bytes]) -> list[bytes]:
    """What to look for in normalized data: each form normalized; longest first."""
    return sorted({needle for needle in map(normalize, found) if len(needle) >= MIN_LENGTH}, key=len, reverse=True)


class Finder:
    """Where the forms of some secrets are in data, as they are written, or once both are normalized."""

    def __init__(self, forms_of: Mapping[str, Iterable[bytes]]):
        pairs = [(form, name) for name, found in forms_of.items() for form in found]
        self.pairs = sorted(pairs, key=lambda pair: len(pair[0]), reverse=True)
        self.needles = [(needle, name) for name, found in forms_of.items() for needle in needles(found)]
        self.needles.sort(key=lambda pair: len(pair[0]), reverse=True)
        self.longest = max((len(form) for form, _ in self.pairs), default=0)
        self._enough = _without_longer(self.pairs), _without_longer(self.needles)

    def find(self, data: bytes, before: bytes = b"") -> list[Span]:
        """(start, end, secret) for each place in data that holds a form; before is the normalized end of earlier data."""
        spans = []
        for form, name in self.pairs:
            spans += [(i, i + len(form), name) for i in _places(data, form)]
        normalized = before + normalize(data)
        hits = [(needle, name) for needle, name in self.needles if needle in normalized]
        view = View(data) if hits else None
        for needle, name in hits:
            for i in _places(normalized, needle):
                start, end = i - len(before), i + len(needle) - len(before)
                if end > 0:
                    spans.append((view.start(start) if start >= 0 else 0, view.end(end - 1), name))
        return spans

    def names_in(self, data: bytes, normalized: bytes) -> set[str]:
        shortest_pairs, shortest_needles = self._enough
        found = {name for form, name in shortest_pairs if form in data}
        return found | {name for needle, name in shortest_needles if needle in normalized}


def _without_longer(pairs: list[tuple[bytes, str]]) -> list[tuple[bytes, str]]:
    """The pairs whose form holds no other form of the same secret, which is then in the data too."""
    kept: list[tuple[bytes, str]] = []
    for form, name in sorted(pairs, key=lambda pair: len(pair[0])):
        if not any(other in form for other, owner in kept if owner == name):
            kept.append((form, name))
    return kept


def start_of_a_value(data: bytes, pairs: Iterable[tuple[bytes, str]]) -> int:
    """The length of the longest end of data that one of the forms starts with, which more data may complete."""
    longest = 0
    for form, _ in pairs:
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


def _places(data: bytes, form: bytes) -> list[int]:
    places, i = [], data.find(form)
    while i != -1:
        places.append(i)
        i = data.find(form, i + len(form))
    return places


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
