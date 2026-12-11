"""Replacing secrets in a command's output while it is relayed."""

from __future__ import annotations

from collections.abc import Iterable, Mapping

from secret_run.matching import SEPARATORS, Finder, Span, merged, normalize, replace, start_of_a_value, start_of_last, unfinished

# Not 1: nearly every line ends in a letter that some normalized form starts with, so each line would wait for the next.
HELD_PAST_A_SEPARATOR = 4


class Redactor:
    """Redacts a stream that arrives in chunks, including a value cut in two by a chunk boundary."""

    def __init__(self, needles: Mapping[str, Iterable[bytes]]):
        self._finder = Finder(needles)
        self._held = b""
        self._released = b""
        self.found: set[str] = set()

    def feed(self, chunk: bytes) -> bytes:
        data = self._held + chunk
        cut = min(len(data) - start_of_a_value(data, self._finder.pairs), self._start_of_a_needle(data))
        spans = merged(self._finder.find(data, self._released))
        for start, end, _ in spans:
            # Held bytes are not replaced (a key's line waits for the whole key), so the cut must not split a complete value.
            if start < cut < end:
                cut = start
        self._held = data[cut:]
        released = self._released + normalize(data[:cut])
        # Not the longest form: searching that much again on every chunk made the relay 8 times slower with a 1 MB value.
        self._released = released[max(len(released) - HELD_PAST_A_SEPARATOR + 1, 0) :]
        return self._replace(data[:cut], [span for span in spans if span[1] <= cut])

    def flush(self) -> bytes:
        rest, self._held = self._held, b""
        return self._replace(rest, self._finder.find(rest, self._released))

    def _start_of_a_needle(self, data: bytes) -> int:
        end = len(data) - unfinished(data)
        normalized = normalize(data[:end])
        # Not this data alone: a form whose first bytes were let through before a break goes on in it.
        length = start_of_a_value(self._released + normalized, self._finder.needles)
        held = min(length, len(normalized))
        if held == 0 or (length < HELD_PAST_A_SEPARATOR and data[end - 1] in SEPARATORS):
            return end
        return start_of_last(data[:end], held)

    def _replace(self, data: bytes, spans: list[Span]) -> bytes:
        self.found |= {name for _, _, name in spans}
        return replace(data, spans)
