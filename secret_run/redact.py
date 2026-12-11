"""Replacing secrets in a command's output while it is relayed."""

from __future__ import annotations

from collections.abc import Iterable, Mapping

from secret_run.matching import Finder, Span, merged, replace


class Redactor:
    """Redacts a stream that arrives in chunks, including a value cut in two by a chunk boundary."""

    def __init__(self, needles: Mapping[str, Iterable[bytes]]):
        self._finder = Finder(needles)
        self._held = b""
        self.found: set[str] = set()

    def feed(self, chunk: bytes) -> bytes:
        data = self._held + chunk
        cut = len(data) - self._finder.start_of_a_value(data)
        spans = merged(self._finder.find(data))
        for start, end, _ in spans:
            # Held bytes are not replaced (a key's line waits for the whole key), so the cut must not split a complete value.
            if start < cut < end:
                cut = start
        self._held = data[cut:]
        return self._replace(data[:cut], [span for span in spans if span[1] <= cut])

    def flush(self) -> bytes:
        rest, self._held = self._held, b""
        return self._replace(rest, self._finder.find(rest))

    def _replace(self, data: bytes, spans: list[Span]) -> bytes:
        self.found |= {name for _, _, name in spans}
        return replace(data, spans)
