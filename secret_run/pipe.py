"""`secret-run redact`: what comes in on standard input goes out with each recorded secret replaced."""

from __future__ import annotations

import os
import select
import sys

from secret_run import index
from secret_run.index import Index, StateError
from secret_run.matching import replace
from secret_run.runner import write_all

CHUNK = 65536
# Not longer: a line that a long-running command prints without a newline, such as a prompt, is held this long.
IDLE_SECONDS = 0.2


class _Latest:
    """The indexes as runs record them, loaded again when the state folder changes."""

    def __init__(self):
        self._stamp: int | None = None
        self._index: Index | None = None

    def index(self) -> Index | None:
        try:
            stamp = index.state_dir().stat().st_mtime_ns
        except FileNotFoundError:
            stamp = None
        if stamp != self._stamp:
            self._index, self._stamp = Index.load(), stamp
        return self._index


def main(source: int, sink: int) -> int:
    latest, held = _Latest(), b""
    try:
        while True:
            idle = not select.select([source], [], [], IDLE_SECONDS if held else None)[0]
            chunk = b"" if idle else os.read(source, CHUNK)
            if not idle and not chunk:
                break
            held += chunk
            recorded = latest.index()
            if recorded is None:
                write_all(sink, held)
                held = b""
                continue
            spans, cut = recorded.look(held, more_to_come=not idle)
            write_all(sink, replace(held[:cut], [span for span in spans if span[1] <= cut]))
            held = held[cut:]
        recorded = latest.index()
        write_all(sink, replace(held, recorded.look(held)[0]) if recorded else held)
    except (OSError, StateError) as e:
        if isinstance(e, BrokenPipeError):
            return 0
        # Not let through: what this cannot read the index for could hold a secret.
        sys.stderr.write(f"secret-run redact: {e}; the rest of the output is not shown\n")
        while os.read(source, CHUNK):
            pass
        return 1
    return 0
