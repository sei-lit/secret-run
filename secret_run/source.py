"""Reading secret values with the command that the declaration names for each source."""

from __future__ import annotations

import subprocess
from dataclasses import dataclass


class FetchError(Exception):
    pass


@dataclass(frozen=True)
class CommandSource:
    name: str
    command: tuple[str, ...]

    def fetch(self, ref: str) -> bytes:
        argv = [part.replace("{ref}", ref) for part in self.command]
        try:
            # The command keeps secret-run's own environment: with only the passthrough
            # names, the tool would lose the variables it signs in with.
            done = subprocess.run(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE)
        except OSError as e:
            raise FetchError(f"source {self.name!r} could not run {argv[0]!r}: {e.strerror}") from None
        if done.returncode != 0:
            raise FetchError(f"source {self.name!r} exited with {done.returncode} for {ref!r}")
        value = done.stdout.removesuffix(b"\n")
        if not value:
            raise FetchError(f"source {self.name!r} printed an empty value for {ref!r}")
        return value
