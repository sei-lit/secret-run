"""Reading secret values with the command that the declaration names for each source."""

from __future__ import annotations

import base64
import binascii
import subprocess
from dataclasses import dataclass


class FetchError(Exception):
    pass


@dataclass(frozen=True)
class CommandSource:
    name: str
    command: tuple[str, ...]

    def fetch(self, ref: str, binary: bool = False, decode: str | None = None) -> bytes:
        """The value of ref: what the command prints without one trailing newline, all of it, or decoded."""
        argv = [part.replace("{ref}", ref) for part in self.command]
        try:
            # Not the closed environment: with only the passthrough names, the tool would lose the variables it signs in with.
            done = subprocess.run(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE)
        except OSError as e:
            raise FetchError(f"source {self.name!r} could not run {argv[0]!r}: {e.strerror}") from None
        if done.returncode != 0:
            raise FetchError(f"source {self.name!r} exited with {done.returncode} for {ref!r}")
        value = done.stdout if binary else done.stdout.removesuffix(b"\n")
        if decode == "base64":
            value = self._from_base64(value, ref)
        if not value:
            raise FetchError(f"source {self.name!r} printed an empty value for {ref!r}")
        return value

    def _from_base64(self, printed: bytes, ref: str) -> bytes:
        text = b"".join(printed.split())
        try:
            value = binascii.a2b_base64(text, strict_mode=True)
        except binascii.Error:
            value = None
        # Not any text that decodes: text that does not encode back the same is no form of the value, and is not redacted.
        if value is None or base64.b64encode(value) != text:
            raise FetchError(f"source {self.name!r} printed a value for {ref!r} that is not base64 as base64 writes it")
        return value
