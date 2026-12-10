"""Reading secret values with the command that the declaration names for each source."""

from __future__ import annotations

import binascii
import subprocess
from dataclasses import dataclass

# How a source may encode what it prints. The value is decoded before anything else sees it, so it is the decoded
# value that reaches the command and is redacted and looked for.
DECODINGS = frozenset({"base64"})


class FetchError(Exception):
    pass


@dataclass(frozen=True)
class CommandSource:
    name: str
    command: tuple[str, ...]
    decode: str | None = None

    def fetch(self, ref: str) -> bytes:
        argv = [part.replace("{ref}", ref) for part in self.command]
        try:
            # Not the closed environment: with only the passthrough names, the tool would lose the variables it signs in with.
            done = subprocess.run(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE)
        except OSError as e:
            raise FetchError(f"source {self.name!r} could not run {argv[0]!r}: {e.strerror}") from None
        if done.returncode != 0:
            raise FetchError(f"source {self.name!r} exited with {done.returncode} for {ref!r}")
        value = done.stdout.removesuffix(b"\n")
        if value and self.decode == "base64":
            try:
                # Line breaks are allowed: many tools wrap base64 at 64 or 76 characters.
                value = binascii.a2b_base64(b"".join(value.split()), strict_mode=True)
            except binascii.Error:
                raise FetchError(f"source {self.name!r} printed a value for {ref!r} that is not base64") from None
        if not value:
            raise FetchError(f"source {self.name!r} printed an empty value for {ref!r}")
        return value
