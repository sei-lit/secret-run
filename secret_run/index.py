"""A keyed index of the forms of each secret, which lets the hook find them without holding the values."""

from __future__ import annotations

import hmac
import json
import os
import secrets
import stat
import sys
import tempfile
import time
from collections.abc import Mapping
from contextlib import suppress
from pathlib import Path

from secret_run.redact import MIN_LENGTH

HEAD = MIN_LENGTH
KEEP_SECONDS = 30 * 24 * 60 * 60
KEY = "key"
SUFFIX = ".index.json"


class StateError(Exception):
    pass


def state_dir() -> Path:
    # Under HOME, not TMPDIR: a nested run gets only the passthrough names, so its TMPDIR can differ from the hook's.
    return Path.home() / ".local" / "state" / "secret-run"


def record(needles: Mapping[str, list[bytes]]) -> None:
    """Write an index of each secret's forms, and remove the indexes that no run has written for KEEP_SECONDS."""
    directory = state_dir()
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    _check(directory)
    key = _key(directory)
    for name, all_forms in needles.items():
        # Whole forms, not overlapping windows: with the key, windows that start in known text (a key's armor) give away the rest.
        forms = _text_forms(all_forms)
        if forms:
            entry = [[_mac(key, form[:HEAD]), len(form), _mac(key, form)] for form in forms]
            identity = name.encode() + b"\0" + b"\0".join(sorted(forms))
            _write(directory / (_mac(key, identity) + SUFFIX), json.dumps({"name": name, "forms": entry}))
    expired = time.time() - KEEP_SECONDS
    for path in directory.iterdir():
        with suppress(FileNotFoundError):
            if path.name != KEY and path.lstat().st_mtime < expired:
                path.unlink()


def _text_forms(forms: list[bytes]) -> list[bytes]:
    text = []
    for form in forms:
        try:
            form.decode()
        except UnicodeDecodeError:
            continue  # A form that is not UTF-8 cannot appear as itself in the text of a tool's result.
        text.append(form)
    return text


def _check(directory: Path) -> None:
    info = directory.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
        raise StateError(f"{directory} must be a directory that only you can open (mode 700)")


def _key(directory: Path) -> bytes:
    path = directory / KEY
    if not path.exists():
        fd, pending = tempfile.mkstemp(dir=directory, prefix=".pending-")
        with open(fd, "wb") as f:
            f.write(secrets.token_bytes(32))
        try:
            # A link, not a rename: a rename could replace a key that another run has just used.
            os.link(pending, path)
        except FileExistsError:
            pass
        finally:
            os.unlink(pending)
    return path.read_bytes()


def _write(path: Path, text: str) -> None:
    fd, pending = tempfile.mkstemp(dir=path.parent, prefix=".pending-")
    with open(fd, "w") as f:
        f.write(text)
    os.replace(pending, path)


def _mac(key: bytes, data: bytes) -> str:
    return hmac.digest(key, data, "sha256")[:8].hex()


class Index:
    def __init__(self, key: bytes, heads: dict[str, list[tuple[int, str, str]]]):
        self._key = key
        self._heads = heads

    @classmethod
    def load(cls) -> Index | None:
        """The indexes that runs have recorded, or None when there are none."""
        directory = state_dir()
        if not (directory / KEY).exists():
            return None
        _check(directory)
        heads: dict[str, list[tuple[int, str, str]]] = {}
        for path in directory.glob("*" + SUFFIX):
            try:
                entry = json.loads(path.read_text())
                for head, length, full in entry["forms"]:
                    heads.setdefault(head, []).append((length, full, entry["name"]))
            except (OSError, ValueError, KeyError, TypeError) as e:
                sys.stderr.write(f"secret-run: skipped the index {path}: {e}\n")
        return cls((directory / KEY).read_bytes(), heads) if heads else None

    def redact(self, text: str) -> str:
        data = text.encode("utf-8", "surrogatepass")
        spans = [
            (start, start + length, name)
            for start in range(len(data) - HEAD + 1)
            for length, full, name in self._heads.get(_mac(self._key, data[start : start + HEAD]), ())
            if _mac(self._key, data[start : start + length]) == full
        ]
        if not spans:
            return text
        merged: list[list] = []
        for start, end, name in sorted(spans):
            if merged and start < merged[-1][1]:
                merged[-1][1] = max(merged[-1][1], end)
            else:
                merged.append([start, end, name])
        out, done = [], 0
        for start, end, name in merged:
            out += [data[done:start], b"[REDACTED:%s]" % name.encode()]
            done = end
        out.append(data[done:])
        return b"".join(out).decode("utf-8", "surrogatepass")
