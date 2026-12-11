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

from secret_run.matching import MIN_LENGTH, Span, View, forms, merged, needles, replace

HEAD = MIN_LENGTH
KEEP_SECONDS = 30 * 24 * 60 * 60
KEY = "key"
HEARD, USED = "hook-heard", "used"
PROFILES, PROFILE_HOME = "profiles", "home"
SUFFIX = ".index.json"


class StateError(Exception):
    pass


def state_dir() -> Path:
    home = Path.home()
    # Not the HOME of a profile with own_home, in a nested run: the hook looks under the user's own HOME.
    if home.name == PROFILE_HOME and home.parent.parent.name == PROFILES and home.parent.parent.parent.name == "secret-run":
        return home.parent.parent.parent
    # Under HOME, not TMPDIR: a nested run gets only the passthrough names, so its TMPDIR can differ from the hook's.
    return home / ".local" / "state" / "secret-run"


def record(values: Mapping[str, bytes]) -> None:
    """Write an index for each value, and remove the indexes that no run has written for KEEP_SECONDS."""
    directory = state_dir()
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    _check(directory)
    key = _key(directory)
    for name, value in values.items():
        found = _forms(value)
        if found:
            entry = {"name": name, "forms": _macs(key, found), "normalized": _macs(key, needles(found))}
            _write(directory / (_mac(key, name.encode() + b"\0" + value) + SUFFIX), json.dumps(entry))
    expired = time.time() - KEEP_SECONDS
    for path in directory.iterdir():
        with suppress(FileNotFoundError):
            info = path.lstat()
            if path.name != KEY and stat.S_ISREG(info.st_mode) and info.st_mtime < expired:
                path.unlink()


def heard() -> None:
    """Note that the hook has just run, which a run under Claude Code checks for."""
    _note(HEARD)


def last_heard() -> float | None:
    return _last(HEARD)


def used() -> None:
    """Note that a run has secrets now, which the hook can refuse commands for a while after."""
    _note(USED)


def last_used() -> float | None:
    return _last(USED)


def _note(name: str) -> None:
    directory = state_dir()
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    _check(directory)
    (directory / name).touch(mode=0o600)


def _last(name: str) -> float | None:
    try:
        return (state_dir() / name).stat().st_mtime
    except FileNotFoundError:
        return None


def _forms(value: bytes) -> list[bytes]:
    found = []
    for form in forms(value):
        try:
            form.decode()
        except UnicodeDecodeError:
            continue  # A form that is not UTF-8 cannot appear as itself in the text of a tool's result.
        found.append(form)
    return found


def _macs(key: bytes, found: list[bytes]) -> list[list]:
    # Whole forms, not overlapping windows: with the key, windows that start in known text (a key's armor) give away the rest.
    return [[_mac(key, form[:HEAD]), len(form), _mac(key, form)] for form in found]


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


Heads = dict[str, list[tuple[int, str, str]]]


class Index:
    def __init__(self, key: bytes, heads: Heads, normalized_heads: Heads):
        self._key = key
        self._heads = heads
        self._normalized_heads = normalized_heads

    @classmethod
    def load(cls) -> Index | None:
        """The indexes that runs have recorded, or None when there are none."""
        directory = state_dir()
        if not (directory / KEY).exists():
            return None
        _check(directory)
        heads: Heads = {}
        normalized_heads: Heads = {}
        for path in directory.glob("*" + SUFFIX):
            try:
                entry = json.loads(path.read_text())
                # An index written before normalizing has no "normalized" list; its forms are still looked for as written.
                for found, into in ((entry["forms"], heads), (entry.get("normalized", []), normalized_heads)):
                    for head, length, full in found:
                        into.setdefault(head, []).append((length, full, entry["name"]))
            except (OSError, ValueError, KeyError, TypeError) as e:
                sys.stderr.write(f"secret-run: skipped the index {path}: {e}\n")
        return cls((directory / KEY).read_bytes(), heads, normalized_heads) if heads else None

    def redact(self, text: str) -> str:
        data = text.encode("utf-8", "surrogatepass")
        spans, _ = self.look(data)
        return replace(data, spans).decode("utf-8", "surrogatepass") if spans else text

    def look(self, data: bytes, more_to_come: bool = False) -> tuple[list[Span], int]:
        """The whole forms in data, and how much of data can be let through before more of it arrives."""
        spans, waiting = self._look(data, self._heads)
        cut = min(waiting, len(data) - HEAD + 1 if more_to_come else len(data))
        if self._normalized_heads:
            view = View(data)
            found, waiting = self._look(view.normalized, self._normalized_heads)
            spans += [(view.start(start), view.end(end - 1), name) for start, end, name in found]
            length = len(view.normalized)
            for i in (waiting, max(length - HEAD + 1, 0) if more_to_come else length):
                if i < length:
                    cut = min(cut, view.start(i))
        cut = max(cut, 0)
        for start, end, _ in reversed(merged(spans)):
            if start < cut < end:
                cut = start
        return spans, cut

    def _look(self, data: bytes, heads: Heads) -> tuple[list[Span], int]:
        """The whole forms in data, and where the first one starts that data ends too early to hold."""
        found, waiting = [], len(data)
        for start in range(len(data) - HEAD + 1):
            for length, full, name in heads.get(_mac(self._key, data[start : start + HEAD]), ()):
                if start + length > len(data):
                    waiting = min(waiting, start)
                elif _mac(self._key, data[start : start + length]) == full:
                    found.append((start, start + length, name))
        return found, waiting
