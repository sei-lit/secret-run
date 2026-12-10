"""Files that hold secrets while a command runs: one directory per run, removed when the run ends,
or by a later run when this one was killed before it could clean up."""

from __future__ import annotations

import fcntl
import os
import shutil
import stat
import sys
import tempfile
from pathlib import Path

LOCK = ".lock"


class SecretFileError(Exception):
    pass


def base_dir() -> Path:
    base = Path(tempfile.gettempdir()) / f"secret-run-{os.getuid()}"
    try:
        base.mkdir(mode=0o700, exist_ok=True)
        info = base.lstat()
    except OSError as e:
        raise SecretFileError(f"{base}: {e.strerror}") from None
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
        raise SecretFileError(f"{base} must be a directory that only you can open (mode 700)")
    return base


def remove_abandoned(base: Path) -> None:
    # A lock instead of a process id: ids are reused, and a lock is released even on SIGKILL.
    for run_dir in base.iterdir():
        try:
            fd = os.open(run_dir / LOCK, os.O_RDONLY)
        except OSError:
            continue
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            _remove(run_dir)
        except BlockingIOError:
            pass
        finally:
            os.close(fd)


class RunDir:
    def __init__(self, base: Path):
        self.path = Path(tempfile.mkdtemp(prefix="run-", dir=base))
        pending = self.path / (LOCK + ".pending")
        self._lock = os.open(pending, os.O_RDONLY | os.O_CREAT | os.O_EXCL, 0o600)
        fcntl.flock(self._lock, fcntl.LOCK_EX)
        # Renamed only once locked: another run must never find this lock unlocked and remove a live run.
        os.rename(pending, self.path / LOCK)

    def write(self, name: str, value: bytes) -> Path:
        path = self.path / name
        with open(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as f:
            f.write(value)
        return path

    def remove(self) -> None:
        _remove(self.path)
        os.close(self._lock)


def _remove(run_dir: Path) -> None:
    try:
        shutil.rmtree(run_dir)
    except OSError as e:
        sys.stderr.write(f"secret-run: could not remove {run_dir}, the next run will try again: {e}\n")
