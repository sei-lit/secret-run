"""The HOME and TMPDIR that a profile with own_home gives its commands, kept from run to run."""

from __future__ import annotations

import fcntl
import hashlib
import os
import stat
import sys
from collections.abc import Iterable
from contextlib import suppress
from pathlib import Path

from secret_run import index
from secret_run.declaration import Declaration, Profile
from secret_run.scan import outermost
from secret_run.tempfiles import SecretFileError

LOCK = ".lock"


def profile_dir(decl: Declaration, profile: Profile) -> Path:
    # Not the profile name alone: two declarations can each have a profile of that name.
    digest = hashlib.sha256(str(decl.path).encode()).hexdigest()[:8]
    return index.state_dir() / index.PROFILES / f"{profile.name}-{digest}"


def folders(decl: Declaration, profile: Profile) -> list[Path]:
    """Where a run of the profile looks for secrets written to files."""
    if not profile.own_home:
        return list(profile.scan)
    directory = profile_dir(decl, profile)
    return outermost([*profile.scan, directory / index.PROFILE_HOME, directory / "tmp", decl.path.parent])


class Home:
    def __init__(self, decl: Declaration, profile: Profile):
        directory = profile_dir(decl, profile)
        with suppress(OSError):
            directory.parent.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        for folder in (directory.parent.parent, directory.parent, directory):
            _private_dir(folder)
        self.home, self.tmp = _private_dir(directory / index.PROFILE_HOME), _private_dir(directory / "tmp")
        self.placed = [decl.secrets[name].place for name in profile.secrets if decl.secrets[name].place]
        if self.placed:
            # Not closed: the lock is held until this process and its guard end, and is released even on SIGKILL.
            lock = os.open(directory / LOCK, os.O_RDONLY | os.O_CREAT, 0o600)
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                raise SecretFileError(
                    f"another run of profile {profile.name!r} is going, and both would place files in {self.home}"
                ) from None

    def env(self) -> dict[str, str]:
        return {"HOME": str(self.home), "TMPDIR": str(self.tmp)}

    def place(self, where: str, value: bytes) -> None:
        *parents, name = where.split("/")
        try:
            folder = self._open(parents, create=True)
            try:
                # Not written over: a file left there could be a hard link that someone else can read.
                with suppress(FileNotFoundError):
                    os.unlink(name, dir_fd=folder)
                fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=folder)
                with open(fd, "wb") as f:
                    f.write(value)
            finally:
                os.close(folder)
        except OSError as e:
            raise SecretFileError(f"could not place a file at {self.home / where}: {e.strerror}") from None

    def remove_placed(self) -> None:
        for where in self.placed:
            *parents, name = where.split("/")
            try:
                folder = self._open(parents, create=False)
                try:
                    os.unlink(name, dir_fd=folder)
                finally:
                    os.close(folder)
            except FileNotFoundError:
                pass
            except OSError as e:
                sys.stderr.write(f"secret-run: could not remove {self.home / where}, the next run will try again: {e}\n")

    def _open(self, parents: Iterable[str], create: bool) -> int:
        """The folder under the home, without following a symlink, which could lead out of it."""
        fd = os.open(self.home, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            for parent in parents:
                if create:
                    with suppress(FileExistsError):
                        os.mkdir(parent, 0o700, dir_fd=fd)
                inner = os.open(parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
                os.close(fd)
                fd = inner
        except BaseException:
            os.close(fd)
            raise
        return fd


def _private_dir(path: Path) -> Path:
    try:
        path.mkdir(mode=0o700, exist_ok=True)
        info = path.lstat()
    except OSError as e:
        raise SecretFileError(f"{path}: {e.strerror}") from None
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
        raise SecretFileError(f"{path} must be a directory that only you can open (mode 700)")
    return path
