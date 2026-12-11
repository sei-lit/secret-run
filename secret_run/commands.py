"""Which program a profile lets a run start: an entry written as a path is a file, not a spelling."""

from __future__ import annotations

import os
import pwd
import shutil
from collections.abc import Mapping
from pathlib import Path

from secret_run.declaration import Declaration, DeclarationError, Profile


def allowed_program(decl: Declaration, profile: Profile, given: str, parent_env: Mapping[str, str], cwd: Path) -> str | None:
    """The file to execute for the command given, or None for a name that the profile lists as written."""
    if "/" not in given and given in profile.commands:
        return None
    target = _file(given, parent_env, cwd)
    if target is not None:
        for entry in profile.commands:
            if "/" in entry and _same_program(target, file := declared_file(decl, entry)):
                return str(file)
    where = f" ({target.resolve()})" if target is not None and str(target) != given else ""
    allowed = ", ".join(profile.commands)
    raise DeclarationError(f"{decl.path}: profile {profile.name!r} runs only {allowed}, not {given!r}{where}")


def declared_file(decl: Declaration, entry: str) -> Path:
    """The file that an entry written as a path names, relative to the folder of the declaration."""
    if entry == "~" or entry.startswith("~/"):
        # Not $HOME: the caller sets it, and could point ~ at a program of its own.
        entry = pwd.getpwuid(os.getuid()).pw_dir + entry[1:]
    return Path(os.path.abspath(decl.path.parent / entry))


def _file(given: str, parent_env: Mapping[str, str], cwd: Path) -> Path | None:
    if "/" in given:
        path = cwd / given
        return path if path.is_file() else None
    found = shutil.which(given, path=parent_env.get("PATH", os.defpath))
    return Path(found) if found else None


def _same_program(given: Path, declared: Path) -> bool:
    if os.path.abspath(given) == str(declared):
        return True
    # Not just the same file: a program installed under several names does what its name says, as env and yes may.
    return given.name == declared.name and os.path.realpath(given) == os.path.realpath(declared)
