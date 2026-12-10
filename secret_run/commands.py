"""Which program a profile lets a run start: a name written as a path is a file, not a spelling."""

from __future__ import annotations

import os
import shutil
from collections.abc import Mapping
from pathlib import Path

from secret_run.declaration import Declaration, DeclarationError, Profile


def allowed_program(decl: Declaration, profile: Profile, given: str, parent_env: Mapping[str, str], cwd: Path) -> str | None:
    """The file to execute for `given`, or None to let the system look it up; raises when the profile does not list it.

    An entry written as a path (with a /) names a file, relative to the declaration's folder: it matches any
    spelling that leads to that file from where the run starts (./tool, ../tool, an absolute path, a name on
    PATH), and the run then executes that very file, so a PATH or folder chosen by the caller cannot put another
    program in its place. A bare name is still compared as written and found on the caller's PATH.
    """
    if given in profile.commands and "/" not in given:
        return None
    target = _file(given, parent_env, cwd)
    for entry in profile.commands:
        declared = os.path.abspath(decl.path.parent / Path(entry).expanduser())
        if "/" in entry and target is not None and _same_program(target, Path(declared)):
            # The declared path, not the resolved file: a virtual environment's python is a link that must stay one.
            return declared
    allowed = ", ".join(profile.commands)
    where = f" ({target.resolve()})" if target is not None and str(target) != given else ""
    raise DeclarationError(f"{decl.path}: profile {profile.name!r} runs only {allowed}, not {given!r}{where}")


def _file(given: str, parent_env: Mapping[str, str], cwd: Path) -> Path | None:
    if "/" in given:
        path = cwd / Path(given).expanduser()
        return path if path.is_file() else None
    found = shutil.which(given, path=parent_env.get("PATH", os.defpath))
    return Path(found) if found else None


def _same_program(given: Path, declared: Path) -> bool:
    """The same path, or links to the same file under the same name.

    Not just the same file: a multi-call binary (BusyBox, uutils coreutils) is one file under many names, and what it
    does depends on the name, so /usr/bin/env must not match a declared /usr/bin/yes.
    """
    if os.path.abspath(given) == os.path.abspath(declared):
        return True
    return given.name == declared.name and os.path.realpath(given) == os.path.realpath(declared)
