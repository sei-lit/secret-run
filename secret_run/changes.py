"""The files of yours that changed while a command ran, under your home, in the temporary folder and beside the declaration."""

from __future__ import annotations

import os
import stat
import subprocess
import sys
import tempfile
import time
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from pathlib import Path

from secret_run import fsevents, index, processes

# Left out on macOS: it asks you before a program reads there, it fetches the files from a cloud, they are keychains,
# or it is the system's search index, whose changes the record did not have in trials.
_ASKS_FIRST = (".Trash", "Desktop", "Documents", "Downloads", "Movies", "Music", "Pictures", "Library/Containers")
_ALSO_LEFT_OUT = (
    "Library/Group Containers", "Library/CloudStorage", "Library/Mobile Documents", "Library/Keychains", "Library/Metadata"
)


@dataclass(frozen=True)
class Mark:
    """When the command started, and on macOS the latest change that the system had recorded then."""

    time: float
    change: int | None


def places(declaration: Path) -> list[Path]:
    """Where a command writes without being told to: your home, the temporary folder and the folder of the declaration."""
    return [Path.home(), Path(tempfile.gettempdir()), declaration.parent]


def mark() -> Mark:
    now = time.time()
    if sys.platform != "darwin":
        return Mark(now, None)
    try:
        return Mark(now, int(_ask_the_system(["now"], timeout=10)))
    except (OSError, ValueError, subprocess.SubprocessError) as e:
        sys.stderr.write(f"secret-run: could not read the record of file changes, so files that change under your home and in the temporary folder will not be looked at: {e}\n")
        return Mark(now, None)


def changed(roots: Iterable[Path], since: Mark, skip: Iterable[Path]) -> Iterator[tuple[str, os.stat_result]]:
    """Regular files of yours under roots, except what skip and the system's private folders hold, changed since the mark."""
    roots = [str(root.resolve()) for root in roots]
    home = Path.home().resolve()
    private = [*_ASKS_FIRST, *_ALSO_LEFT_OUT] if sys.platform == "darwin" else []
    left_out = [str(Path(p).resolve()) for p in (*skip, index.state_dir())] + [str(home / p) for p in private]
    if sys.platform != "darwin":
        paths = _walk(roots, left_out)
    else:
        paths = _recorded(roots, since) if since.change is not None else set()
    uid = os.getuid()
    for path in paths:
        if _left_out(path, left_out, roots):
            continue
        try:
            info = os.lstat(path)
        except OSError:
            continue
        if stat.S_ISREG(info.st_mode) and info.st_uid == uid and max(info.st_mtime, info.st_ctime) >= since.time:
            yield path, info


def _left_out(path: str, left_out: list[str], roots: list[str]) -> bool:
    # Not when a root is inside what is left out, such as a declaration in a folder that macOS asks about.
    return any(_within(path, out) and not any(_within(path, r) and _within(r, out) for r in roots) for out in left_out)


def _within(path: str, folder: str) -> bool:
    return path == folder or path.startswith(folder.rstrip("/") + "/")


def _recorded(roots: list[str], since: Mark) -> set[str]:
    """The paths that the system recorded a change of, and the files open for writing, which it records only when closed."""
    # Not after the record is read: a file closed meanwhile is no longer open, and the record may lack that it was closed.
    still_open = {path for path in processes.open_for_writing() if any(_within(path, root) for root in roots)}
    try:
        record = _ask_the_system(["since", str(since.change), repr(since.time), *roots], timeout=fsevents.WAIT_SECONDS + 30).split("\0")
    except (OSError, subprocess.SubprocessError) as e:
        sys.stderr.write(f"secret-run: could not read the record of file changes, so {', '.join(roots)} were not looked at: {e}\n")
        return set()
    paths, incomplete = set(), {}
    for kind, path in zip(record[0::2], record[1::2]):
        if kind == "path":
            paths.add(path)
        else:
            incomplete.update(dict.fromkeys([path] if path else roots))
    if incomplete:
        # Once for all: on a busy Mac the system says this of the home many times in one record.
        sys.stderr.write(f"secret-run: the system did not record every change in {', '.join(incomplete)}, so files there may not have been looked at\n")
    return paths | still_open


def _ask_the_system(args: list[str], timeout: float) -> str:
    package = str(Path(__file__).resolve().parent.parent)
    code = f"import sys; sys.path.insert(0, {package!r}); from secret_run import fsevents; sys.exit(fsevents.main(sys.argv[1:]))"
    done = subprocess.run(
        [sys.executable, "-I", "-c", code, *args],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        check=True,
        timeout=timeout,
    )
    sys.stderr.write(os.fsdecode(done.stderr))
    return os.fsdecode(done.stdout)


def _walk(roots: list[str], left_out: list[str]) -> Iterator[str]:
    """The files under roots, without going into another file system or into what is left out."""
    for top in sorted(set(roots)):
        if any(_within(top, other) for other in roots if other != top):
            continue
        try:
            device = os.stat(top).st_dev
        except OSError:
            continue
        folders = [top]
        while folders:
            try:
                entries = list(os.scandir(folders.pop()))
            except OSError:
                continue
            for entry in entries:
                try:
                    if not entry.is_dir(follow_symlinks=False):
                        yield entry.path
                    elif entry.stat(follow_symlinks=False).st_dev == device and (
                        entry.path not in left_out or any(_within(root, entry.path) for root in roots)
                    ):
                        folders.append(entry.path)
                except OSError:
                    continue
