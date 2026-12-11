"""Looking for secrets in the files that changed while a command ran, inside .gz and .zip files too."""

from __future__ import annotations

import gzip
import os
import stat
import sys
import zipfile
import zlib
from collections.abc import Iterable, Iterator, Mapping
from itertools import chain
from pathlib import Path
from typing import BinaryIO

from secret_run.matching import Finder, normalize, unfinished

CHUNK = 1 << 20

Stamps = dict[tuple[int, int], tuple[int, int, int]]


def outermost(folders: Iterable[Path]) -> list[Path]:
    """The folders, without those inside another of them, which would be looked at twice."""
    unique = {folder.resolve() for folder in folders}
    return sorted(folder for folder in unique if not any(parent in unique for parent in folder.parents))


def stamps(dirs: Iterable[Path], since: float, skip: Path) -> Stamps:
    """The files under dirs that changed at or after since, as they are now; scan leaves them out while they stay so."""
    return {(info.st_dev, info.st_ino): _stamp(info) for _, info in _changed(dirs, since, skip)}


def scan(
    dirs: Iterable[Path],
    since: float,
    needles: Mapping[str, list[bytes]],
    skip: Path,
    unchanged: Stamps,
    more: Iterable[tuple[str, os.stat_result]] = (),
) -> list[tuple[str, str, str]]:
    """(secret, file, place in it) for each secret found in a regular file under dirs that changed at or after since, or in more."""
    found, finder, seen = [], Finder(needles), set()
    for top in dirs:
        if not top.is_dir():
            sys.stderr.write(f"secret-run: {top} is not a folder, so nothing was looked at in it\n")
    for path, info in chain(_changed(dirs, since, skip), more):
        file = (info.st_dev, info.st_ino)
        if file in seen or unchanged.get(file) == _stamp(info):
            continue
        seen.add(file)
        try:
            found += [(secret, path, place) for secret, place in _search_file(path, finder)]
        except FileNotFoundError:
            continue
        except (OSError, zipfile.BadZipFile, RuntimeError, NotImplementedError) as e:
            sys.stderr.write(f"secret-run: could not look inside {path}: {e}\n")
    return found


def _changed(dirs: Iterable[Path], since: float, skip: Path) -> Iterator[tuple[str, os.stat_result]]:
    for top in dirs:
        for base, subdirs, files in os.walk(top):
            subdirs[:] = [d for d in subdirs if Path(base, d) != skip]
            for name in files:
                path = os.path.join(base, name)
                try:
                    info = os.lstat(path)
                except FileNotFoundError:
                    continue
                except OSError as e:
                    sys.stderr.write(f"secret-run: could not look inside {path}: {e}\n")
                    continue
                # Symlinks and FIFOs are skipped: a FIFO blocks on open, and a link can lead anywhere.
                if stat.S_ISREG(info.st_mode) and max(info.st_mtime, info.st_ctime) >= since:
                    yield path, info


def _stamp(info: os.stat_result) -> tuple[int, int, int]:
    return info.st_mtime_ns, info.st_ctime_ns, info.st_size


def _search_file(path: str, finder: Finder) -> list[tuple[str, str]]:
    with open(path, "rb") as f:
        magic = f.read(4)
        f.seek(0)
        if magic.startswith(b"\x1f\x8b"):
            with gzip.GzipFile(fileobj=f) as g:
                return [(secret, f"{path} (gzip)") for secret in _search(g, finder)]
        if magic == b"PK\x03\x04":
            found = []
            with zipfile.ZipFile(f) as z:
                for member in z.infolist():
                    with z.open(member) as m:
                        found += [(secret, f"{path}!{member.filename}") for secret in _search(m, finder)]
            return found
        return [(secret, path) for secret in _search(f, finder)]


def _search(stream: BinaryIO, finder: Finder) -> list[str]:
    overlap = max(finder.longest - 1, 0)
    found, tail, normalized_tail, unfinished_escape = set(), b"", b"", b""
    try:
        while chunk := stream.read(CHUNK):
            data, unread = tail + chunk, unfinished_escape + chunk
            unfinished_escape = unread[len(unread) - unfinished(unread) :]
            normalized = normalized_tail + normalize(unread[: len(unread) - len(unfinished_escape)])
            found |= finder.names_in(data, normalized)
            tail = data[max(len(data) - overlap, 0) :]
            normalized_tail = normalized[max(len(normalized) - overlap, 0) :]
    except (OSError, EOFError, zlib.error):
        pass  # A file cut short, being written or broken, is searched as far as it can be read.
    return sorted(found | finder.names_in(b"", normalized_tail + normalize(unfinished_escape)))
