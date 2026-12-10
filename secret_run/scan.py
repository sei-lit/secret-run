"""Looking for secrets in the files that changed while a command ran, inside .gz and .zip files too."""

from __future__ import annotations

import gzip
import os
import stat
import sys
import zipfile
import zlib
from collections.abc import Iterable, Mapping
from pathlib import Path
from typing import BinaryIO

CHUNK = 1 << 20


def scan(dirs: Iterable[Path], since: float, needles: Mapping[str, list[bytes]], skip: Path) -> list[tuple[str, str]]:
    """(secret, file) for each secret found in a regular file under dirs that changed at or after since."""
    found = []
    for top in dirs:
        for base, subdirs, files in os.walk(top):
            subdirs[:] = [d for d in subdirs if Path(base, d) != skip]
            for name in files:
                path = os.path.join(base, name)
                try:
                    info = os.lstat(path)
                    # Symlinks and FIFOs are skipped: a FIFO blocks on open, and a link can lead anywhere.
                    if stat.S_ISREG(info.st_mode) and max(info.st_mtime, info.st_ctime) >= since:
                        found += _search_file(path, needles)
                except FileNotFoundError:
                    continue
                except (OSError, zipfile.BadZipFile, RuntimeError, NotImplementedError) as e:
                    sys.stderr.write(f"secret-run: could not look inside {path}: {e}\n")
    return found


def _search_file(path: str, needles: Mapping[str, list[bytes]]) -> list[tuple[str, str]]:
    with open(path, "rb") as f:
        magic = f.read(4)
        f.seek(0)
        if magic.startswith(b"\x1f\x8b"):
            with gzip.GzipFile(fileobj=f) as g:
                return [(secret, f"{path} (gzip)") for secret in _search(g, needles)]
        if magic == b"PK\x03\x04":
            found = []
            with zipfile.ZipFile(f) as z:
                for member in z.infolist():
                    with z.open(member) as m:
                        found += [(secret, f"{path}!{member.filename}") for secret in _search(m, needles)]
            return found
        return [(secret, path) for secret in _search(f, needles)]


def _search(stream: BinaryIO, needles: Mapping[str, list[bytes]]) -> list[str]:
    overlap = max((len(form) for forms in needles.values() for form in forms), default=1) - 1
    found, tail = set(), b""
    try:
        while chunk := stream.read(CHUNK):
            data = tail + chunk
            found |= {name for name, forms in needles.items() if any(form in data for form in forms)}
            tail = data[len(data) - overlap :] if overlap else b""
    except (OSError, EOFError, zlib.error):
        pass  # A file cut short, being written or broken, is searched as far as it can be read.
    return sorted(found)
