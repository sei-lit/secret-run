"""The record of file changes that macOS keeps (FSEvents), read by a process of its own.

Not in secret-run's own process: a child forked without exec, such as the guard of a run, cannot use CoreFoundation
once its parent has loaded it.
"""

from __future__ import annotations

import ctypes
import os
import shutil
import sys
import tempfile
import threading
from collections.abc import Callable
from pathlib import Path

# Not the changes since the start alone: the system records a change made within seconds of an earlier change to the
# same file under that earlier change.
EARLIER_SECONDS = 120
WAIT_SECONDS = 120
END_SECONDS = 5
_UTF8 = 0x08000100
_FILE_EVENTS, _NO_DEFER = 0x10, 0x02
_HISTORY_DONE = 0x10
_LOST = 0x1 | 0x2 | 0x4 | 0x8  # folders to look through again, changes dropped, ids wrapped
_DROPPED_HERE = 0x1 | 0x2  # the system had the change, but this process did not take it in time
_AFTER_EVERY_CHANGE = 2**64 - 1
_CALLBACK = ctypes.CFUNCTYPE(
    None,
    ctypes.c_void_p,
    ctypes.c_void_p,
    ctypes.c_size_t,
    ctypes.POINTER(ctypes.c_char_p),
    ctypes.POINTER(ctypes.c_uint32),
    ctypes.POINTER(ctypes.c_uint64),
)

# Never freed: the system may call one after its stream is stopped, and the process then crashes.
_callbacks = []


def main(args: list[str]) -> int:
    """`now` prints the id of the latest change; `since ID TIME ROOT...` prints, NUL-separated, a kind and a path for each change."""
    libraries = _load()
    services = libraries[0]
    if args[0] == "now":
        print(services.FSEventsGetCurrentEventId())
        return 0
    start, began, roots = int(args[1]), float(args[2]), args[3:]
    # Unix time, not the CFAbsoluteTime that the header names: given that, the macOS this was tried on returned 0.
    earlier = services.FSEventsGetLastEventIdForDeviceBeforeTime(os.stat(roots[0]).st_dev, began - EARLIER_SECONDS)
    since = earlier if 0 < earlier <= start else start
    folder, end_file, end = None, b"", _AFTER_EVERY_CHANGE
    try:
        folder = tempfile.mkdtemp(prefix="secret-run-")
        end_file, end = _mark_the_end(libraries, folder)
    except OSError as e:
        sys.stderr.write(f"secret-run: could not tell which file changes came after the command ended, so any that the system dropped are reported: {e}\n")
    out, done, reached_the_end, dropped_later = sys.stdout.buffer, threading.Event(), threading.Event(), []

    def heard(path: bytes, flags: int, change: int) -> None:
        if flags & _HISTORY_DONE:
            done.set()
        elif flags & _LOST == _DROPPED_HERE and change > end:
            dropped_later.append(path)
        else:
            if path == end_file and change <= end:
                reached_the_end.set()
            out.write((b"lost\0" if flags & _LOST else b"path\0") + path + b"\0")

    finished = _listen(libraries, roots, since, heard, done, WAIT_SECONDS)
    if folder:
        shutil.rmtree(folder, ignore_errors=True)
    if finished is None:
        return 1
    # On a busy Mac, what other programs change while this reads is dropped in most runs. The id of a drop is not that of the
    # first change dropped, so one that began before the end is told by the change to end_file, which is then missing too.
    if not reached_the_end.is_set():
        out.write(b"".join(b"lost\0" + path + b"\0" for path in dropped_later))
    out.write(b"" if finished else b"unfinished\0\0")
    out.flush()
    return 0


def _mark_the_end(libraries: tuple[ctypes.CDLL, ctypes.CDLL, ctypes.CDLL], folder: str) -> tuple[bytes, int]:
    """Makes a file in folder. Its path and the id of that change, which is larger than that of each change made before."""
    # Not FSEventsGetCurrentEventId: it does not count a change that the system has yet to take from the kernel.
    file, ids, done = Path(folder).resolve() / "end", [], threading.Event()

    def heard(path: bytes, _flags: int, change: int) -> None:
        if path == os.fsencode(file):
            ids.append(change)
            done.set()

    since = libraries[0].FSEventsGetCurrentEventId()
    file.touch()
    _listen(libraries, [str(file.parent)], since, heard, done, END_SECONDS)
    if not ids:
        raise TimeoutError(f"the system did not tell of a new file in {END_SECONDS} seconds")
    return os.fsencode(file), min(ids)


def _listen(
    libraries: tuple[ctypes.CDLL, ctypes.CDLL, ctypes.CDLL],
    roots: list[str],
    since: int,
    heard: Callable[[bytes, int, int], None],
    done: threading.Event,
    seconds: float,
) -> bool | None:
    """Gives heard the path, the flags and the id of each change under roots until done is set. False when time runs out first, None when it cannot start."""
    services, foundation, system = libraries
    lock = threading.Lock()

    def called(_stream, _info, count, paths, flags, ids) -> None:
        with lock:
            for i in range(count):
                heard(paths[i], flags[i], ids[i])

    callback = _CALLBACK(called)
    _callbacks.append(callback)
    names = [foundation.CFStringCreateWithCString(None, os.fsencode(root), _UTF8) for root in roots]
    array = foundation.CFArrayCreate(
        None, (ctypes.c_void_p * len(names))(*names), len(names), ctypes.addressof(ctypes.c_void_p.in_dll(foundation, "kCFTypeArrayCallBacks"))
    )
    stream = services.FSEventStreamCreate(None, callback, None, array, since, 0.0, _FILE_EVENTS | _NO_DEFER)
    services.FSEventStreamSetDispatchQueue(stream, system.dispatch_queue_create(b"secret-run", None))
    if not services.FSEventStreamStart(stream):
        return None
    finished = done.wait(seconds)
    services.FSEventStreamFlushSync(stream)
    services.FSEventStreamStop(stream)
    with lock:
        return finished


def _load() -> tuple[ctypes.CDLL, ctypes.CDLL, ctypes.CDLL]:
    services = ctypes.CDLL("/System/Library/Frameworks/CoreServices.framework/CoreServices")
    foundation = ctypes.CDLL("/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation")
    services.FSEventsGetCurrentEventId.restype = ctypes.c_uint64
    services.FSEventsGetLastEventIdForDeviceBeforeTime.restype = ctypes.c_uint64
    services.FSEventsGetLastEventIdForDeviceBeforeTime.argtypes = [ctypes.c_int32, ctypes.c_double]
    foundation.CFStringCreateWithCString.restype = ctypes.c_void_p
    foundation.CFStringCreateWithCString.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_uint32]
    foundation.CFArrayCreate.restype = ctypes.c_void_p
    foundation.CFArrayCreate.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_long, ctypes.c_void_p]
    services.FSEventStreamCreate.restype = ctypes.c_void_p
    services.FSEventStreamCreate.argtypes = [
        ctypes.c_void_p, _CALLBACK, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_uint64, ctypes.c_double, ctypes.c_uint32
    ]
    services.FSEventStreamSetDispatchQueue.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
    services.FSEventStreamStart.restype = ctypes.c_bool
    for name in ("FSEventStreamStart", "FSEventStreamFlushSync", "FSEventStreamStop"):
        getattr(services, name).argtypes = [ctypes.c_void_p]
    system = ctypes.CDLL(None)
    system.dispatch_queue_create.restype = ctypes.c_void_p
    system.dispatch_queue_create.argtypes = [ctypes.c_char_p, ctypes.c_void_p]
    return services, foundation, system
