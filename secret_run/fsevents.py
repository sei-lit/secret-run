"""The record of file changes that macOS keeps (FSEvents), read by a process of its own.

Not in secret-run's own process: a child forked without exec, such as the guard of a run, cannot use CoreFoundation
once its parent has loaded it.
"""

from __future__ import annotations

import ctypes
import os
import sys
import threading

# Not the changes since the start alone: the system records a change made within seconds of an earlier change to the
# same file under that earlier change.
EARLIER_SECONDS = 120
WAIT_SECONDS = 120
_UTF8 = 0x08000100
_FILE_EVENTS, _NO_DEFER = 0x10, 0x02
_HISTORY_DONE = 0x10
_LOST = 0x1 | 0x2 | 0x4 | 0x8  # folders to look through again, changes dropped, ids wrapped
_CALLBACK = ctypes.CFUNCTYPE(
    None,
    ctypes.c_void_p,
    ctypes.c_void_p,
    ctypes.c_size_t,
    ctypes.POINTER(ctypes.c_char_p),
    ctypes.POINTER(ctypes.c_uint32),
    ctypes.POINTER(ctypes.c_uint64),
)


def main(args: list[str]) -> int:
    """`now` prints the id of the latest change; `since ID TIME ROOT...` prints, NUL-separated, a kind and a path for each change."""
    services, foundation, system = _load()
    if args[0] == "now":
        print(services.FSEventsGetCurrentEventId())
        return 0
    start, began, roots = int(args[1]), float(args[2]), args[3:]
    # Unix time, not the CFAbsoluteTime that the header names: given that, the macOS this was tried on returned 0.
    earlier = services.FSEventsGetLastEventIdForDeviceBeforeTime(os.stat(roots[0]).st_dev, began - EARLIER_SECONDS)
    since = earlier if 0 < earlier <= start else start
    out, done, lock = sys.stdout.buffer, threading.Event(), threading.Lock()

    def heard(_stream, _info, count, paths, flags, _ids) -> None:
        with lock:
            for i in range(count):
                if flags[i] & _HISTORY_DONE:
                    done.set()
                else:
                    out.write(b"lost\0" if flags[i] & _LOST else b"path\0")
                    out.write(paths[i] + b"\0")

    callback = _CALLBACK(heard)
    names = [foundation.CFStringCreateWithCString(None, os.fsencode(root), _UTF8) for root in roots]
    array = foundation.CFArrayCreate(
        None, (ctypes.c_void_p * len(names))(*names), len(names), ctypes.addressof(ctypes.c_void_p.in_dll(foundation, "kCFTypeArrayCallBacks"))
    )
    stream = services.FSEventStreamCreate(None, callback, None, array, since, 0.0, _FILE_EVENTS | _NO_DEFER)
    services.FSEventStreamSetDispatchQueue(stream, system.dispatch_queue_create(b"secret-run", None))
    if not services.FSEventStreamStart(stream):
        return 1
    finished = done.wait(WAIT_SECONDS)
    services.FSEventStreamFlushSync(stream)
    services.FSEventStreamStop(stream)
    with lock:
        out.write(b"" if finished else b"unfinished\0\0")
        out.flush()
    return 0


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
