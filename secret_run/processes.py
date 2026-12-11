"""The processes of this user, and what each holds in its arguments and environment."""

from __future__ import annotations

import ctypes
import functools
import os
import struct
import sys
from contextlib import suppress
from dataclasses import dataclass
from pathlib import Path

_BSD_INFO = struct.Struct("<12I16s32s5Ii2Q")
_PID, _PPID, _UID, _COMM, _PGID, _START_SEC, _START_USEC = 3, 4, 5, 12, 15, 20, 21
_STAT_PPID, _STAT_PGRP, _STAT_STARTTIME = 1, 2, 19
_PROC_PIDTBSDINFO = 3
_PROC_PIDLISTFDS, _FD_INFO, _PROX_FDTYPE_VNODE = 1, struct.Struct("<iI"), 1
# struct vnode_fdinfowithpath: the flags it was opened with first, and the path after struct proc_fileinfo and vnode_info.
_PROC_PIDFDVNODEPATHINFO, _VNODE_PATH_INFO_SIZE, _PATH_AT, _FWRITE = 2, 1200, 176, 0x2
_CTL_KERN, _KERN_ARGMAX, _KERN_PROCARGS2 = 1, 8, 49
_PR_SET_CHILD_SUBREAPER = 36


@dataclass(frozen=True)
class Process:
    pid: int
    ppid: int
    pgid: int
    started: float
    name: str


def running() -> list[Process]:
    """The processes of this user, or none on a system that this does not know how to list."""
    if sys.platform == "darwin":
        return _darwin_processes()
    if sys.platform.startswith("linux"):
        return _linux_processes()
    return []


def held(pid: int) -> bytes:
    """The arguments and environment of a process, or nothing when they cannot be read."""
    if sys.platform == "darwin":
        return _darwin_held(pid)
    parts = []
    for name in ("cmdline", "environ"):
        with suppress(OSError):
            parts.append(Path(f"/proc/{pid}/{name}").read_bytes())
    return b"\0".join(parts)


def open_for_writing() -> set[str]:
    """On macOS, the files that processes of yours have open for writing; elsewhere, none."""
    if sys.platform != "darwin":
        return set()
    libc, found = _libc(), set()
    info = ctypes.create_string_buffer(_VNODE_PATH_INFO_SIZE)
    for proc in _darwin_processes():
        size = libc.proc_pidinfo(proc.pid, _PROC_PIDLISTFDS, ctypes.c_uint64(0), None, 0)
        fds = ctypes.create_string_buffer(max(size, 0) + 32 * _FD_INFO.size)
        size = libc.proc_pidinfo(proc.pid, _PROC_PIDLISTFDS, ctypes.c_uint64(0), fds, len(fds))
        for fd, kind in _FD_INFO.iter_unpack(fds.raw[: max(size, 0)]):
            if kind != _PROX_FDTYPE_VNODE:
                continue
            if libc.proc_pidfdinfo(proc.pid, fd, _PROC_PIDFDVNODEPATHINFO, info, _VNODE_PATH_INFO_SIZE) != _VNODE_PATH_INFO_SIZE:
                continue
            if struct.unpack_from("<I", info.raw)[0] & _FWRITE:
                found.add(os.fsdecode(info.raw[_PATH_AT:].split(b"\0", 1)[0]))
    return found


def adopt_orphans() -> None:
    """On Linux, become the parent of what the command's processes leave behind, so that it can be told apart."""
    if sys.platform.startswith("linux"):
        with suppress(OSError, AttributeError):
            _libc().prctl(_PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0)


@functools.cache
def _libc() -> ctypes.CDLL:
    return ctypes.CDLL(None, use_errno=True)


def _darwin_processes() -> list[Process]:
    libc = _libc()
    count = libc.proc_listallpids(None, 0)
    pids = (ctypes.c_int * (max(count, 0) + 64))()
    count = libc.proc_listallpids(pids, ctypes.sizeof(pids))
    info = ctypes.create_string_buffer(_BSD_INFO.size)
    found = []
    for pid in pids[: max(count, 0)]:
        if libc.proc_pidinfo(pid, _PROC_PIDTBSDINFO, ctypes.c_uint64(0), info, _BSD_INFO.size) != _BSD_INFO.size:
            continue
        fields = _BSD_INFO.unpack(info.raw)
        if fields[_UID] == os.getuid():
            name = fields[_COMM].split(b"\0")[0].decode(errors="replace")
            started = fields[_START_SEC] + fields[_START_USEC] / 1e6
            found.append(Process(fields[_PID], fields[_PPID], fields[_PGID], started, name))
    return found


def _darwin_held(pid: int) -> bytes:
    size = ctypes.c_size_t(_darwin_argmax())
    buffer = ctypes.create_string_buffer(size.value)
    mib = (ctypes.c_int * 3)(_CTL_KERN, _KERN_PROCARGS2, pid)
    if _libc().sysctl(mib, 3, buffer, ctypes.byref(size), None, 0) != 0:
        return b""
    return buffer.raw[: size.value]


@functools.cache
def _darwin_argmax() -> int:
    value, size = ctypes.c_int(), ctypes.c_size_t(ctypes.sizeof(ctypes.c_int))
    mib = (ctypes.c_int * 2)(_CTL_KERN, _KERN_ARGMAX)
    if _libc().sysctl(mib, 2, ctypes.byref(value), ctypes.byref(size), None, 0) != 0:
        return 1 << 20
    return value.value


def _linux_processes() -> list[Process]:
    with open("/proc/stat", "rb") as f:
        boot = next(int(line.split()[1]) for line in f if line.startswith(b"btime "))
    tick = os.sysconf("SC_CLK_TCK")
    found = []
    for entry in os.listdir("/proc"):
        if not entry.isdigit():
            continue
        try:
            if os.stat(f"/proc/{entry}").st_uid != os.getuid():
                continue
            stat = Path(f"/proc/{entry}/stat").read_bytes()
        except OSError:
            continue
        # Not split() alone: the name in parentheses may itself hold spaces and parentheses.
        name, fields = stat[stat.find(b"(") + 1 : stat.rfind(b")")], stat[stat.rfind(b")") + 2 :].split()
        started = boot + int(fields[_STAT_STARTTIME]) / tick
        found.append(Process(int(entry), int(fields[_STAT_PPID]), int(fields[_STAT_PGRP]), started, name.decode(errors="replace")))
    return found
