"""Running one command under a profile."""

from __future__ import annotations

import glob
import os
import select
import signal
import subprocess
import sys
import threading
import time
from collections.abc import Callable, Collection, Iterator, Mapping, Sequence
from contextlib import contextmanager, suppress
from pathlib import Path
from typing import BinaryIO

from secret_run import changes, homes, index, processes, tempfiles
from secret_run.declaration import Declaration, DeclarationError, Linger, Profile
from secret_run.environment import build_env
from secret_run.matching import MIN_LENGTH, Finder, forms, normalize
from secret_run.redact import Redactor
from secret_run.scan import scan, stamps
from secret_run.source import CommandSource, FetchError

EXIT_FOUND = 86
HOOK_SECONDS = 10 * 60
# Less than the hook's REFUSE_SECONDS, so that it refuses commands for as long as a run with secrets goes on.
USE_SECONDS = 60
# How long to wait, after the command has ended, for what it started in the background.
GRACE_SECONDS = 5
STOP_SECONDS = 2
FORWARDED_SIGNALS = (signal.SIGINT, signal.SIGTERM, signal.SIGHUP, signal.SIGQUIT)


def fetch_secrets(decl: Declaration, profile: Profile) -> dict[str, bytes]:
    """The value of each secret of the profile; a value too short to be looked for stops the run unless allowed."""
    values = {}
    for name in profile.secrets:
        secret = decl.secrets[name]
        try:
            source = CommandSource(secret.source, decl.sources[secret.source])
            values[name] = source.fetch(secret.ref, secret.binary, secret.decode)
        except FetchError as e:
            raise FetchError(f"secret {name}: {e}") from None
        if not forms(values[name]):
            if not secret.allow_short:
                raise FetchError(
                    f"secret {name} is shorter than {MIN_LENGTH} bytes, so it could be neither redacted nor looked for;"
                    " declare allow_short = true to pass it anyway"
                )
            sys.stderr.write(f"secret-run: {name} is shorter than {MIN_LENGTH} bytes, so it is not redacted or looked for\n")
    return values


def run(
    decl: Declaration,
    profile: Profile,
    command: Sequence[str],
    parent_env: Mapping[str, str],
    files: Collection[str] = (),
    program: str | None = None,
) -> int:
    base = tempfiles.base_dir()
    tempfiles.remove_abandoned(base)
    if profile.secrets and "CLAUDECODE" in parent_env:
        _check_hook(decl)
    home = homes.Home(decl, profile) if profile.own_home else None
    values = fetch_secrets(decl, profile)
    if values:
        try:
            index.record(values)
        except (OSError, index.StateError) as e:
            sys.stderr.write(f"secret-run: the hook will not find these secrets, as their index could not be written: {e}\n")
        _note_use()
    needles = {name: forms(value) for name, value in values.items()}
    started = scan_start()
    folders = homes.folders(decl, profile)
    earlier = stamps(folders, started, skip=base) if needles else {}
    mark = changes.mark() if needles else None

    def report() -> list[tuple[str, str]]:
        """Say where each secret was found in the files, and return those that are not where the profile expects it."""
        if not needles:
            return []
        elsewhere = changes.changed(changes.places(decl.path), mark, skip=[base])
        found = scan(folders, started, needles, skip=base, unchanged=earlier, more=elsewhere)
        expected = {os.path.realpath(file) for pattern in profile.expected for file in glob.glob(str(pattern), recursive=True)}
        for secret, place in [(secret, place) for secret, file, place in found if os.path.realpath(file) in expected]:
            sys.stderr.write(f"secret-run: {secret} is in {place}, where the profile expects it\n")
        written = [(secret, place) for secret, file, place in found if os.path.realpath(file) not in expected]
        for secret, place in written:
            sys.stderr.write(f"secret-run: {secret} was written to {place}\n")
        return written

    def after_a_kill(pid: int, own_group: bool) -> None:
        if not own_group:
            with suppress(ProcessLookupError):
                os.kill(pid, signal.SIGTERM)
        _end_what_it_left(command[0], pid if own_group else None, Finder(needles), started, "stop", grace=0)
        tempfiles.remove_abandoned(base)
        if home:
            home.remove_placed()
        sys.stderr.write(f"secret-run: was killed before {command[0]} ended, which was then stopped\n")
        report()

    guard = _Guard(after_a_kill) if needles else None
    try:
        exit_code, _ = execute(decl, profile, command, parent_env, files, values, needles, base, program, guard, home)
        if report():
            sys.stderr.write(f"secret-run: exiting with {EXIT_FOUND}; {command[0]} exited with {exit_code}\n")
            return EXIT_FOUND
        return exit_code
    finally:
        if guard:
            guard.done()
        if values:
            _note_use()


def _check_hook(decl: Declaration) -> None:
    heard = index.last_heard()
    if heard is not None and time.time() - heard < HOOK_SECONDS:
        return
    missing = (
        "Claude Code runs this, but `secret-run hook` has not run before a tool in the last 10 minutes,"
        " so output of a failed call or a Monitor is not redacted (see the README)"
    )
    if decl.require_hook:
        raise DeclarationError(f"{missing}; the declaration requires it")
    sys.stderr.write(f"secret-run: warning: {missing}\n")


class _Guard:
    """A process of its own that, if secret-run is killed during the run, stops the command and ends the run instead."""

    def __init__(self, after_a_kill: Callable[[int, bool], None]):
        read, self._write = os.pipe()
        self.pid = os.fork()
        if self.pid:
            os.close(read)
            return
        try:
            os.close(self._write)
            _watch(read, after_a_kill)
        except Exception as e:
            sys.stderr.write(f"secret-run: was killed, and then could not end the run: {e}\n")
        finally:
            os._exit(0)

    def started(self, pid: int, own_group: bool) -> None:
        with suppress(BrokenPipeError):
            os.write(self._write, b"%d %d started" % (pid, own_group))

    def done(self) -> None:
        with suppress(BrokenPipeError):
            os.write(self._write, b" done")
        os.close(self._write)
        with suppress(ChildProcessError):
            os.waitpid(self.pid, 0)


def _watch(told_by: int, after_a_kill: Callable[[int, bool], None]) -> None:
    # Not in the caller's process group or session: a caller that kills secret-run often kills the whole group.
    os.setsid()
    null = os.open(os.devnull, os.O_RDWR)
    os.dup2(null, 0)
    os.dup2(null, 1)
    told = b""
    while True:
        if not select.select([told_by], [], [], USE_SECONDS)[0]:
            _note_use()
            continue
        if not (chunk := os.read(told_by, 64)):
            break
        told += chunk
    if told.endswith(b" started"):
        pid, own_group, _ = told.split()
        after_a_kill(int(pid), own_group == b"1")


def _note_use() -> None:
    with suppress(OSError, index.StateError):
        index.used()


def scan_start() -> float:
    """Now, one second early, for file systems that keep modification times in whole seconds."""
    return time.time() - 1


def execute(
    decl: Declaration,
    profile: Profile,
    command: Sequence[str],
    parent_env: Mapping[str, str],
    files: Collection[str],
    values: Mapping[str, bytes],
    needles: Mapping[str, list[bytes]],
    base: Path,
    program: str | None = None,
    guard: _Guard | None = None,
    home: homes.Home | None = None,
) -> tuple[int, dict[str, set[str]]]:
    """Start the command, or the program for its first word, with each value in its environment or in a file."""
    run_dir = None
    try:
        env_values, paths, stdin = {}, {}, None
        for name, value in values.items():
            secret = decl.secrets[name]
            if secret.place:
                home.place(secret.place, value)
            elif name in files or secret.as_file:
                run_dir = run_dir or tempfiles.RunDir(base)
                path = str(run_dir.write(name + secret.suffix, value))
                if name in files:
                    paths[name] = path
                else:
                    env_values[secret.env] = path
            elif secret.stdin:
                stdin = value
            elif b"\0" in value:
                raise FetchError(f"secret {name} contains a NUL byte, which an environment variable cannot hold")
            else:
                env_values[secret.env] = os.fsdecode(value)
        argv = [command[0], *(_fill_paths(arg, paths) for arg in command[1:])]
        env = build_env(parent_env, profile.passthrough, env_values) | (home.env() if home else {})
        return start_and_wait(argv, env, needles, program, stdin, profile.linger, guard)
    finally:
        if run_dir:
            run_dir.remove()
        if home:
            home.remove_placed()


def _fill_paths(arg: str, paths: Mapping[str, str]) -> str:
    for name, path in paths.items():
        arg = arg.replace("{" + name + "}", path)
    return arg


def start_and_wait(
    argv: Sequence[str],
    env: Mapping[str, str],
    needles: Mapping[str, list[bytes]],
    program: str | None = None,
    stdin: bytes | None = None,
    linger: Linger = "stop",
    guard: _Guard | None = None,
) -> tuple[int, dict[str, set[str]]]:
    """The exit status, and the secrets redacted from stdout and stderr; with no secrets the command keeps the terminal."""
    pipe = subprocess.PIPE if needles else None
    # Not in a terminal's foreground: a command outside that group is stopped when it reads the terminal.
    own_group = not _in_the_foreground_of_a_terminal()
    if needles:
        processes.adopt_orphans()
    started = time.time()
    try:
        group = 0 if own_group else None
        # The checked file, not argv[0] looked up again: the caller's PATH could lead elsewhere by the time it starts.
        child = subprocess.Popen(
            argv,
            executable=program,
            env=env,
            stdin=None if stdin is None else subprocess.PIPE,
            stdout=pipe,
            stderr=pipe,
            process_group=group,
        )
    except FileNotFoundError:
        sys.stderr.write(f"secret-run: {argv[0]}: command not found\n")
        return 127, {}
    except OSError as e:
        sys.stderr.write(f"secret-run: {argv[0]}: {e.strerror}\n")
        return 126, {}
    if guard:
        guard.started(child.pid, own_group)
    streams = {"stdout": (child.stdout, 1), "stderr": (child.stderr, 2)}
    redactors = {name: Redactor(needles) for name, (stream, _) in streams.items() if stream is not None}
    relays = [
        threading.Thread(target=_relay, args=(*streams[name], redactor), daemon=True) for name, redactor in redactors.items()
    ]
    if stdin is not None:
        relays.append(threading.Thread(target=_write_and_close, args=(child.stdin, stdin), daemon=True))
    for relay in relays:
        relay.start()
    with _forwarding_signals(child, own_group):
        returncode = child.wait()
        # Not without secrets: nothing is looked for afterwards, and nothing holds a value.
        if needles:
            helpers = {guard.pid} if guard else set()
            _end_what_it_left(argv[0], child.pid if own_group else None, Finder(needles), started, linger, helpers)
    for relay in relays:
        relay.join(STOP_SECONDS)
    return exit_status(returncode), {name: redactor.found for name, redactor in redactors.items()}


def _end_what_it_left(
    command: str,
    pgid: int | None,
    finder: Finder,
    since: float,
    linger: Linger,
    helpers: Collection[int] = (),
    grace: float = GRACE_SECONDS,
) -> None:
    """Wait for what the command left running, then stop it unless the profile keeps it."""
    deadline = time.monotonic() + grace
    while (left := _left_running(pgid, finder, since, helpers)) is not None and time.monotonic() < deadline:
        time.sleep(0.1)
    if left is None:
        return
    found = ", ".join(f"{p.name} (pid {p.pid}{', holding ' + ', '.join(sorted(n)) if n else ''})" for p, n in left.items())
    found = found or "what it started"
    if linger == "keep":
        sys.stderr.write(
            f"secret-run: {found} still running {grace:g} s after {command} ended, which the profile allows;"
            " files written after this are not looked at\n"
        )
        return
    for signum in (signal.SIGTERM, signal.SIGKILL):
        _signal(pgid, left, signum)
        stop_by = time.monotonic() + STOP_SECONDS
        while (left := _left_running(pgid, finder, since, helpers)) is not None and time.monotonic() < stop_by:
            time.sleep(0.05)
        if left is None:
            break
    sys.stderr.write(f"secret-run: stopped {found}, still running {grace:g} s after {command} ended\n")


def _left_running(
    pgid: int | None, finder: Finder, since: float, helpers: Collection[int]
) -> dict[processes.Process, set[str]] | None:
    """What is left of the command's process group, and what it started elsewhere that holds a value; None if nothing."""
    _reap()
    me = os.getpid()
    holding = {}
    for proc in processes.running():
        started_here = proc.pgid == pgid or proc.ppid == me or (proc.ppid == 1 and proc.started >= since - 1)
        # Not every process that holds a value: another run of the same secrets has its own, which it waits for.
        if started_here and proc.pid != me and proc.pid not in helpers:
            data = processes.held(proc.pid)
            holding[proc] = finder.names_in(data, normalize(data))
    left = {proc: names for proc, names in holding.items() if names or proc.pgid == pgid}
    if pgid is not None and not left and _group_alive(pgid):
        return {}
    return left or None


def _signal(pgid: int | None, left: Mapping[processes.Process, set[str]], signum: int) -> None:
    targets = [(os.killpg, pgid)] if pgid is not None else []
    for proc in left:
        targets.append((os.kill, proc.pid))
    for send, pid in targets:
        with suppress(ProcessLookupError, PermissionError):
            send(pid, signum)


def _reap() -> None:
    # Not left to init: on Linux what the command leaves behind is adopted by this process, and must not stay a zombie.
    with suppress(ChildProcessError):
        while os.waitpid(-1, os.WNOHANG)[0] > 0:
            pass


def _group_alive(pgid: int) -> bool:
    try:
        os.killpg(pgid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        pass
    return True


def _in_the_foreground_of_a_terminal() -> bool:
    try:
        tty = os.open("/dev/tty", os.O_RDONLY)
    except OSError:
        return False
    try:
        return os.tcgetpgrp(tty) == os.getpgrp()
    except OSError:
        return False
    finally:
        os.close(tty)


@contextmanager
def _forwarding_signals(child: subprocess.Popen, own_group: bool) -> Iterator[None]:
    def forward(signum: int, _frame) -> None:
        with suppress(ProcessLookupError):
            if own_group:
                os.killpg(child.pid, signum)
            # Not the others: the terminal already sends them to its whole group, and a second SIGINT often means "quit now".
            elif signum == signal.SIGTERM:
                child.send_signal(signum)

    previous = {signum: signal.signal(signum, forward) for signum in FORWARDED_SIGNALS}
    try:
        yield
    finally:
        for signum, handler in previous.items():
            signal.signal(signum, handler)


def _relay(stream: BinaryIO, fd: int, redactor: Redactor) -> None:
    try:
        while chunk := os.read(stream.fileno(), 65536):
            write_all(fd, redactor.feed(chunk))
        write_all(fd, redactor.flush())
    except BrokenPipeError:
        pass  # Closing our end below gives the command the same broken pipe it would get without us.
    finally:
        stream.close()


def _write_and_close(stream: BinaryIO, data: bytes) -> None:
    # Not written before the relays start: with a command that reads it while it prints, or never, a full pipe blocks both.
    with suppress(BrokenPipeError):
        try:
            stream.write(data)
        finally:
            stream.close()


def write_all(fd: int, data: bytes) -> None:
    view = memoryview(data)
    while view:
        view = view[os.write(fd, view) :]


def exit_status(returncode: int) -> int:
    return 128 - returncode if returncode < 0 else returncode
