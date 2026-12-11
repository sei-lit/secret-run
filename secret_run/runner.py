"""Running one command under a profile."""

from __future__ import annotations

import glob
import os
import signal
import subprocess
import sys
import threading
import time
from collections.abc import Collection, Iterator, Mapping, Sequence
from contextlib import contextmanager, suppress
from pathlib import Path
from typing import BinaryIO

from secret_run import index, tempfiles
from secret_run.declaration import Declaration, Profile
from secret_run.environment import build_env
from secret_run.matching import MIN_LENGTH, forms
from secret_run.redact import Redactor
from secret_run.scan import scan, stamps
from secret_run.source import CommandSource, FetchError

EXIT_FOUND = 86
# How long to wait, after the command has ended, for what it started in the background.
GRACE_SECONDS = 5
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
    values = fetch_secrets(decl, profile)
    if values:
        try:
            index.record(values)
        except (OSError, index.StateError) as e:
            sys.stderr.write(f"secret-run: the hook will not find these secrets, as their index could not be written: {e}\n")
    needles = {name: forms(value) for name, value in values.items()}
    started = scan_start()
    earlier = stamps(profile.scan, started, skip=base) if needles else {}
    exit_code, _ = execute(decl, profile, command, parent_env, files, values, needles, base, program)
    found = scan(profile.scan, started, needles, skip=base, unchanged=earlier) if needles else []
    expected = {os.path.realpath(file) for pattern in profile.expected for file in glob.glob(str(pattern), recursive=True)}
    for secret, place in [(secret, place) for secret, file, place in found if os.path.realpath(file) in expected]:
        sys.stderr.write(f"secret-run: {secret} is in {place}, where the profile expects it\n")
    written = [(secret, place) for secret, file, place in found if os.path.realpath(file) not in expected]
    for secret, place in written:
        sys.stderr.write(f"secret-run: {secret} was written to {place}\n")
    if written:
        sys.stderr.write(f"secret-run: exiting with {EXIT_FOUND}; {command[0]} exited with {exit_code}\n")
        return EXIT_FOUND
    return exit_code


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
) -> tuple[int, dict[str, set[str]]]:
    """Start the command, or the program for its first word, with each value in its environment or in a file."""
    run_dir = None
    try:
        env_values, paths, stdin = {}, {}, None
        for name, value in values.items():
            secret = decl.secrets[name]
            if name in files or secret.as_file:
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
        return start_and_wait(argv, build_env(parent_env, profile.passthrough, env_values), needles, program, stdin)
    finally:
        if run_dir:
            run_dir.remove()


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
) -> tuple[int, dict[str, set[str]]]:
    """The exit status, and the secrets redacted from stdout and stderr; with no secrets the command keeps the terminal."""
    pipe = subprocess.PIPE if needles else None
    # Not in a terminal's foreground: a command outside that group is stopped when it reads the terminal.
    own_group = not _in_the_foreground_of_a_terminal()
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
        deadline = time.monotonic() + GRACE_SECONDS
        if own_group and not _group_ended(child.pid, deadline):
            sys.stderr.write(
                f"secret-run: what {argv[0]} started was still running {GRACE_SECONDS} s after it ended;"
                " files written after this are not looked at\n"
            )
    for relay in relays:
        relay.join(max(deadline - time.monotonic(), 0))
    return exit_status(returncode), {name: redactor.found for name, redactor in redactors.items()}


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


def _group_ended(pgid: int, deadline: float) -> bool:
    while time.monotonic() < deadline:
        try:
            os.killpg(pgid, 0)
        except ProcessLookupError:
            return True
        except PermissionError:
            pass
        time.sleep(0.05)
    return False


def _relay(stream: BinaryIO, fd: int, redactor: Redactor) -> None:
    try:
        while chunk := os.read(stream.fileno(), 65536):
            _write_all(fd, redactor.feed(chunk))
        _write_all(fd, redactor.flush())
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


def _write_all(fd: int, data: bytes) -> None:
    view = memoryview(data)
    while view:
        view = view[os.write(fd, view) :]


def exit_status(returncode: int) -> int:
    return 128 - returncode if returncode < 0 else returncode
