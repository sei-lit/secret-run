"""Running one command under a profile."""

from __future__ import annotations

import os
import subprocess
import sys
import threading
import time
from collections.abc import Collection, Mapping, Sequence
from typing import BinaryIO

from secret_run import tempfiles
from secret_run.redact import MIN_LENGTH, Redactor, variants
from secret_run.scan import scan

EXIT_FOUND = 86
from secret_run.declaration import Declaration, Profile
from secret_run.environment import build_env
from secret_run.source import CommandSource, FetchError


def fetch_secrets(decl: Declaration, profile: Profile) -> dict[str, bytes]:
    values = {}
    for name in profile.secrets:
        secret = decl.secrets[name]
        try:
            values[name] = CommandSource(secret.source, decl.sources[secret.source]).fetch(secret.ref)
        except FetchError as e:
            raise FetchError(f"secret {name}: {e}") from None
    return values


def run(
    decl: Declaration,
    profile: Profile,
    command: Sequence[str],
    parent_env: Mapping[str, str],
    files: Collection[str] = (),
) -> int:
    base = tempfiles.base_dir()
    tempfiles.remove_abandoned(base)
    values = fetch_secrets(decl, profile)
    needles = {name: variants(value) for name, value in values.items()}
    for name, value in values.items():
        if len(value) < MIN_LENGTH:
            sys.stderr.write(f"secret-run: {name} is shorter than {MIN_LENGTH} bytes, so it is not redacted or looked for\n")
    run_dir = None
    try:
        env_values, paths = {}, {}
        for name, value in values.items():
            if name in files or decl.secrets[name].as_file:
                run_dir = run_dir or tempfiles.RunDir(base)
                path = str(run_dir.write(name, value))
                (paths if name in files else env_values)[name] = path
            elif b"\0" in value:
                raise FetchError(f"secret {name} contains a NUL byte, which an environment variable cannot hold")
            else:
                env_values[name] = os.fsdecode(value)
        argv = [command[0], *(_fill_paths(arg, paths) for arg in command[1:])]
        # One second early, for file systems that keep modification times in whole seconds.
        started = time.time() - 1
        exit_code = start_and_wait(argv, build_env(parent_env, decl.passthrough, env_values), needles)
    finally:
        if run_dir:
            run_dir.remove()
    found = scan(profile.scan, started, needles, skip=base) if needles else []
    for secret, path in found:
        sys.stderr.write(f"secret-run: {secret} was written to {path}\n")
    return EXIT_FOUND if found else exit_code


def _fill_paths(arg: str, paths: Mapping[str, str]) -> str:
    for name, path in paths.items():
        arg = arg.replace("{" + name + "}", path)
    return arg


def start_and_wait(argv: Sequence[str], env: Mapping[str, str], needles: Mapping[str, list[bytes]]) -> int:
    """With no secrets there is nothing to redact, and the command keeps the terminal as its output."""
    pipe = subprocess.PIPE if needles else None
    try:
        child = subprocess.Popen(argv, env=env, stdout=pipe, stderr=pipe)
    except FileNotFoundError:
        sys.stderr.write(f"secret-run: {argv[0]}: command not found\n")
        return 127
    except OSError as e:
        sys.stderr.write(f"secret-run: {argv[0]}: {e.strerror}\n")
        return 126
    relays = [
        threading.Thread(target=_relay, args=(stream, fd, Redactor(needles)), daemon=True)
        for stream, fd in ((child.stdout, 1), (child.stderr, 2))
        if stream is not None
    ]
    for relay in relays:
        relay.start()
    returncode = child.wait()
    for relay in relays:
        relay.join()
    return exit_status(returncode)


def _relay(stream: BinaryIO, fd: int, redactor: Redactor) -> None:
    try:
        while chunk := os.read(stream.fileno(), 65536):
            _write_all(fd, redactor.feed(chunk))
        _write_all(fd, redactor.flush())
    except BrokenPipeError:
        pass  # Closing our end below gives the command the same broken pipe it would get without us.
    finally:
        stream.close()


def _write_all(fd: int, data: bytes) -> None:
    view = memoryview(data)
    while view:
        view = view[os.write(fd, view) :]


def exit_status(returncode: int) -> int:
    return 128 - returncode if returncode < 0 else returncode
