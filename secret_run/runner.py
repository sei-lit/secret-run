"""Running one command under a profile."""

from __future__ import annotations

import os
import subprocess
import sys
from collections.abc import Collection, Mapping, Sequence

from secret_run import tempfiles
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
        return start_and_wait(argv, build_env(parent_env, decl.passthrough, env_values))
    finally:
        if run_dir:
            run_dir.remove()


def _fill_paths(arg: str, paths: Mapping[str, str]) -> str:
    for name, path in paths.items():
        arg = arg.replace("{" + name + "}", path)
    return arg


def start_and_wait(argv: Sequence[str], env: Mapping[str, str]) -> int:
    try:
        child = subprocess.Popen(argv, env=env)
    except FileNotFoundError:
        sys.stderr.write(f"secret-run: {argv[0]}: command not found\n")
        return 127
    except OSError as e:
        sys.stderr.write(f"secret-run: {argv[0]}: {e.strerror}\n")
        return 126
    return exit_status(child.wait())


def exit_status(returncode: int) -> int:
    return 128 - returncode if returncode < 0 else returncode
