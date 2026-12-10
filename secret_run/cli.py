"""The command line, which is one of the two things this tool promises to keep stable."""

from __future__ import annotations

import os
import sys
from pathlib import Path

from secret_run import declaration, hook, runner
from secret_run.declaration import DeclarationError
from secret_run.source import FetchError
from secret_run.tempfiles import SecretFileError

USAGE = """\
usage: secret-run <profile> [--file NAME]... -- <command> [args...]
       secret-run check
       secret-run hook
"""
EXIT_NOT_STARTED = 2


class UsageError(Exception):
    pass


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    if args[:1] in (["-h"], ["--help"]):
        sys.stdout.write(USAGE)
        return 0
    if args == ["hook"]:
        return hook.main(sys.stdin.buffer, sys.stdout)
    try:
        if args == ["check"]:
            decl = declaration.load(declaration.find(Path.cwd()))
            print(f"{decl.path}: ok, {len(decl.profiles)} profiles and {len(decl.secrets)} secrets")
            return 0
        profile_name, files, command = parse_run(args)
        decl = declaration.load(declaration.find(Path.cwd()))
        profile = decl.profiles.get(profile_name)
        if profile is None:
            raise DeclarationError(f"{decl.path}: there is no profile {profile_name!r}")
        if profile.commands and command[0] not in profile.commands:
            allowed = ", ".join(profile.commands)
            raise DeclarationError(f"{decl.path}: profile {profile_name!r} runs only {allowed}, not {command[0]!r}")
        for name in files:
            if name not in profile.secrets:
                raise UsageError(f"--file {name}: profile {profile_name!r} does not have the secret {name!r}")
            if not any("{" + name + "}" in arg for arg in command[1:]):
                raise UsageError(f"--file {name}: no argument of the command contains {{{name}}}")
        return runner.run(decl, profile, command, os.environ, files)
    except UsageError as e:
        sys.stderr.write(f"secret-run: {e}\n{USAGE}")
        return EXIT_NOT_STARTED
    except (DeclarationError, FetchError, SecretFileError) as e:
        sys.stderr.write(f"secret-run: {e}\n")
        return EXIT_NOT_STARTED


def parse_run(args: list[str]) -> tuple[str, set[str], list[str]]:
    if "--" not in args:
        raise UsageError("put -- between the profile and the command")
    cut = args.index("--")
    head, command = iter(args[:cut]), args[cut + 1 :]
    profiles, files = [], set()
    for arg in head:
        if arg == "--file":
            files.add(next(head, ""))
        elif arg.startswith("--file="):
            files.add(arg.removeprefix("--file="))
        elif arg.startswith("-"):
            raise UsageError(f"unknown option {arg}")
        else:
            profiles.append(arg)
    if "" in files:
        raise UsageError("--file needs the name of a secret")
    if len(profiles) != 1:
        raise UsageError("give exactly one profile before --")
    if not command:
        raise UsageError("give a command after --")
    return profiles[0], files, command
