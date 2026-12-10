"""The command line, which is one of the two things this tool promises to keep stable."""

from __future__ import annotations

import os
import sys
from pathlib import Path

from secret_run import declaration, runner
from secret_run.declaration import DeclarationError
from secret_run.source import FetchError

USAGE = """\
usage: secret-run <profile> -- <command> [args...]
       secret-run check
"""
EXIT_NOT_STARTED = 2


class UsageError(Exception):
    pass


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    if args[:1] in (["-h"], ["--help"]):
        sys.stdout.write(USAGE)
        return 0
    try:
        if args == ["check"]:
            decl = declaration.load(declaration.find(Path.cwd()))
            print(f"{decl.path}: ok, {len(decl.profiles)} profiles and {len(decl.secrets)} secrets")
            return 0
        profile_name, command = parse_run(args)
        decl = declaration.load(declaration.find(Path.cwd()))
        profile = decl.profiles.get(profile_name)
        if profile is None:
            raise DeclarationError(f"{decl.path}: there is no profile {profile_name!r}")
        return runner.run(decl, profile, command, os.environ)
    except UsageError as e:
        sys.stderr.write(f"secret-run: {e}\n{USAGE}")
        return EXIT_NOT_STARTED
    except (DeclarationError, FetchError) as e:
        sys.stderr.write(f"secret-run: {e}\n")
        return EXIT_NOT_STARTED


def parse_run(args: list[str]) -> tuple[str, list[str]]:
    if "--" not in args:
        raise UsageError("put -- between the profile and the command")
    cut = args.index("--")
    head, command = args[:cut], args[cut + 1 :]
    if len(head) != 1 or head[0].startswith("-"):
        raise UsageError("give exactly one profile before --")
    if not command:
        raise UsageError("give a command after --")
    return head[0], command
