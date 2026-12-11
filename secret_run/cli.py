"""The command line, which is one of the two things this tool promises to keep stable."""

from __future__ import annotations

import os
import shutil
import sys
from collections.abc import Mapping
from pathlib import Path

from secret_run import canary, changes, commands, declaration, homes, hook, pipe, runner, setup
from secret_run.declaration import DeclarationError
from secret_run.environment import build_env
from secret_run.setup import SetupError
from secret_run.source import FetchError
from secret_run.tempfiles import SecretFileError

USAGE = """\
usage: secret-run <profile> [--file NAME]... -- <command> [args...]
       secret-run canary <profile> [--file NAME]... [--look-in DIR]... -- <command> [args...]
       secret-run check
       secret-run hook [--no-refuse]
       secret-run setup [--settings FILE] [--write]
       <command> | secret-run redact
"""
EXIT_NOT_STARTED = 2


class UsageError(Exception):
    pass


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    if args[:1] in (["-h"], ["--help"]):
        sys.stdout.write(USAGE)
        return 0
    if args in (["hook"], ["hook", "--no-refuse"]):
        return hook.main(sys.stdin.buffer, sys.stdout, refuse=len(args) == 1)
    if args == ["redact"]:
        return pipe.main(sys.stdin.fileno(), sys.stdout.fileno())
    try:
        if args[:1] == ["setup"] and "--" not in args:
            return setup.run(*parse_setup(args[1:]), os.environ)
        if args == ["check"]:
            decl = declaration.load(declaration.find(Path.cwd()))
            for warning in _warnings(decl, os.environ):
                sys.stderr.write(f"secret-run: warning: {warning}\n")
            print(f"{decl.path}: ok, {len(decl.profiles)} profiles and {len(decl.secrets)} secrets")
            return 0
        is_canary = args[:1] == ["canary"]
        profile_name, files, look_in, command = parse_run(args[1:] if is_canary else args, is_canary)
        decl = declaration.load(declaration.find(Path.cwd()))
        profile = decl.profiles.get(profile_name)
        if profile is None:
            raise DeclarationError(f"{decl.path}: there is no profile {profile_name!r}")
        program = commands.allowed_program(decl, profile, command[0], os.environ, Path.cwd()) if profile.commands else None
        for name in files:
            if name not in profile.secrets:
                raise UsageError(f"--file {name}: profile {profile_name!r} does not have the secret {name!r}")
            if decl.secrets[name].stdin:
                raise UsageError(f"--file {name}: the secret {name!r} goes to the command's standard input")
            if decl.secrets[name].place:
                raise UsageError(f"--file {name}: the secret {name!r} is placed at ~/{decl.secrets[name].place}")
            if not any("{" + name + "}" in arg for arg in command[1:]):
                raise UsageError(f"--file {name}: no argument of the command contains {{{name}}}")
        if is_canary:
            return canary.run(decl, profile, command, os.environ, files, look_in, program)
        return runner.run(decl, profile, command, os.environ, files, program)
    except UsageError as e:
        sys.stderr.write(f"secret-run: {e}\n{USAGE}")
        return EXIT_NOT_STARTED
    except (DeclarationError, FetchError, SecretFileError, SetupError) as e:
        sys.stderr.write(f"secret-run: {e}\n")
        return EXIT_NOT_STARTED


def _warnings(decl: declaration.Declaration, parent_env: Mapping[str, str]) -> list[str]:
    """Places and commands that a profile names but that are not there, which may be misspelled."""
    warnings = []
    for profile in decl.profiles.values():
        path = os.pathsep.join(os.get_exec_path(build_env(parent_env, profile.passthrough, {})))
        warnings += [f"profile {profile.name!r}: scan folder {f} does not exist" for f in profile.scan if not f.is_dir()]
        looked_at = [*homes.folders(decl, profile), *(changes.places(decl.path) if profile.secrets else [])]
        for pattern in profile.expected:
            if not any(pattern.is_relative_to(folder) for folder in looked_at):
                warnings.append(f"profile {profile.name!r}: expected {pattern} is in no scan folder, so nothing is looked for there")
        for command in profile.commands:
            where = f"profile {profile.name!r}: command {command!r}"
            if "/" in command:
                file = commands.declared_file(decl, command)
                warnings += [] if os.access(file, os.X_OK) and file.is_file() else [f"{where} is not a program at {file}"]
            elif (found := shutil.which(command, path=path)) is None:
                warnings.append(f"{where} is not found from here on the PATH it gets")
            else:
                warnings.append(f"{where} runs what the PATH it gets finds first, here {found}; write a path to pin it")
    return warnings


def parse_setup(args: list[str]) -> tuple[Path, bool]:
    rest, settings, write = iter(args), None, False
    for arg in rest:
        option, equals, value = arg.partition("=")
        if arg == "--write":
            write = True
        elif option == "--settings":
            settings = value if equals else next(rest, "")
            if not settings:
                raise UsageError("--settings needs a file")
        else:
            raise UsageError(f"unknown option {arg}")
    return (Path(settings).expanduser() if settings else setup.user_settings(os.environ)), write


def parse_run(args: list[str], is_canary: bool = False) -> tuple[str, set[str], list[Path], list[str]]:
    if "--" not in args:
        raise UsageError("put -- between the profile and the command")
    cut = args.index("--")
    head, command = iter(args[:cut]), args[cut + 1 :]
    profiles, files, look_in = [], [], []
    options = {"--file": files, "--look-in": look_in} if is_canary else {"--file": files}
    for arg in head:
        option, equals, value = arg.partition("=")
        if option in options:
            options[option].append(value if equals else next(head, ""))
        elif arg.startswith("-"):
            raise UsageError(f"unknown option {arg}")
        else:
            profiles.append(arg)
    if "" in files:
        raise UsageError("--file needs the name of a secret")
    if "" in look_in:
        raise UsageError("--look-in needs a folder")
    if len(profiles) != 1:
        raise UsageError("give exactly one profile before --")
    if not command:
        raise UsageError("give a command after --")
    return profiles[0], set(files), [Path(folder).expanduser() for folder in look_in], command
