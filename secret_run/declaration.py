"""The declaration file: which secrets exist, how to read them, and which profile gets which."""

from __future__ import annotations

import re
import tomllib
from dataclasses import dataclass
from pathlib import Path
from typing import Literal, get_args

FILE_NAME = "secrets.toml"
VERSIONS = (1, 2)
RESERVED_PROFILES = frozenset({"check", "canary", "hook"})
_ENV_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_PROFILE_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]*")
_FLAGS = ("as_file", "allow_short", "stdin", "binary")
_SECRET_KEYS = {"ref", "source", "env", "suffix", "decode", "place", *_FLAGS}
Linger = Literal["stop", "keep"]


class DeclarationError(Exception):
    pass


@dataclass(frozen=True)
class Secret:
    name: str
    ref: str
    source: str
    as_file: bool
    allow_short: bool
    env: str
    stdin: bool
    suffix: str
    binary: bool
    decode: str | None
    place: str | None


@dataclass(frozen=True)
class Profile:
    name: str
    secrets: tuple[str, ...]
    scan: tuple[Path, ...]
    commands: tuple[str, ...]
    passthrough: tuple[str, ...]
    expected: tuple[Path, ...]
    linger: Linger
    own_home: bool


@dataclass(frozen=True)
class Declaration:
    path: Path
    passthrough: tuple[str, ...]
    sources: dict[str, tuple[str, ...]]
    secrets: dict[str, Secret]
    profiles: dict[str, Profile]
    require_hook: bool


def find(start: Path) -> Path:
    for directory in (start, *start.parents):
        candidate = directory / FILE_NAME
        if candidate.is_file():
            return candidate
    raise DeclarationError(f"no {FILE_NAME} in {start} or any parent directory")


def load(path: Path) -> Declaration:
    try:
        with path.open("rb") as f:
            data = tomllib.load(f)
        return _parse(path, data)
    except (OSError, tomllib.TOMLDecodeError, DeclarationError) as e:
        raise DeclarationError(f"{path}: {e}") from None


def _parse(path: Path, data: dict) -> Declaration:
    top = {"version", "passthrough", "default_source", "sources", "secrets", "profiles", "require_hook"}
    _keys(data, "the top level", top, {"version"})
    version = data["version"]
    if type(version) is not int or version not in VERSIONS:
        raise DeclarationError(f"version {version!r} is not supported (this secret-run reads versions {', '.join(map(str, VERSIONS))})")
    passthrough = _strings(data.get("passthrough", []), "passthrough")
    for name in passthrough:
        _env_name(name, "passthrough")

    sources = {}
    for name, table in _tables(data, "sources"):
        _keys(table, f"sources.{name}", {"command"}, {"command"})
        command = _strings(table["command"], f"sources.{name}.command")
        if not any("{ref}" in part for part in command[1:]):
            raise DeclarationError(f"sources.{name}.command must pass {{ref}} in one of its arguments")
        sources[name] = command
    default_source = data.get("default_source")
    if default_source is not None and default_source not in sources:
        raise DeclarationError(f"default_source {default_source!r} is not in [sources]")

    secrets = {}
    for name, table in _tables(data, "secrets"):
        where = f"secrets.{name}"
        _env_name(name, where)
        if name in passthrough:
            raise DeclarationError(f"{where} is also in passthrough, so the parent's copy could reach any command")
        _keys(table, where, _SECRET_KEYS, {"ref"})
        source = table.get("source", default_source)
        if source is None:
            raise DeclarationError(f"{where} has no source and there is no default_source")
        if source not in sources:
            raise DeclarationError(f"{where}.source {source!r} is not in [sources]")
        as_file, allow_short, stdin, binary = (_bool(table, key, where) for key in _FLAGS)
        env = _string(table.get("env", name), f"{where}.env")
        _env_name(env, f"{where}.env")
        if env in passthrough:
            raise DeclarationError(f"{where}.env {env!r} is also in passthrough, so the parent's copy could reach any command")
        suffix = _string(table["suffix"], f"{where}.suffix") if "suffix" in table else ""
        if "/" in suffix or "\0" in suffix:
            raise DeclarationError(f"{where}.suffix must not contain / or a NUL byte")
        if stdin and (as_file or "env" in table or suffix):
            raise DeclarationError(f"{where}: stdin = true does not go with as_file, env or suffix")
        decode = table.get("decode")
        if decode not in (None, "base64"):
            raise DeclarationError(f"{where}.decode must be \"base64\", not {decode!r}")
        if decode and binary:
            raise DeclarationError(f"{where}: decode keeps every byte of the decoded value, so binary does not apply")
        place = _place(table["place"], f"{where}.place") if "place" in table else None
        if place and (as_file or stdin or "env" in table or suffix):
            raise DeclarationError(f"{where}: place does not go with as_file, stdin, env or suffix")
        ref = _string(table["ref"], f"{where}.ref")
        secrets[name] = Secret(name, ref, source, as_file, allow_short, env, stdin, suffix, binary, decode, place)

    profiles = {}
    for name, table in _tables(data, "profiles"):
        where = f"profiles.{name}"
        if not _PROFILE_NAME.fullmatch(name) or name in RESERVED_PROFILES:
            raise DeclarationError(f"{where}: {name!r} cannot be a profile name")
        _keys(table, where, {"secrets", "scan", "commands", "passthrough", "expected", "linger", "own_home"}, set())
        names = _strings(table.get("secrets", []), f"{where}.secrets")
        # Not the default in version 1: its profiles were written for commands that find what they keep, such as a login, in your own home.
        own_home = _bool(table, "own_home", where) if "own_home" in table else version >= 2 and bool(names)
        for secret in names:
            if secret not in secrets:
                raise DeclarationError(f"{where}.secrets names {secret!r}, which is not in [secrets]")
        if sum(secrets[secret].stdin for secret in names) > 1:
            raise DeclarationError(f"{where} has more than one secret with stdin = true, but a command has one standard input")
        for secret in names:
            if secrets[secret].place and not own_home:
                raise DeclarationError(f"{where} has {secret}, which is placed in a home, so it must say own_home = true")
        places = [secrets[secret].place for secret in names if secrets[secret].place]
        if len(set(places)) < len(places):
            raise DeclarationError(f"{where} has two secrets placed at the same path")
        variables = [secrets[secret].env for secret in names if not secrets[secret].stdin and not secrets[secret].place]
        if len(set(variables)) < len(variables):
            twice = next(variable for variable in variables if variables.count(variable) > 1)
            raise DeclarationError(f"{where} has two secrets in the variable {twice}")
        scan = tuple(path.parent / Path(d).expanduser() for d in _strings(table.get("scan", []), f"{where}.scan"))
        commands = _strings(table.get("commands", []), f"{where}.commands")
        if names and not commands:
            raise DeclarationError(f"{where} has secrets, so it must list the commands that may receive them")
        more = _strings(table.get("passthrough", []), f"{where}.passthrough")
        for variable in more:
            _env_name(variable, f"{where}.passthrough")
            if variable in secrets or variable in {secret.env for secret in secrets.values()}:
                raise DeclarationError(f"{where}.passthrough has {variable}, the variable of a secret, which the parent could also have")
        expected = tuple(path.parent / Path(p).expanduser() for p in _strings(table.get("expected", []), f"{where}.expected"))
        linger = table.get("linger", "stop")
        if linger not in get_args(Linger):
            raise DeclarationError(f"{where}.linger must be \"stop\" or \"keep\", not {linger!r}")
        profiles[name] = Profile(name, names, scan, commands, (*passthrough, *more), expected, linger, own_home)

    return Declaration(path, passthrough, sources, secrets, profiles, _bool(data, "require_hook", "the top level"))


def _keys(table: dict, where: str, allowed: set[str], required: set[str]) -> None:
    for key in table:
        if key not in allowed:
            raise DeclarationError(f"{where}: unknown key {key!r}")
    missing = sorted(required - table.keys())
    if missing:
        raise DeclarationError(f"{where}: missing key {missing[0]!r}")


def _tables(data: dict, key: str):
    value = data.get(key, {})
    if not isinstance(value, dict) or not all(isinstance(v, dict) for v in value.values()):
        raise DeclarationError(f"[{key}] must contain only tables")
    return value.items()


def _bool(table: dict, key: str, where: str) -> bool:
    value = table.get(key, False)
    if not isinstance(value, bool):
        raise DeclarationError(f"{where}.{key} must be true or false")
    return value


def _string(value, where: str) -> str:
    if not isinstance(value, str) or not value:
        raise DeclarationError(f"{where} must be a non-empty string")
    return value


def _strings(value, where: str) -> tuple[str, ...]:
    if not isinstance(value, list):
        raise DeclarationError(f"{where} must be a list of strings")
    return tuple(_string(item, where) for item in value)


def _place(value, where: str) -> str:
    """The path under the home, from one written as ~/path."""
    path = _string(value, where)
    parts = path.split("/")
    if parts[0] != "~" or len(parts) < 2 or any(part in ("", ".", "..") or "\0" in part for part in parts[1:]):
        raise DeclarationError(f"{where} must be a path under the home, such as \"~/.config/tool/file\", not {path!r}")
    return "/".join(parts[1:])


def _env_name(name: str, where: str) -> None:
    if not _ENV_NAME.fullmatch(name):
        raise DeclarationError(f"{where}: {name!r} is not a valid environment variable name")
