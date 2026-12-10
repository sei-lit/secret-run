"""The declaration file: which secrets exist, how to read them, and which profile gets which."""

from __future__ import annotations

import re
import tomllib
from dataclasses import dataclass
from pathlib import Path

from secret_run.source import DECODINGS, CommandSource

FILE_NAME = "secrets.toml"
VERSION = 1
RESERVED_PROFILES = frozenset({"check", "canary", "hook"})
_ENV_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_PROFILE_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]*")


class DeclarationError(Exception):
    pass


@dataclass(frozen=True)
class Secret:
    name: str
    ref: str
    source: str
    as_file: bool


@dataclass(frozen=True)
class Profile:
    name: str
    secrets: tuple[str, ...]
    scan: tuple[Path, ...]
    commands: tuple[str, ...]


@dataclass(frozen=True)
class Declaration:
    path: Path
    passthrough: tuple[str, ...]
    sources: dict[str, CommandSource]
    secrets: dict[str, Secret]
    profiles: dict[str, Profile]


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
    _keys(data, "the top level", {"version", "passthrough", "default_source", "sources", "secrets", "profiles"}, {"version"})
    version = data["version"]
    if type(version) is not int or version != VERSION:
        raise DeclarationError(f"version {version!r} is not supported (this secret-run reads version {VERSION})")
    passthrough = _strings(data.get("passthrough", []), "passthrough")
    for name in passthrough:
        _env_name(name, "passthrough")

    sources = {}
    for name, table in _tables(data, "sources"):
        _keys(table, f"sources.{name}", {"command", "decode"}, {"command"})
        command = _strings(table["command"], f"sources.{name}.command")
        if not any("{ref}" in part for part in command[1:]):
            raise DeclarationError(f"sources.{name}.command must pass {{ref}} in one of its arguments")
        decode = table.get("decode")
        if decode is not None and decode not in DECODINGS:
            raise DeclarationError(f"sources.{name}.decode must be one of {', '.join(sorted(DECODINGS))}, not {decode!r}")
        sources[name] = CommandSource(name, command, decode)
    default_source = data.get("default_source")
    if default_source is not None and default_source not in sources:
        raise DeclarationError(f"default_source {default_source!r} is not in [sources]")

    secrets = {}
    for name, table in _tables(data, "secrets"):
        where = f"secrets.{name}"
        _env_name(name, where)
        if name in passthrough:
            raise DeclarationError(f"{where} is also in passthrough, so the parent's copy could reach any command")
        _keys(table, where, {"ref", "source", "as_file"}, {"ref"})
        source = table.get("source", default_source)
        if source is None:
            raise DeclarationError(f"{where} has no source and there is no default_source")
        if source not in sources:
            raise DeclarationError(f"{where}.source {source!r} is not in [sources]")
        as_file = table.get("as_file", False)
        if not isinstance(as_file, bool):
            raise DeclarationError(f"{where}.as_file must be true or false")
        secrets[name] = Secret(name, _string(table["ref"], f"{where}.ref"), source, as_file)

    profiles = {}
    for name, table in _tables(data, "profiles"):
        where = f"profiles.{name}"
        if not _PROFILE_NAME.fullmatch(name) or name in RESERVED_PROFILES:
            raise DeclarationError(f"{where}: {name!r} cannot be a profile name")
        _keys(table, where, {"secrets", "scan", "commands"}, set())
        names = _strings(table.get("secrets", []), f"{where}.secrets")
        for secret in names:
            if secret not in secrets:
                raise DeclarationError(f"{where}.secrets names {secret!r}, which is not in [secrets]")
        scan = tuple(path.parent / Path(d).expanduser() for d in _strings(table.get("scan", []), f"{where}.scan"))
        commands = _strings(table.get("commands", []), f"{where}.commands")
        if names and not commands:
            raise DeclarationError(f"{where} has secrets, so it must list the commands that may receive them")
        profiles[name] = Profile(name, names, scan, commands)

    return Declaration(path, passthrough, sources, secrets, profiles)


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


def _string(value, where: str) -> str:
    if not isinstance(value, str) or not value:
        raise DeclarationError(f"{where} must be a non-empty string")
    return value


def _strings(value, where: str) -> tuple[str, ...]:
    if not isinstance(value, list):
        raise DeclarationError(f"{where} must be a list of strings")
    return tuple(_string(item, where) for item in value)


def _env_name(name: str, where: str) -> None:
    if not _ENV_NAME.fullmatch(name):
        raise DeclarationError(f"{where}: {name!r} is not a valid environment variable name")
