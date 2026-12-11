"""A run with fake values, which records where the command wrote each of them."""

from __future__ import annotations

import base64
import binascii
import json
import re
import secrets
import string
import sys
import tempfile
from collections.abc import Collection, Iterable, Mapping, Sequence
from pathlib import Path

from secret_run import tempfiles
from secret_run.declaration import Declaration, DeclarationError, Profile
from secret_run.matching import forms
from secret_run.runner import execute, fetch_secrets, scan_start
from secret_run.scan import scan, stamps

RECORD = "secrets.canary.json"
_ARMOR = re.compile(r"(-----(?:BEGIN|END) [^\n-]*-----)")
_LETTER_OR_DIGIT = re.compile(r"\\.|[A-Za-z0-9]", re.DOTALL)
_PKCS8_P256 = bytes.fromhex("020100301306072a8648ce3d020106082a8648ce3d030107")
_FAKE_KEY_MARK = b"canary--"


def fake_like(value: bytes) -> bytes:
    """A random value in the shape of value: its JSON structure and keys, its PEM armor, its length and kinds of characters."""
    try:
        text = value.decode()
    except UnicodeDecodeError:
        return secrets.token_bytes(len(value))
    try:
        data = json.loads(text)
    except ValueError:
        data = None
    fake = json.dumps(_fake_json(data), indent=2) if isinstance(data, (dict, list)) else _fake_text(text)
    # A value with no letter or digit would otherwise be passed on unchanged.
    return (fake if fake != text else secrets.token_urlsafe(len(text))[: len(text)]).encode()


def _fake_json(data):
    if isinstance(data, dict):
        return {key: _fake_json(item) for key, item in data.items()}
    if isinstance(data, list):
        return [_fake_json(item) for item in data]
    if isinstance(data, str):
        return _fake_text(data)
    if isinstance(data, int) and not isinstance(data, bool):
        return int(_fake_text(str(data)))
    return data


def _fake_text(text: str) -> str:
    parts = _ARMOR.split(text)
    fakes = (part if i % 2 else _fake_p256_key(part) or _LETTER_OR_DIGIT.sub(_random_like, part) for i, part in enumerate(parts))
    return "".join(fakes)


def _fake_p256_key(body: str) -> str | None:
    """For the body of a P-256 key in PKCS #8, the body of another such key that key parsers read, made for this run."""
    try:
        der = base64.b64decode("".join(body.split()), validate=True)
    except binascii.Error:
        return None
    if _PKCS8_P256 not in der[:32]:
        return None
    # Not all random: the mark tells the key apart as fake, and keeps the number below the order of the group.
    scalar = _FAKE_KEY_MARK + secrets.token_bytes(32 - len(_FAKE_KEY_MARK))
    key = _der(0x30, _PKCS8_P256 + _der(0x04, _der(0x30, b"\x02\x01\x01" + _der(0x04, scalar))))
    encoded, width = base64.b64encode(key).decode(), len(body.split()[0])
    lines = [encoded[i : i + width] for i in range(0, len(encoded), width)]
    return body[: len(body) - len(body.lstrip())] + "\n".join(lines) + body[len(body.rstrip()) :]


def _der(tag: int, content: bytes) -> bytes:
    # Not the long form of the length: no part of the key is 128 bytes long.
    return bytes([tag, len(content)]) + content


def _random_like(match: re.Match) -> str:
    c = match.group()
    if c.startswith("\\"):
        return c  # Not replaced: replacing the n of \n would join the lines of a key stored on one line.
    return secrets.choice(string.digits if c.isdigit() else string.ascii_uppercase if c.isupper() else string.ascii_lowercase)


def run(
    decl: Declaration,
    profile: Profile,
    command: Sequence[str],
    parent_env: Mapping[str, str],
    files: Collection[str],
    look_in: Iterable[Path],
    program: str | None = None,
) -> int:
    if not profile.secrets:
        raise DeclarationError(f"profile {profile.name!r} has no secrets to follow")
    base = tempfiles.base_dir()
    tempfiles.remove_abandoned(base)
    values = {name: fake_like(value) for name, value in fetch_secrets(decl, profile).items()}
    needles = {name: forms(value) for name, value in values.items()}
    folders = _outermost([*profile.scan, decl.path.parent, Path(tempfile.gettempdir()), *look_in])
    started = scan_start()
    earlier = stamps(folders, started, skip=base)
    exit_code, streams = execute(decl, profile, command, parent_env, files, values, needles, base, program)
    written = {name: sorted(stream for stream, found in streams.items() if name in found) for name in values}
    found = scan(folders, started, needles, skip=base, unchanged=earlier)
    for name, place in sorted({(name, _short(place, decl.path.parent)) for name, _, place in found}):
        written[name].append(place)
    for name, places in written.items():
        sys.stderr.write(f"secret-run: canary: {name} was written to {', '.join(places) or 'nothing that was looked at'}\n")
    entry = {
        "command": list(command),
        "exit_code": exit_code,
        "looked_in": ["stdout", "stderr", *(_short(str(folder), decl.path.parent) for folder in folders)],
        "written_to": written,
    }
    path = decl.path.parent / RECORD
    try:
        recorded = json.loads(path.read_text()) if path.exists() else {}
        recorded[profile.name] = entry
        path.write_text(json.dumps(recorded, indent=2, sort_keys=True) + "\n")
    except (OSError, ValueError, TypeError) as e:
        raise DeclarationError(f"could not record the canary run in {path}: {e}") from None
    sys.stderr.write(f"secret-run: canary: recorded in {path}\n")
    return exit_code


def _outermost(folders: Iterable[Path]) -> list[Path]:
    unique = {folder.resolve() for folder in folders}
    return sorted(folder for folder in unique if not any(parent in unique for parent in folder.parents))


def _short(place: str, declared_in: Path) -> str:
    for folder, prefix in ((declared_in.resolve(), "."), (Path.home().resolve(), "~")):
        if place == str(folder) or place.startswith(f"{folder}/"):
            return prefix + place[len(str(folder)) :]
    return place
