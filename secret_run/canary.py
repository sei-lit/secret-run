"""A run with fake values, which records where the command wrote each of them."""

from __future__ import annotations

import base64
import json
import secrets
import sys
import tempfile
from collections.abc import Collection, Iterable, Mapping, Sequence
from pathlib import Path

from secret_run import tempfiles
from secret_run.declaration import Declaration, DeclarationError, Profile
from secret_run.redact import variants
from secret_run.runner import execute, scan_start
from secret_run.scan import scan, stamps

RECORD = "secrets.canary.json"


def fake_value(name: str, as_file: bool) -> bytes:
    """A private key in PEM form for a secret passed as a file, otherwise a token; neither is valid for anything."""
    if not as_file:
        return f"canary-{name.lower()}-{secrets.token_hex(8)}".encode()
    body = base64.b64encode(secrets.token_bytes(144)).decode()
    lines = [body[i : i + 64] for i in range(0, len(body), 64)]
    return "\n".join(["-----BEGIN PRIVATE KEY-----", *lines, "-----END PRIVATE KEY-----"]).encode()


def run(
    decl: Declaration,
    profile: Profile,
    command: Sequence[str],
    parent_env: Mapping[str, str],
    files: Collection[str],
    look_in: Iterable[Path],
) -> int:
    if not profile.secrets:
        raise DeclarationError(f"profile {profile.name!r} has no secrets to follow")
    base = tempfiles.base_dir()
    tempfiles.remove_abandoned(base)
    values = {name: fake_value(name, name in files or decl.secrets[name].as_file) for name in profile.secrets}
    needles = {name: variants(value) for name, value in values.items()}
    folders = _outermost([*profile.scan, decl.path.parent, Path(tempfile.gettempdir()), *look_in])
    started = scan_start()
    earlier = stamps(folders, started, skip=base)
    exit_code, streams = execute(decl, command, parent_env, files, values, needles, base)
    written = {name: sorted(stream for stream, found in streams.items() if name in found) for name in values}
    found = scan(folders, started, needles, skip=base, unchanged=earlier)
    for name, place in sorted({(name, _short(place, decl.path.parent)) for name, place in found}):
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
