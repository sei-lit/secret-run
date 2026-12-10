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
from secret_run.scan import scan

RECORD = "secrets.canary.json"
# The order of the P-256 group: a private key is a number from 1 to P256_ORDER - 1.
P256_ORDER = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551


def fake_value(name: str, as_file: bool) -> bytes:
    """A P-256 private key in PEM form for a secret passed as a file, otherwise a token; both made for this run only."""
    if not as_file:
        return f"canary-{name.lower()}-{secrets.token_hex(8)}".encode()
    body = base64.b64encode(_p256_pkcs8(secrets.randbelow(P256_ORDER - 1) + 1)).decode()
    lines = [body[i : i + 64] for i in range(0, len(body), 64)]
    return "\n".join(["-----BEGIN PRIVATE KEY-----", *lines, "-----END PRIVATE KEY-----"]).encode()


def _p256_pkcs8(scalar: int) -> bytes:
    """PKCS #8 for a P-256 key, the form of an App Store Connect .p8 file, without the optional public key.

    Key parsers compute the public key from the private one, so a command that parses the key gets past that point
    and writes what it writes with a real key; nothing can sign in with it.
    """

    def der(tag: int, body: bytes) -> bytes:
        size = len(body)
        length = bytes([size]) if size < 0x80 else bytes([0x81, size])
        return bytes([tag]) + length + body

    ec_private_key = der(0x30, der(0x02, b"\x01") + der(0x04, scalar.to_bytes(32, "big")))
    # id-ecPublicKey (1.2.840.10045.2.1) on prime256v1 (1.2.840.10045.3.1.7)
    algorithm = der(0x30, der(0x06, bytes.fromhex("2a8648ce3d0201")) + der(0x06, bytes.fromhex("2a8648ce3d030107")))
    return der(0x30, der(0x02, b"\x00") + algorithm + der(0x04, ec_private_key))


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
    exit_code, streams = execute(decl, command, parent_env, files, values, needles, base)
    written = {name: sorted(stream for stream, found in streams.items() if name in found) for name in values}
    found = scan(folders, started, needles, skip=base)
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
