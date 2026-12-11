"""Runs secret-run as a user would: as its own process, in a fresh directory, with dummy values only."""

from __future__ import annotations

import base64
import json
import random
import re
import secrets
import shlex
import shutil
import string
import subprocess
import sys
import tempfile
import textwrap
import time
import unittest
import urllib.parse
from dataclasses import dataclass
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
FAKES = Path(__file__).resolve().parent / "fakes"
SYSTEM_PATH = "/usr/bin:/bin"
PASSTHROUGH = ("PATH", "HOME", "TMPDIR", "LANG")
# The C utility, not a Python script: Python adds names of its own to the environment it reports.
ENV = shutil.which("env", path=SYSTEM_PATH)
# Every command the tests run under a profile with secrets.
COMMANDS = json.dumps([sys.executable, ENV, "/bin/sh", "/usr/bin/printf", "/usr/bin/yes", "true"])
_ENV_LINE = re.compile(rb"^([A-Za-z_][A-Za-z0-9_]*)=", re.MULTILINE)


def dummy_values() -> dict[str, str]:
    """New dummy values each run, in the shapes that leaked in the trials."""
    rng = random.SystemRandom()
    alphabet = string.ascii_letters + string.digits + "+/"

    def body() -> str:
        return "DUMMYKEY" + "".join(rng.choice(alphabet) for _ in range(56))

    begin, end = "-----BEGIN PRIVATE KEY-----", "-----END PRIVATE KEY-----"
    return {
        "DUMMY_PEM": "\n".join([begin, body(), body(), body(), end]),
        "DUMMY_ESCAPED_PEM": "\\n".join([begin, body(), body(), end]),
        "DUMMY_TOKEN": "dmytok_" + secrets.token_hex(6),
        "DUMMY_PASS": "dmy p@ss\"w$rd`x'!&|;" + secrets.token_hex(2),
    }


def dummy_credential() -> dict:
    """A credential file of the kind that a tool reads as JSON: names and addresses, an id, and a private key."""
    rng = random.SystemRandom()
    body = ["".join(rng.choice(string.ascii_letters + string.digits + "+/") for _ in range(64)) for _ in range(6)]
    return {
        "kind": "robot_account",
        "workspace": "dummy-workspace",
        "key_id": "".join(rng.choice(string.ascii_lowercase) + rng.choice(string.digits) for _ in range(20)),
        "private_key": "\n".join(["-----BEGIN PRIVATE KEY-----", *body, "-----END PRIVATE KEY-----"]) + "\n",
        "account": "uploader@dummy-workspace.example.com",
        "token_uri": "https://auth.example.com/o/token2/auth",
        "created": 202612101530,
        "retries": 3,
    }


def leak_forms(value: str) -> dict[str, str]:
    """Every way the trials saw a value written, so a test can count what is left of it."""
    raw = value.encode()
    forms = {
        "raw": value,
        "esc_n": value.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n"),
        "json": json.dumps(value)[1:-1],
        "b64": base64.b64encode(raw).decode(),
        "b64url": base64.urlsafe_b64encode(raw).decode().rstrip("="),
        "url": urllib.parse.quote(value, safe=""),
        "shq": shlex.quote(value),
        "hex": raw.hex(),
    }
    lines = value.replace("\\n", "\n").split("\n")
    if len(lines) > 1:
        forms.update({f"line{i}": line for i, line in enumerate(lines) if not line.startswith("-----")})
    else:
        forms["second_half"] = value[len(value) // 2 :]
    return forms


def toml_list(items) -> str:
    return json.dumps(list(items))


@dataclass
class Result:
    exit_code: int
    stdout: bytes
    stderr: bytes

    def child_env_names(self) -> set[str]:
        """Names printed by the env utility, when it was the command."""
        return {m.decode() for m in _ENV_LINE.findall(self.stdout)}


class Harness:
    def __init__(self, test: unittest.TestCase):
        tmp = tempfile.TemporaryDirectory()
        test.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.work, self.home, self.tmp, self.out = (self.root / n for n in ("work", "home", "tmp", "out"))
        for directory in (self.work, self.home, self.tmp, self.out):
            directory.mkdir()
        self.values = dummy_values()
        self.raw: dict[str, tuple[bytes, bytes]] = {}
        self.values_file = self.root / "values.json"
        self.source_log = self.root / "source-calls.log"
        self.write_values()

    def put(self, name: str, value: bytes, end: bytes = b"\n") -> None:
        """Store another secret, whose source prints value and then end."""
        self.raw[name] = (value, end)
        self.write_values()

    def write_values(self) -> None:
        stored: dict[str, object] = {self.ref(name): v for name, v in self.values.items()}
        for name, (value, end) in self.raw.items():
            stored[self.ref(name)] = {"b64": base64.b64encode(value).decode(), "end": end.hex()}
        self.values_file.write_text(json.dumps(stored))

    @staticmethod
    def ref(name: str) -> str:
        return f"example-vault/{name}/credential"

    def declare(self, profiles: str, as_file: tuple[str, ...] = (), keys: dict[str, str] | None = None, version: int = 1) -> None:
        """Write work/secrets.toml with every stored value declared, with the given keys, and the given profiles."""
        source = [sys.executable, str(FAKES / "fake_source.py"), str(self.values_file), str(self.source_log), "{ref}"]
        lines = [f"version = {version}", f"passthrough = {toml_list(PASSTHROUGH)}", 'default_source = "vault"', ""]
        lines += ["[sources.vault]", f"command = {toml_list(source)}", ""]
        for name in [*self.values, *self.raw]:
            lines += [f"[secrets.{name}]", f'ref = "{self.ref(name)}"']
            lines += ["as_file = true"] if name in as_file else []
            lines += [(keys or {}).get(name, ""), ""]
        self.write_declaration("\n".join(lines) + textwrap.dedent(profiles))

    def write_declaration(self, text: str) -> None:
        (self.work / "secrets.toml").write_text(text)

    def child(self, *args: str) -> list[str]:
        return [sys.executable, str(FAKES / "fake_child.py"), *args]

    def tool(self, *args: str) -> list[str]:
        return [sys.executable, str(FAKES / "fake_tool.py"), *args]

    def start(
        self, *args: str, parent_env: dict[str, str] | None = None, cwd: Path | None = None, stdin: int = subprocess.DEVNULL
    ) -> subprocess.Popen:
        env = {"PATH": SYSTEM_PATH, "HOME": str(self.home), "TMPDIR": str(self.tmp), "PYTHONPATH": str(REPO)}
        env.update(parent_env or {})
        # A new session has no terminal, as under CI or a tool that runs commands for an agent.
        return subprocess.Popen(
            [sys.executable, "-m", "secret_run", *args],
            cwd=cwd or self.work,
            env=env,
            stdin=stdin,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            start_new_session=True,
        )

    def run(
        self, *args: str, parent_env: dict[str, str] | None = None, cwd: Path | None = None, input: bytes | None = None
    ) -> Result:
        stdin = subprocess.DEVNULL if input is None else subprocess.PIPE
        with self.start(*args, parent_env=parent_env, cwd=cwd, stdin=stdin) as proc:
            stdout, stderr = proc.communicate(input, timeout=60)
        return Result(proc.returncode, stdout, stderr)

    def wait_for_file(self, path: Path, timeout: float = 20) -> None:
        deadline = time.monotonic() + timeout
        while not path.exists():
            if time.monotonic() > deadline:
                raise AssertionError(f"{path} did not appear")
            time.sleep(0.05)

    def leaks(self, data: bytes) -> list[tuple[str, str]]:
        """(secret, form) for each form of each dummy value that is still in data."""
        return [
            (name, form)
            for name, value in self.values.items()
            for form, text in leak_forms(value).items()
            if text.encode() in data
        ]

    def source_calls(self) -> list[str]:
        return self.source_log.read_text().splitlines() if self.source_log.exists() else []
