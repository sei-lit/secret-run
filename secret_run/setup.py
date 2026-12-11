"""`secret-run setup`: shows what a Claude Code settings file lacks for the hook, and with --write adds it."""

from __future__ import annotations

import itertools
import json
import os
import re
import shlex
import shutil
import stat
import subprocess
import sys
import tempfile
import textwrap
import time
from collections.abc import Callable, Mapping
from contextlib import suppress
from dataclasses import dataclass
from pathlib import Path

from secret_run.hook import FILTER

HOOK = {"type": "command", "command": "secret-run", "args": ["hook"]}
# A list, not one command: a hook from before lists were rewritten left it as it was, and no refusal comes in a home of its own.
PROBE = {"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": {"command": "true && true"}}
EXIT_MISSING = 1
WIDTH = 80


class SetupError(Exception):
    pass


@dataclass(frozen=True)
class Entry:
    section: str
    key: str
    value: object
    why: str

    @property
    def shown(self) -> str:
        return f"{self.key} hook" if self.section == "hooks" else f"{self.key} {self.value}"


ENTRIES = (
    Entry("hooks", "PreToolUse", {"hooks": [HOOK]}, "redacts Bash and Monitor output"),
    Entry("hooks", "PostToolUse", {"hooks": [HOOK]}, "redacts each tool's result"),
    Entry("permissions", "allow", "Bash(set -o pipefail)", "so rewritten Bash calls do not ask"),
    Entry("permissions", "allow", f"Bash({FILTER})", "so rewritten Bash calls do not ask"),
    Entry("permissions", "deny", "Read(~/.local/state/secret-run/**)", "keeps Read away from the index key"),
)


def user_settings(env: Mapping[str, str]) -> Path:
    return Path(env.get("CLAUDE_CONFIG_DIR") or Path.home() / ".claude").expanduser() / "settings.json"


def run(path: Path, write: bool, env: Mapping[str, str]) -> int:
    if write and env.get("CLAUDE_CODE_CHILD_SESSION"):
        # Not left to Claude Code's permission check: a rule that allows secret-run would let the agent widen its own permissions.
        raise SetupError("setup --write adds permission rules to Claude Code, so it does not run from a Claude Code tool; run it in your own terminal")
    original, settings = _load(path)
    missing = [entry for entry in ENTRIES if not _has(settings, entry)]
    backup = None
    if missing and write:
        for entry in missing:
            settings.setdefault(entry.section, {}).setdefault(entry.key, []).append(entry.value)
        try:
            backup = _save(path, original, settings)
        except OSError as e:
            raise SetupError(f"{path}: {e.strerror or e}") from e
    # After the write, not before: Claude Code may write the file while the hook is tried, and that change would be lost.
    problems = _problems(settings, env)
    again = "" if path == user_settings(env) else f" --settings {shlex.quote(str(path))}"
    print(_report(path, missing, write, original is None, backup, problems, f"secret-run setup{again} --write", _style(env)))
    return EXIT_MISSING if problems or (missing and not write) else 0


def _report(
    path: Path,
    missing: list[Entry],
    write: bool,
    created: bool,
    backup: Path | None,
    problems: list[tuple[str, str | None]],
    command: str,
    style: Callable[[str, str], str],
) -> str:
    """What setup did or would do: a count first, one short line for each entry, and the command to run next on its own."""
    n, entries = len(missing), "entry" if len(missing) == 1 else "entries"
    if not missing:
        lines = [style(f"{_tilde(path)} has all {len(ENTRIES)} entries that the secret-run hook needs.", "1")]
    elif write:
        lines = [style(f"Added {n} {entries} to {_tilde(path)}{' (a new file)' if created else ''}:", "1"), ""]
    else:
        lines = [style(f"{n} of {len(ENTRIES)} entries {'is' if n == 1 else 'are'} missing in {_tilde(path)}:", "1"), ""]
    width = max((len(entry.shown) for entry in missing), default=0)
    lines += [f"  {entry.shown:<{width}}  {entry.why}" for entry in missing]
    if missing and not write:
        lines += ["", "Nothing was written. To add them, run in your own terminal:", "", "  " + style(command, "1")]
    if backup:
        lines += ["", f"The file as it was is {_tilde(backup)}."]
    if problems:
        lines += ["", style(f"{len(problems)} problem{'s' if len(problems) > 1 else ''}:", "1;33")]
        for text, program in problems:
            wrapped = textwrap.wrap(text, WIDTH, initial_indent="  ", subsequent_indent="  ", break_on_hyphens=False, break_long_words=False)
            lines += ["", *wrapped]
            lines += [f"    {program}"] if program else []
    return "\n".join(lines)


def _style(env: Mapping[str, str]) -> Callable[[str, str], str]:
    """Wrap text in an SGR code, only on a terminal and without NO_COLOR."""
    if env.get("NO_COLOR") or not sys.stdout.isatty():
        return lambda text, code: text
    return lambda text, code: f"\x1b[{code}m{text}\x1b[0m"


def _tilde(path: Path) -> str:
    with suppress(ValueError):
        return f"~/{path.relative_to(Path.home())}"
    return str(path)


def _load(path: Path) -> tuple[bytes | None, dict]:
    try:
        original = path.read_bytes()
    except FileNotFoundError:
        return None, {}
    except OSError as e:
        raise SetupError(f"{path}: {e.strerror or e}") from e
    stop = "secret-run setup changes nothing in it until it is fixed"
    try:
        text = original.decode()
        settings = json.loads(text) if text.strip() else {}
    except UnicodeDecodeError as e:
        raise SetupError(f"{path}: not UTF-8; {stop}") from e
    except json.JSONDecodeError as e:
        raise SetupError(f"{path}: not JSON at line {e.lineno}, column {e.colno} ({e.msg}); {stop}") from e
    if not isinstance(settings, dict):
        raise SetupError(f"{path}: not a JSON object; {stop}")
    for entry in ENTRIES:
        section = settings.get(entry.section, {})
        if not isinstance(section, dict):
            raise SetupError(f"{path}: {entry.section} is not an object; {stop}")
        if not isinstance(section.get(entry.key, []), list):
            raise SetupError(f"{path}: {entry.section}.{entry.key} is not a list; {stop}")
    return original, settings


def _has(settings: dict, entry: Entry) -> bool:
    present = settings.get(entry.section, {}).get(entry.key, [])
    return bool(_hooks(present)) if entry.section == "hooks" else entry.value in present


def _hooks(groups: list) -> list[tuple[str, str]]:
    """(matcher, program) of each handler in groups that runs `secret-run hook`, in exec or shell form, by name or by path."""
    found = []
    for group in groups:
        handlers = group.get("hooks") if isinstance(group, dict) else None
        for handler in handlers if isinstance(handlers, list) else []:
            words = _words(handler)
            if words[1:] in (["hook"], ["hook", "--no-refuse"]) and isinstance(words[0], str) and Path(words[0]).name == "secret-run":
                found.append((group.get("matcher") or "*", words[0]))
    return found


def _words(handler: object) -> list:
    if not isinstance(handler, dict) or handler.get("type") != "command" or not isinstance(handler.get("command"), str):
        return []
    if "args" in handler:
        return [handler["command"], *handler["args"]] if isinstance(handler["args"], list) else []
    try:
        return shlex.split(handler["command"])
    except ValueError:
        return []


def _problems(settings: dict, env: Mapping[str, str]) -> list[tuple[str, str | None]]:
    before, after = (_hooks(settings.get("hooks", {}).get(event, [])) for event in ("PreToolUse", "PostToolUse"))
    programs = {program for _, program in before + after} | (set() if before and after else {"secret-run"})
    problems = []
    # Only after a tool: the hook before one acts on Bash and Monitor alone, so a matcher there can be enough.
    if after and all(matcher != "*" for matcher, _ in after):
        matchers = ", ".join(sorted({repr(matcher) for matcher, _ in after}))
        problems.append((f"The PostToolUse hook runs only for tools that match {matchers}; the README's runs for every tool.", None))
    return problems + [problem for program in sorted(programs) if (problem := _program_problem(program, env))]


def _program_problem(program: str, env: Mapping[str, str]) -> tuple[str, str | None] | None:
    """Why the secret-run that the hook starts cannot do its part, and which one, found by giving it an event before a Bash command."""
    found = shutil.which(os.path.expanduser(program), path=env.get("PATH"))
    if found is None and "/" not in program:
        return f"The hook runs {program}, which is not on this PATH.", None
    if found is None:
        return "The hook runs a secret-run that is not there:", program
    # A HOME of its own: the hook notes there when it ran, and a run under Claude Code would take that for the real hook.
    with tempfile.TemporaryDirectory() as home:
        try:
            done = subprocess.run(
                [found, "hook"], input=json.dumps(PROBE).encode(), capture_output=True, env={**env, "HOME": home}, timeout=30
            )
        except (OSError, subprocess.SubprocessError) as e:
            return f"The hook runs a secret-run that could not be started ({e}):", found
    if done.returncode != 0:
        return f"The hook runs a secret-run that exited with {done.returncode} when tried. If it is an older one, install it again:", found
    if b'"updatedInput"' not in done.stdout:
        return "The hook runs an older secret-run, which does not rewrite a list of commands. Install secret-run again:", found
    return None


def _save(path: Path, original: bytes | None, settings: dict) -> Path | None:
    """Write settings over path, in the indentation it had, and return where the file as it was is kept."""
    target = path.resolve()  # Through a link, so that a settings file kept in another folder stays linked.
    text = (original or b"").decode()
    indent = re.search(r'^([ \t]+)"', text, re.MULTILINE)
    new = json.dumps(settings, indent=indent.group(1) if indent else 2, ensure_ascii=False)
    new += "" if text.strip() and not text.endswith("\n") else "\n"
    backup = None
    if original is None:
        target.parent.mkdir(parents=True, exist_ok=True)
        mode = 0o600
    else:
        mode = stat.S_IMODE(target.stat().st_mode)
        stamp = time.strftime("%Y%m%d-%H%M%S")
        for n in itertools.count():
            backup = target.with_name(f"{target.name}.{stamp}{f'-{n}' if n else ''}.bak")
            with suppress(FileExistsError):
                _create(backup, original, mode)
                break
    temporary = target.with_name(f".{target.name}.{os.getpid()}.tmp")
    try:
        _create(temporary, new.encode(), mode)
        os.replace(temporary, target)
    finally:
        temporary.unlink(missing_ok=True)
    return backup


def _create(path: Path, data: bytes, mode: int) -> None:
    """Create path, never over a file that is there, with the given mode."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    with open(fd, "wb") as f:
        os.fchmod(f.fileno(), mode)
        f.write(data)
