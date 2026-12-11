"""The Claude Code hook: sends Bash and Monitor output through `secret-run redact`, and replaces recorded secrets in results."""

from __future__ import annotations

import json
import shlex
import sys
from typing import BinaryIO, TextIO

from secret_run import index
from secret_run.index import Index, StateError

FILTER = "secret-run redact"
# Not rewritten: in a pipeline each part runs in a subshell, so these would no longer change the shell that Claude Code keeps.
_KEEPS_STATE = frozenset(
    "cd pushd popd export unset set source . exec eval trap exit return alias unalias ulimit umask shopt read declare"
    " typeset local readonly hash enable builtin wait fg bg disown".split()
)


def main(stdin: BinaryIO, stdout: TextIO) -> int:
    try:
        event = json.load(stdin)
        if isinstance(event, dict) and event.get("hook_event_name") == "PreToolUse":
            return _before(event, stdout)
        recorded = Index.load()
    except (ValueError, OSError, StateError) as e:
        sys.stderr.write(f"secret-run hook: {e}\n")
        return 1
    if recorded is None or not isinstance(event, dict) or event.get("hook_event_name") != "PostToolUse":
        return 0
    result = event.get("tool_response")
    redacted = _redact(result, recorded)
    if redacted != result:
        # The whole result, in its own shape: Claude Code passes on the original when the shape does not match.
        output = {"hookEventName": "PostToolUse", "updatedToolOutput": redacted}
        stdout.write(json.dumps({"hookSpecificOutput": output}) + "\n")
    return 0


def _before(event: dict, stdout: TextIO) -> int:
    """Send the output of a Bash or Monitor command through the filter, so that a failed call and a Monitor's lines are covered."""
    index.heard()
    given = event.get("tool_input")
    command = given.get("command") if isinstance(given, dict) else None
    if not isinstance(command, str):
        return 0
    tool = event.get("tool_name")
    # Not a pipeline for Bash: pipefail would make an earlier part's failure, such as SIGPIPE before head, the call's.
    if tool == "Bash" and _one_command(command, pipes=False):
        changed = f"set -o pipefail; {command.strip()} 2>&1 | {FILTER}"
    elif tool == "Monitor" and _one_command(command, pipes=True):
        changed = f"{command.strip()} 2>&1 | {FILTER}"
    else:
        return 0
    # No permissionDecision: the rewritten command goes through Claude Code's permission rules as any other.
    output = {"hookEventName": "PreToolUse", "updatedInput": {**given, "command": changed}}
    stdout.write(json.dumps({"hookSpecificOutput": output}) + "\n")
    return 0


def _one_command(command: str, pipes: bool) -> bool:
    """Whether command is one simple command, or a pipeline of them, that keeps no state in the shell and is not filtered yet."""
    if "\n" in command:
        return False
    lexer = shlex.shlex(command, posix=True, punctuation_chars=True)
    lexer.whitespace_split, lexer.commenters = True, ""
    try:
        words = list(lexer)
    except ValueError:
        return False
    operators = {word for word in words if not word.strip("();<>|&")}
    if not words or operators - ({"|"} if pipes else set()) or any(word.startswith("#") for word in words):
        return False
    return "=" not in words[0] and words[0] not in _KEEPS_STATE and FILTER not in " ".join(words)


def _redact(value, recorded: Index):
    if isinstance(value, str):
        return recorded.redact(value)
    if isinstance(value, list):
        return [_redact(item, recorded) for item in value]
    if isinstance(value, dict):
        return {key: _redact(item, recorded) for key, item in value.items()}
    return value
