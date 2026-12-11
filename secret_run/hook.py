"""The Claude Code hook: sends Bash and Monitor output through `secret-run redact`, and replaces recorded secrets in results."""

from __future__ import annotations

import json
import re
import shlex
import sys
import time
from typing import BinaryIO, Literal, TextIO

from secret_run import index
from secret_run.index import Index, StateError

FILTER = "secret-run redact"
FILTERED = f"2>&1 | {FILTER}"
REFUSE_SECONDS = 30 * 60
REFUSED = (
    f"secret-run: a secret was used in the last {REFUSE_SECONDS // 60} minutes, and this command could not be sent through"
    f" `{FILTER}` as it is, so the output of a failure could show it. Send it as simple commands joined by"
    " `&&`, `||` or `;`, with no pipe, redirection other than a final `2>&1`, `$(...)`, loop or second line;"
    " each of them is then sent through the filter. Or write the commands to a script and run the script."
)
# Not rewritten: in a pipeline each part runs in a subshell, so these would no longer change the shell that Claude Code keeps.
_KEEPS_STATE = frozenset(
    "cd pushd popd export unset set source . exec eval trap exit return alias unalias ulimit umask shopt read declare"
    " typeset local readonly hash enable builtin wait fg bg disown".split()
)
# Not wrapped: each starts a compound command or changes what the pipeline after it means.
_RESERVED = frozenset("if then else elif fi for while until do done case esac select function time coproc ! [[ ]] { }".split())
_ASSIGNMENT = re.compile(r"[A-Za-z_][A-Za-z0-9_]*=")
_SEPARATORS = {"&&": " && ", "||": " || ", ";": "; "}


def main(stdin: BinaryIO, stdout: TextIO, refuse: bool = True) -> int:
    try:
        event = json.load(stdin)
        if isinstance(event, dict) and event.get("hook_event_name") == "PreToolUse":
            return _before(event, stdout, refuse)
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


def _before(event: dict, stdout: TextIO, refuse: bool) -> int:
    """Send the output of a Bash or Monitor command through the filter, so that a failed call and a Monitor's lines are covered."""
    try:
        index.heard()
        used = index.last_used()
    except (OSError, StateError) as e:
        sys.stderr.write(f"secret-run hook: {e}\n")
        used = time.time()  # Not knowing whether a secret was used, it takes one to have been.
    given = event.get("tool_input")
    command = given.get("command") if isinstance(given, dict) else None
    tool = event.get("tool_name")
    if tool not in ("Bash", "Monitor") or not isinstance(command, str):
        return 0
    changed = _filtered_list(command) if tool == "Bash" else _filtered_pipeline(command)
    if changed is None and refuse and used is not None and time.time() - used < REFUSE_SECONDS:
        output = {"hookEventName": "PreToolUse", "permissionDecision": "deny", "permissionDecisionReason": REFUSED}
    elif changed is not None and changed != command:
        # No permissionDecision: the rewritten command goes through Claude Code's permission rules as any other.
        output = {"hookEventName": "PreToolUse", "updatedInput": {**given, "command": changed}}
    else:
        return 0
    stdout.write(json.dumps({"hookSpecificOutput": output}) + "\n")
    return 0


def _filtered_list(command: str) -> str | None:
    """command with each of its simple commands sent through the filter, or None when that could change what it does.

    Not a pipeline, or a group around the list: pipefail would make an earlier part's failure, such as SIGPIPE before
    head, the call's, and Claude Code 2.1.345 refuses to run a group in braces or parentheses that a hook made.
    """
    parts = _split(command)
    if parts is None:
        return None
    changed, wrapped = "", False
    for part, separator in parts:
        words = _words(part)
        if words is None:
            return None
        kind = _kind(words)
        if kind is None:
            return None
        text = part.strip()
        if kind == "simple":
            text = f"{text.removesuffix('2>&1').rstrip() if words[-3:] == ['2', '>&', '1'] else text} {FILTERED}"
            wrapped = True
        changed += text + _SEPARATORS.get(separator, "")
    return f"set -o pipefail; {changed}" if wrapped else command


def _filtered_pipeline(command: str) -> str | None:
    if command.strip().endswith(FILTERED) and _one_command(command.strip().removesuffix(FILTERED), pipes=True):
        return command
    return f"{command.strip()} {FILTERED}" if _one_command(command, pipes=True) else None


def _split(command: str) -> list[tuple[str, str]] | None:
    """The commands of a list and the separator after each, or None for what may be more than a list of them."""
    if "\n" in command:
        return None
    parts, start, i, quote = [], 0, 0, None
    while i < len(command):
        c = command[i]
        if quote == "'":
            quote = None if c == "'" else quote
        elif c == "\\":
            i += 1
        elif quote == '"':
            if c == "`" or command.startswith("$(", i):
                return None
            quote = None if c == '"' else quote
        elif c in "`()" or command.startswith("$'", i):
            return None
        elif c in "'\"":
            quote = c
        elif command.startswith(("&&", "||"), i) or c == ";":
            separator = command[i : i + (1 if c == ";" else 2)]
            parts.append((command[start:i], separator))
            start = i + len(separator)
            i = start
            continue
        i += 1
    return None if quote else [*parts, (command[start:], "")]


def _words(part: str) -> list[str] | None:
    lexer = shlex.shlex(part, posix=True, punctuation_chars=True)
    lexer.whitespace_split, lexer.commenters = True, ""
    try:
        return list(lexer)
    except ValueError:
        return None


def _kind(words: list[str]) -> Literal["simple", "kept"] | None:
    """"simple" for a simple command to wrap, "kept" for one that changes the shell or is filtered already, else None."""
    if not words or words[0] in _RESERVED or any(word.startswith("#") for word in words):
        return None
    if words[-6:] == ["2", ">&", "1", "|", *FILTER.split()]:
        return "kept" if _kind(words[:-6]) == "simple" else None
    if words[-3:] == ["2", ">&", "1"]:
        words = words[:-3]
    operators = {word for word in words if word and not word.strip("();<>|&")}
    command = next((word for word in words if not _ASSIGNMENT.match(word)), None)
    if command is None or command in _KEEPS_STATE:
        return "kept" if not operators & {"|", "|&", "&"} else None
    return None if operators else "simple"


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
    operators = {word for word in words if word and not word.strip("();<>|&")}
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
