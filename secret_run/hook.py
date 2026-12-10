"""The Claude Code PostToolUse hook: replaces the recorded secrets in a tool's result before Claude reads it."""

from __future__ import annotations

import json
import sys
from typing import BinaryIO, TextIO

from secret_run.index import Index, StateError


def main(stdin: BinaryIO, stdout: TextIO) -> int:
    try:
        event = json.load(stdin)
        index = Index.load()
    except (ValueError, OSError, StateError) as e:
        sys.stderr.write(f"secret-run hook: {e}\n")
        return 1
    if index is None or not isinstance(event, dict) or event.get("hook_event_name") != "PostToolUse":
        return 0
    result = event.get("tool_response")
    redacted = _redact(result, index)
    if redacted != result:
        # The whole result, in its own shape: Claude Code passes on the original when the shape does not match.
        output = {"hookEventName": "PostToolUse", "updatedToolOutput": redacted}
        stdout.write(json.dumps({"hookSpecificOutput": output}) + "\n")
    return 0


def _redact(value, index: Index):
    if isinstance(value, str):
        return index.redact(value)
    if isinstance(value, list):
        return [_redact(item, index) for item in value]
    if isinstance(value, dict):
        return {key: _redact(item, index) for key, item in value.items()}
    return value
