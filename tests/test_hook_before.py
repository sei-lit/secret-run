"""The hook before a tool runs: Bash and Monitor output goes through `secret-run redact`, and runs under Claude Code check for it."""

import json
import os
import shutil
import subprocess
import sys
import time
import unittest

from tests.harness import REPO, SYSTEM_PATH, Harness, Result

PROFILES = f"""
[profiles.upload]
secrets = ["DUMMY_TOKEN"]
commands = ["{sys.executable}"]
"""
BASH = shutil.which("bash", path=SYSTEM_PATH)


def before(tool: str, tool_input: dict) -> dict:
    """A PreToolUse input, in the shape of the hooks documentation."""
    return {
        "session_id": "dummy-session",
        "transcript_path": "/nonexistent/transcript.jsonl",
        "cwd": "/nonexistent",
        "permission_mode": "default",
        "hook_event_name": "PreToolUse",
        "tool_name": tool,
        "tool_input": tool_input,
        "tool_use_id": "toolu_dummy",
    }


class HookBeforeTest(unittest.TestCase):
    def setUp(self):
        self.h = Harness(self)
        self.h.declare(PROFILES)

    def hook(self, event: dict) -> Result:
        return self.h.run("hook", input=json.dumps(event).encode(), cwd=self.h.out)

    def rewritten(self, tool: str, tool_input: dict) -> dict | None:
        r = self.hook(before(tool, tool_input))
        self.assertEqual(r.exit_code, 0, r.stderr)
        if not r.stdout:
            return None
        output = json.loads(r.stdout)["hookSpecificOutput"]
        self.assertEqual(set(output), {"hookEventName", "updatedInput"})
        self.assertEqual(output["hookEventName"], "PreToolUse")
        return output["updatedInput"]

    def test_one_bash_command_is_sent_through_the_filter_with_its_other_input_kept(self):
        given = {"command": "make build", "description": "Build", "timeout": 600000}
        self.assertEqual(
            self.rewritten("Bash", given), {**given, "command": "set -o pipefail; make build 2>&1 | secret-run redact"}
        )

    def test_a_bash_command_that_the_filter_could_change_the_meaning_of_is_left_as_it_is(self):
        for command in [
            "cd sub",
            "export NAME=1",
            "NAME=1",
            "source env.sh",
            "make build | tail -5",
            "make build > build.log",
            "make build &",
            "echo $(date)",
            "make build # the long one",
            "make build\nmake test",
            "echo 'unclosed",
            "",
        ]:
            with self.subTest(command):
                self.assertIsNone(self.rewritten("Bash", {"command": command}))

    def test_a_monitor_pipeline_is_sent_through_the_filter_once(self):
        given = {"command": "tail -f build.log | grep --line-buffered error", "description": "Errors", "timeout_ms": 60000}
        changed = self.rewritten("Monitor", given)
        self.assertEqual(changed, {**given, "command": given["command"] + " 2>&1 | secret-run redact"})
        self.assertIsNone(self.rewritten("Monitor", changed))
        self.assertIsNone(self.rewritten("Monitor", {"command": "make build; tail -f build.log"}))
        given = {"command": "tail -f build.log | grep --line-buffered -v ''"}
        self.assertEqual(self.rewritten("Monitor", given), {"command": given["command"] + " 2>&1 | secret-run redact"})

    def test_other_tools_are_left_as_they_are(self):
        self.assertIsNone(self.rewritten("Read", {"file_path": "/nonexistent/build.log"}))

    def test_a_failed_bash_command_keeps_its_exit_code_and_its_output_is_redacted(self):
        self.assertEqual(self.h.run("upload", "--", sys.executable, "-c", "pass").exit_code, 0)
        bin_dir = self.h.root / "bin"
        bin_dir.mkdir()
        shim = bin_dir / "secret-run"
        shim.write_text(f"#!/bin/sh\nexec {sys.executable} -m secret_run \"$@\"\n")
        shim.chmod(0o755)
        token = self.h.values["DUMMY_TOKEN"]
        command = f"{sys.executable} -c \"import sys; sys.stderr.write('failed with {token}' + chr(10)); sys.exit(3)\""
        changed = self.rewritten("Bash", {"command": command})["command"]
        env = {"PATH": f"{bin_dir}:{SYSTEM_PATH}", "HOME": str(self.h.home), "PYTHONPATH": str(REPO)}
        r = subprocess.run([BASH, "-c", changed], env=env, capture_output=True, timeout=60)
        self.assertEqual(r.returncode, 3, r.stderr)
        self.assertEqual(r.stdout, b"failed with [REDACTED:DUMMY_TOKEN]\n")

    def test_a_run_under_claude_code_warns_when_the_hook_has_not_run(self):
        r = self.h.run("upload", "--", sys.executable, "-c", "print('ran')", parent_env={"CLAUDECODE": "1"})
        self.assertEqual((r.exit_code, r.stdout), (0, b"ran\n"), r.stderr)
        self.assertIn(b"warning: Claude Code runs this, but `secret-run hook` has not run", r.stderr)

    def test_a_run_under_claude_code_does_not_warn_after_the_hook_has_run(self):
        self.assertIsNotNone(self.rewritten("Bash", {"command": "make build"}))
        r = self.h.run("upload", "--", sys.executable, "-c", "print('ran')", parent_env={"CLAUDECODE": "1"})
        self.assertEqual((r.exit_code, r.stdout, r.stderr), (0, b"ran\n", b""))

    def test_a_run_outside_claude_code_does_not_check_for_the_hook(self):
        r = self.h.run("upload", "--", sys.executable, "-c", "print('ran')")
        self.assertEqual((r.exit_code, r.stdout, r.stderr), (0, b"ran\n", b""))

    def test_a_declaration_that_requires_the_hook_does_not_start_the_command_without_it(self):
        self.h.write_declaration("require_hook = true\n" + (self.h.work / "secrets.toml").read_text())
        ran = self.h.out / "ran"
        r = self.h.run("upload", "--", sys.executable, "-c", f"open({str(ran)!r}, 'w')", parent_env={"CLAUDECODE": "1"})
        self.assertEqual(r.exit_code, 2)
        self.assertIn(b"the declaration requires it", r.stderr)
        self.assertFalse(ran.exists())
        self.assertEqual(self.h.source_calls(), [])

    def test_the_hook_is_heard_from_for_10_minutes(self):
        self.h.write_declaration("require_hook = true\n" + (self.h.work / "secrets.toml").read_text())
        self.assertIsNotNone(self.rewritten("Bash", {"command": "make build"}))
        heard = self.h.home / ".local" / "state" / "secret-run" / "hook-heard"
        eleven_minutes_ago = time.time() - 11 * 60
        os.utime(heard, (eleven_minutes_ago, eleven_minutes_ago))
        r = self.h.run("upload", "--", sys.executable, "-c", "pass", parent_env={"CLAUDECODE": "1"})
        self.assertEqual(r.exit_code, 2, r.stderr)
