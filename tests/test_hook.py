import base64
import json
import os
import stat
import time
import unittest

from tests.harness import COMMANDS, Harness, Result, leak_forms

PROFILES = f"""
[profiles.upload]
secrets = ["DUMMY_PEM", "DUMMY_ESCAPED_PEM", "DUMMY_TOKEN", "DUMMY_PASS"]
commands = {COMMANDS}

[profiles.token]
secrets = ["DUMMY_TOKEN"]
commands = {COMMANDS}

[profiles.pass]
secrets = ["DUMMY_PASS"]
commands = {COMMANDS}
"""
DAY = 24 * 60 * 60


def every_form(values: dict[str, str]) -> str:
    """Each value in each form; the second half of a short value alone is a fragment, not a form."""
    return "".join(
        f"{form} {name}: {text}\n"
        for name, value in values.items()
        for form, text in leak_forms(value).items()
        if form != "second_half"
    )


def bash_event(stdout: str) -> dict:
    """A PostToolUse input for the Bash tool, in the shape of the hooks documentation."""
    return {
        "session_id": "dummy-session",
        "transcript_path": "/nonexistent/transcript.jsonl",
        "cwd": "/nonexistent",
        "permission_mode": "default",
        "hook_event_name": "PostToolUse",
        "tool_name": "Bash",
        "tool_input": {"command": "cat build.log", "description": "Show the build log"},
        "tool_response": {"stdout": stdout, "stderr": "", "interrupted": False, "isImage": False, "noOutputExpected": False},
        "tool_use_id": "toolu_dummy",
        "duration_ms": 12,
    }


def read_event(content: str) -> dict:
    event = bash_event("")
    event["tool_name"] = "Read"
    event["tool_input"] = {"file_path": "/nonexistent/build.log"}
    lines = content.count("\n")
    file = {"filePath": "/nonexistent/build.log", "content": content, "numLines": lines, "startLine": 1, "totalLines": lines}
    event["tool_response"] = {"type": "text", "file": file}
    return event


class HookTest(unittest.TestCase):
    def setUp(self):
        self.h = Harness(self)
        self.h.declare(PROFILES)
        self.state = self.h.home / ".local" / "state" / "secret-run"

    def record(self, profile: str = "upload") -> None:
        r = self.h.run(profile, "--", "true")
        self.assertEqual(r.exit_code, 0, r.stderr)

    def hook(self, event: dict) -> Result:
        # Another TMPDIR and folder than the run's, as Claude Code may start the hook with.
        return self.h.run("hook", input=json.dumps(event).encode(), parent_env={"TMPDIR": str(self.h.out)}, cwd=self.h.out)

    def updated(self, r: Result) -> dict:
        self.assertEqual(r.exit_code, 0, r.stderr)
        output = json.loads(r.stdout)["hookSpecificOutput"]
        self.assertEqual(output["hookEventName"], "PostToolUse")
        return output["updatedToolOutput"]

    def test_every_form_of_a_recorded_secret_in_a_bash_result_is_replaced_in_the_same_shape(self):
        self.record()
        event = bash_event(every_form(self.h.values))
        r = self.hook(event)
        updated = self.updated(r)
        self.assertEqual(self.h.leaks(r.stdout), [])
        self.assertEqual(self.h.leaks(updated["stdout"].encode()), [])
        for name in self.h.values:
            self.assertIn(f"[REDACTED:{name}]", updated["stdout"])
        self.assertEqual({**updated, "stdout": None}, {**event["tool_response"], "stdout": None})

    def test_a_recorded_secret_in_a_file_that_claude_reads_is_replaced(self):
        self.record()
        event = read_event(f"token={self.h.values['DUMMY_TOKEN']}\n{self.h.values['DUMMY_PEM']}\nend\n")
        updated = self.updated(self.hook(event))
        self.assertEqual(self.h.leaks(json.dumps(updated).encode()), [])
        self.assertEqual(updated["file"]["content"], "token=[REDACTED:DUMMY_TOKEN]\n[REDACTED:DUMMY_PEM]\nend\n")
        self.assertEqual({**updated["file"], "content": None}, {**event["tool_response"]["file"], "content": None})

    def test_a_recorded_secret_split_by_colons_or_lines_is_replaced(self):
        self.record("token")
        token = self.h.values["DUMMY_TOKEN"].encode()
        colons = ":".join("%02x" % byte for byte in token)
        updated = self.updated(self.hook(bash_event(f"id {colons}\nkey\n{token.hex()[:8]}\n{token.hex()[8:]}\n")))
        self.assertEqual(updated["stdout"], "id [REDACTED:DUMMY_TOKEN]\nkey\n[REDACTED:DUMMY_TOKEN]\n")

    def test_an_index_written_before_normalizing_is_still_used_for_the_forms_as_written(self):
        self.record("token")
        for path in self.state.glob("*.index.json"):
            entry = json.loads(path.read_text())
            del entry["normalized"]
            path.write_text(json.dumps(entry))
        token = self.h.values["DUMMY_TOKEN"]
        updated = self.updated(self.hook(bash_event(f"{token}\n{':'.join('%02x' % b for b in token.encode())}\n")))
        self.assertEqual(updated["stdout"].split("\n")[0], "[REDACTED:DUMMY_TOKEN]")

    def test_a_result_without_a_recorded_secret_gets_no_reply(self):
        self.record()
        # Another key has the same armor lines as the dummy key, and its base64 starts the same way.
        other = "-----BEGIN PRIVATE KEY-----\nOTHERKEY" + "A" * 56 + "\n-----END PRIVATE KEY-----"
        r = self.hook(bash_event(f"{other}\n{base64.b64encode(other.encode()).decode()}\n{other.encode().hex()}\n"))
        self.assertEqual((r.exit_code, r.stdout), (0, b""), r.stderr)

    def test_without_any_run_there_is_no_reply(self):
        r = self.hook(bash_event(every_form(self.h.values)))
        self.assertEqual((r.exit_code, r.stdout), (0, b""), r.stderr)

    def test_the_index_holds_no_form_of_any_value_and_only_you_can_read_it(self):
        self.record()
        self.assertEqual(stat.S_IMODE(self.state.stat().st_mode), 0o700)
        files = list(self.state.iterdir())
        self.assertGreater(len(files), 1)
        for path in files:
            with self.subTest(path=path.name):
                self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
                self.assertEqual(self.h.leaks(path.read_bytes()), [])

    def test_an_index_that_no_run_has_written_for_30_days_is_removed(self):
        self.record("token")
        month_ago = time.time() - 31 * DAY
        for path in self.state.glob("*.index.json"):
            os.utime(path, (month_ago, month_ago))
        self.record("pass")
        token, password = self.h.values["DUMMY_TOKEN"], self.h.values["DUMMY_PASS"]
        updated = self.updated(self.hook(bash_event(f"{token}\n{password}\n")))
        self.assertEqual(updated["stdout"], f"{token}\n[REDACTED:DUMMY_PASS]\n")

    def test_a_run_that_uses_a_value_again_keeps_its_index(self):
        self.record("token")
        month_ago = time.time() - 31 * DAY
        for path in self.state.glob("*.index.json"):
            os.utime(path, (month_ago, month_ago))
        self.record("token")
        updated = self.updated(self.hook(bash_event(self.h.values["DUMMY_TOKEN"])))
        self.assertEqual(updated["stdout"], "[REDACTED:DUMMY_TOKEN]")

    def test_a_folder_that_others_can_open_is_not_used_and_the_run_still_runs(self):
        self.record("token")
        self.state.chmod(0o755)
        r = self.h.run("pass", "--", "true")
        self.assertEqual(r.exit_code, 0, r.stderr)
        self.assertIn(b"the hook will not find these secrets", r.stderr)
        r = self.hook(bash_event(self.h.values["DUMMY_TOKEN"]))
        self.assertEqual((r.exit_code, r.stdout), (1, b""))
        self.assertIn(b"mode 700", r.stderr)

    def test_input_that_is_not_json_is_reported(self):
        r = self.h.run("hook", input=b"not json")
        self.assertEqual(r.exit_code, 1)
        self.assertIn(b"secret-run hook:", r.stderr)


if __name__ == "__main__":
    unittest.main()
