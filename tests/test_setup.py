"""`secret-run setup`: brings a Claude Code settings file, in a temporary home, to what the README gives."""

import json
import os
import pty
import re
import shlex
import stat
import subprocess
import sys
import unittest
from pathlib import Path

from tests.harness import REPO, SYSTEM_PATH, Harness, Result

NEW = f'#!/bin/sh\nexec {shlex.quote(sys.executable)} -m secret_run "$@"\n'
# A secret-run from before the hook rewrote commands: it read the event and printed nothing for PreToolUse.
OLD = "#!/bin/sh\ncat >/dev/null\n"
# A secret-run whose hook rewrote one command but left a list of them as it was.
ONE_COMMAND = """#!/bin/sh
grep -q '&&' || echo '{"hookSpecificOutput": {"hookEventName": "PreToolUse", "updatedInput": {}}}'
"""
PRE = {"hooks": [{"type": "command", "command": "secret-run", "args": ["hook"]}]}
RULES = ["Bash(set -o pipefail)", "Bash(secret-run redact)"]
DENY = "Read(~/.local/state/secret-run/**)"
OLDER = "The hook runs an older secret-run, which does not rewrite a list of commands. Install secret-run again:"


def readme_settings() -> dict:
    """The JSON blocks of the README's Claude Code hook section, merged as one settings file."""
    section = (REPO / "README.md").read_text().split("## Claude Code hook", 1)[1].split("\n## ", 1)[0]
    merged: dict = {}
    for block in re.findall(r"```json\n(.*?)```", section, re.DOTALL):
        for key, value in json.loads(block).items():
            merged[key] = {**merged.get(key, {}), **value}
    return merged


def flat(output: bytes) -> str:
    """output with its lines joined by single spaces, so that a test does not depend on where a sentence wraps."""
    return " ".join(output.decode().split())


def named(program: Path) -> bytes:
    """The line under a problem that names the secret-run it is about."""
    return f"\n    {program}\n".encode()


def hooks_of(settings: dict, event: str) -> list[dict]:
    return [handler for group in settings.get("hooks", {}).get(event, []) for handler in group["hooks"]]


class SetupTest(unittest.TestCase):
    def setUp(self):
        self.h = Harness(self)
        self.bin = self.h.root / "bin"
        self.bin.mkdir()
        self.program = self.install(NEW)
        self.settings = self.h.home / ".claude" / "settings.json"

    def install(self, script: str, folder: Path | None = None) -> Path:
        path = (folder or self.bin) / "secret-run"
        path.parent.mkdir(exist_ok=True)
        path.write_text(script)
        path.chmod(0o755)
        return path

    def setup(self, *args: str, env: dict | None = None) -> Result:
        return self.h.run("setup", *args, parent_env={"PATH": f"{self.bin}:{SYSTEM_PATH}", **(env or {})})

    def write_settings(self, settings: dict | str, indent: int = 2) -> bytes:
        self.settings.parent.mkdir(exist_ok=True)
        text = settings if isinstance(settings, str) else json.dumps(settings, indent=indent) + "\n"
        self.settings.write_text(text)
        return text.encode()

    def read_settings(self) -> dict:
        return json.loads(self.settings.read_text())

    def backups(self) -> list[Path]:
        return sorted(self.settings.parent.glob("settings.json.*.bak"))

    def test_without_settings_it_names_what_it_would_add_and_writes_nothing(self):
        r = self.setup()
        self.assertEqual(r.exit_code, 1, r.stderr)
        for shown in ["PreToolUse hook", "PostToolUse hook", *RULES, DENY, "\n  secret-run setup --write\n"]:
            self.assertIn(shown.encode(), r.stdout)
        self.assertFalse(self.settings.parent.exists())

    def test_write_gives_the_settings_of_the_readme_and_a_second_write_changes_nothing(self):
        r = self.setup("--write")
        self.assertEqual(r.exit_code, 0, r.stdout + r.stderr)
        self.assertTrue(r.stdout.startswith(b"Added 5 entries to ~/.claude/settings.json (a new file):\n"), r.stdout)
        self.assertEqual(self.read_settings(), readme_settings())
        written = self.settings.read_bytes()
        again = self.setup("--write")
        self.assertEqual(again.exit_code, 0, again.stdout + again.stderr)
        self.assertEqual(again.stdout, b"~/.claude/settings.json has all 5 entries that the secret-run hook needs.\n")
        self.assertEqual(self.settings.read_bytes(), written)
        self.assertEqual(self.backups(), [])
        self.assertEqual(self.setup().exit_code, 0)

    def test_what_was_there_is_kept_in_its_order_and_indentation_and_copied_before_the_write(self):
        given = {
            "$schema": "https://json.schemastore.org/claude-code-settings.json",
            "env": {"DUMMY_SETTING": "dummy-value"},
            "hooks": {"PreToolUse": [{"matcher": "Edit", "hooks": [{"type": "command", "command": "example-check"}]}]},
            "permissions": {"allow": ["Bash(example-build *)"], "deny": ["Read(./dummy.txt)"], "defaultMode": "default"},
            "unknownKey": {"nested": [1, "é"]},
        }
        original = self.write_settings(given, indent=4)
        self.settings.chmod(0o640)
        r = self.setup("--write")
        self.assertEqual(r.exit_code, 0, r.stdout + r.stderr)
        after = self.read_settings()
        self.assertEqual(list(after), list(given))
        self.assertEqual(after["hooks"]["PreToolUse"], [*given["hooks"]["PreToolUse"], PRE])
        self.assertEqual(after["hooks"]["PostToolUse"], [PRE])
        self.assertEqual(after["permissions"], {"allow": ["Bash(example-build *)", *RULES], "deny": ["Read(./dummy.txt)", DENY], "defaultMode": "default"})
        self.assertEqual({k: after[k] for k in ("$schema", "env", "unknownKey")}, {k: given[k] for k in ("$schema", "env", "unknownKey")})
        self.assertIn('\n    "env": {\n        "DUMMY_SETTING"', self.settings.read_text())
        self.assertIn('"é"', self.settings.read_text())
        self.assertEqual(stat.S_IMODE(self.settings.stat().st_mode), 0o640)
        [backup] = self.backups()
        self.assertEqual(backup.read_bytes(), original)
        self.assertEqual(stat.S_IMODE(backup.stat().st_mode), 0o640)
        self.assertIn(f"~/{backup.relative_to(self.h.home)}".encode(), r.stdout)
        self.assertNotIn(b"dummy-value", r.stdout + r.stderr)

    def test_a_later_write_keeps_the_copy_of_an_earlier_one(self):
        first = self.write_settings({"model": "dummy-one"})
        self.assertEqual(self.setup("--write").exit_code, 0)
        second = self.write_settings({"model": "dummy-two"})
        self.assertEqual(self.setup("--write").exit_code, 0)
        self.assertEqual(sorted(backup.read_bytes() for backup in self.backups()), sorted([first, second]))

    def test_settings_from_the_earlier_readme_get_the_hook_before_a_tool_and_the_rules(self):
        self.write_settings({"hooks": {"PostToolUse": [PRE]}})
        r = self.setup()
        self.assertEqual(r.exit_code, 1)
        self.assertIn(b"PreToolUse hook", r.stdout)
        self.assertNotIn(b"PostToolUse hook", r.stdout)
        self.assertEqual(self.setup("--write").exit_code, 0)
        self.assertEqual(self.read_settings(), readme_settings())

    def test_a_hook_written_in_another_form_counts_and_is_left_as_it_is(self):
        elsewhere = self.install(NEW, self.h.root / "elsewhere")
        for handler in [
            {"type": "command", "command": "secret-run hook"},
            {"type": "command", "command": f"{elsewhere} hook", "timeout": 30},
            {"type": "command", "command": str(elsewhere), "args": ["hook"]},
            {"type": "command", "command": "secret-run hook --no-refuse"},
            {"type": "command", "command": "secret-run", "args": ["hook", "--no-refuse"]},
        ]:
            with self.subTest(handler=handler):
                given = {"hooks": {e: [{"hooks": [handler]}] for e in ("PreToolUse", "PostToolUse")}, "permissions": {"allow": RULES, "deny": [DENY]}}
                original = self.write_settings(given)
                r = self.setup("--write")
                self.assertEqual(r.exit_code, 0, r.stdout + r.stderr)
                self.assertEqual(self.settings.read_bytes(), original)

    def test_a_command_that_is_not_the_hook_does_not_count(self):
        for handler in [
            {"type": "command", "command": "secret-run hook", "args": []},
            {"type": "command", "command": "secret-run check"},
            {"type": "command", "command": "example-secret-run hook"},
        ]:
            with self.subTest(handler=handler):
                self.write_settings({"hooks": {"PostToolUse": [{"hooks": [handler]}]}})
                self.assertEqual(self.setup("--write").exit_code, 0)
                self.assertEqual(hooks_of(self.read_settings(), "PostToolUse"), [handler, *PRE["hooks"]])

    def test_a_file_that_is_not_settings_is_left_as_it_is_and_nothing_else_is_written(self):
        for text, said in [
            ('{"permissions": {"allow": [],}}', b"not JSON at line 1, column "),
            ('{\n  // a comment\n  "model": "dummy"\n}', b"line 2, column 3"),
            ("[]", b"not a JSON object"),
            ('{"hooks": []}', b"hooks is not an object"),
            ('{"permissions": {"allow": "Bash"}}', b"permissions.allow is not a list"),
        ]:
            for args in [(), ("--write",)]:
                with self.subTest(text=text, args=args):
                    original = self.write_settings(text)
                    r = self.setup(*args)
                    self.assertEqual(r.exit_code, 2)
                    self.assertIn(said, r.stderr)
                    self.assertEqual(self.settings.read_bytes(), original)
                    self.assertEqual(self.backups(), [])

    def test_an_empty_file_counts_as_no_settings(self):
        self.write_settings("")
        r = self.setup("--write")
        self.assertEqual(r.exit_code, 0)
        self.assertTrue(r.stdout.startswith(b"Added 5 entries to ~/.claude/settings.json:\n"), r.stdout)
        self.assertEqual(self.read_settings(), readme_settings())

    def test_an_older_secret_run_that_the_hook_would_start_is_named(self):
        for script in [OLD, ONE_COMMAND]:
            with self.subTest(script=script):
                self.settings.unlink(missing_ok=True)
                self.install(script)
                r = self.setup("--write")
                self.assertEqual(r.exit_code, 1)
                self.assertIn(b"\n\n1 problem:\n", r.stdout)
                self.assertIn(OLDER, flat(r.stdout))
                self.assertIn(named(self.program), r.stdout)
                self.assertEqual(self.read_settings(), readme_settings())
                self.assertEqual(self.setup().exit_code, 1)

    def test_an_older_secret_run_at_a_path_in_the_settings_is_named(self):
        old = self.install(OLD, self.h.root / "old")
        handler = {"type": "command", "command": str(old), "args": ["hook"]}
        self.write_settings({**readme_settings(), "hooks": {"PreToolUse": [{"hooks": [handler]}], "PostToolUse": [PRE]}})
        r = self.setup()
        self.assertEqual(r.exit_code, 1)
        self.assertIn(OLDER, flat(r.stdout))
        self.assertIn(named(old), r.stdout)
        self.assertNotIn(named(self.program), r.stdout)

    def test_the_secret_run_on_the_path_is_tried_for_a_hook_that_is_to_be_added(self):
        elsewhere = self.install(NEW, self.h.root / "elsewhere")
        self.install(OLD)
        self.write_settings({"hooks": {"PostToolUse": [{"hooks": [{"type": "command", "command": f"{elsewhere} hook"}]}]}})
        r = self.setup()
        self.assertIn(OLDER, flat(r.stdout))
        self.assertIn(named(self.program), r.stdout)
        self.assertNotIn(named(elsewhere), r.stdout)

    def test_a_secret_run_whose_hook_fails_is_named(self):
        self.install("#!/bin/sh\nexit 3\n")
        r = self.setup()
        self.assertIn("The hook runs a secret-run that exited with 3 when tried.", flat(r.stdout))
        self.assertIn(named(self.program), r.stdout)

    def test_a_secret_run_that_is_not_there_is_named(self):
        (self.bin / "secret-run").unlink()
        self.assertIn(b"\n  The hook runs secret-run, which is not on this PATH.\n", self.setup().stdout)
        gone = self.h.root / "gone" / "secret-run"
        self.write_settings({**readme_settings(), "hooks": {e: [{"hooks": [{"type": "command", "command": f"{gone} hook"}]}] for e in ("PreToolUse", "PostToolUse")}})
        r = self.setup()
        self.assertEqual(r.exit_code, 1)
        self.assertIn(b"The hook runs a secret-run that is not there:" + named(gone), r.stdout)

    def test_the_count_comes_first_and_the_command_to_run_on_a_line_of_its_own(self):
        self.write_settings({"hooks": {"PostToolUse": [PRE]}, "permissions": {"deny": [DENY]}})
        r = self.setup()
        self.assertEqual(
            r.stdout.decode().splitlines(),
            [
                "3 of 5 entries are missing in ~/.claude/settings.json:",
                "",
                "  PreToolUse hook                redacts Bash and Monitor output",
                "  allow Bash(set -o pipefail)    so rewritten Bash calls do not ask",
                "  allow Bash(secret-run redact)  so rewritten Bash calls do not ask",
                "",
                "Nothing was written. To add them, run in your own terminal:",
                "",
                "  secret-run setup --write",
            ],
        )
        self.assertIn(f"```text\n{r.stdout.decode()}```", (REPO / "README.md").read_text())
        written = self.setup("--write").stdout.decode().splitlines()
        self.assertEqual(written[:2], ["Added 3 entries to ~/.claude/settings.json:", ""])
        self.assertRegex(written[-1], r"^The file as it was is ~/\.claude/settings\.json\.[0-9-]+\.bak\.$")

    def test_each_line_fits_in_80_columns(self):
        self.install(OLD)
        for args in [(), ("--write",), ()]:
            with self.subTest(args=args):
                r = self.setup(*args)
                self.assertTrue(r.stdout)
                lines = [line for line in r.stdout.decode().splitlines() if str(self.program) not in line]
                self.assertLessEqual(max(map(len, lines)), 80, r.stdout.decode())

    def on_a_terminal(self, env: dict) -> bytes:
        """What setup prints when its standard output is a terminal."""
        parent, child = pty.openpty()
        env = {"PATH": f"{self.bin}:{SYSTEM_PATH}", "HOME": str(self.h.home), "PYTHONPATH": str(REPO), **env}
        with subprocess.Popen([sys.executable, "-m", "secret_run", "setup"], cwd=self.h.work, env=env, stdout=child) as proc:
            os.close(child)
            output = b""
            # Linux ends the read with EIO, not an empty read, once the child's side is closed.
            while chunk := self._read(parent):
                output += chunk
            proc.wait(timeout=60)
        os.close(parent)
        return output

    @staticmethod
    def _read(fd: int) -> bytes:
        try:
            return os.read(fd, 4096)
        except OSError:
            return b""

    def test_colors_only_on_a_terminal_and_never_with_no_color(self):
        self.assertIn(b"\x1b[1m", self.on_a_terminal({}))
        plain = self.on_a_terminal({"NO_COLOR": "1"})
        self.assertIn(b"secret-run setup --write", plain)
        self.assertNotIn(b"\x1b[", plain)
        self.assertNotIn(b"\x1b[", self.setup().stdout)

    def test_trying_the_hook_leaves_the_home_of_the_user_as_it_was(self):
        self.setup()
        self.assertFalse((self.h.home / ".local").exists())

    def test_a_hook_after_a_tool_only_for_some_tools_is_named(self):
        narrow = {**readme_settings(), "hooks": {"PreToolUse": [PRE], "PostToolUse": [{"matcher": "Bash", **PRE}]}}
        self.write_settings(narrow)
        r = self.setup()
        self.assertEqual(r.exit_code, 1)
        self.assertIn("The PostToolUse hook runs only for tools that match 'Bash';", flat(r.stdout))
        narrow["hooks"]["PostToolUse"].append(PRE)
        self.write_settings(narrow)
        self.assertEqual(self.setup().exit_code, 0)
        self.write_settings({**readme_settings(), "hooks": {"PreToolUse": [{"matcher": "Bash|Monitor", **PRE}], "PostToolUse": [PRE]}})
        self.assertEqual(self.setup().exit_code, 0)

    def test_write_is_refused_when_a_claude_code_tool_runs_it(self):
        child = {"CLAUDECODE": "1", "CLAUDE_CODE_CHILD_SESSION": "1"}
        r = self.setup("--write", env=child)
        self.assertEqual(r.exit_code, 2)
        self.assertIn(b"run it in your own terminal", r.stderr)
        self.assertFalse(self.settings.parent.exists())
        self.assertEqual(self.setup(env=child).exit_code, 1)
        self.assertEqual(self.setup("--write", env={"CLAUDECODE": "1"}).exit_code, 0)

    def test_the_file_can_be_chosen_and_the_config_dir_of_claude_code_is_followed(self):
        local = self.h.work / ".claude" / "settings.local.json"
        r = self.setup(f"--settings={local}", "--write")
        self.assertEqual(r.exit_code, 0, r.stdout + r.stderr)
        self.assertEqual(json.loads(local.read_text()), readme_settings())
        config = self.h.root / "config"
        self.assertEqual(self.setup("--write", env={"CLAUDE_CONFIG_DIR": str(config)}).exit_code, 0)
        self.assertEqual(json.loads((config / "settings.json").read_text()), readme_settings())
        self.assertIn(f"secret-run setup --settings {self.settings} --write".encode(), self.setup("--settings", str(self.settings), env={"CLAUDE_CONFIG_DIR": str(config)}).stdout)
        self.assertFalse(self.settings.parent.exists())

    def test_a_linked_settings_file_stays_a_link(self):
        kept = self.h.root / "kept" / "settings.json"
        kept.parent.mkdir()
        kept.write_text("{}\n")
        self.settings.parent.mkdir()
        self.settings.symlink_to(kept)
        self.assertEqual(self.setup("--write").exit_code, 0)
        self.assertTrue(self.settings.is_symlink())
        self.assertEqual(json.loads(kept.read_text()), readme_settings())
        self.assertEqual([p.read_text() for p in kept.parent.glob("settings.json.*.bak")], ["{}\n"])

    def test_wrong_arguments_are_refused(self):
        for args in [("--settings",), ("--force",), ("extra",)]:
            with self.subTest(args=args):
                r = self.setup(*args)
                self.assertEqual(r.exit_code, 2)
                self.assertIn(b"usage:", r.stderr)

    def test_a_profile_named_setup_still_runs_a_command(self):
        self.h.declare(f'[profiles.setup]\ncommands = ["{sys.executable}"]\n')
        r = self.h.run("setup", "--", sys.executable, "-c", "print('ran')")
        self.assertEqual((r.exit_code, r.stdout), (0, b"ran\n"), r.stderr)


if __name__ == "__main__":
    unittest.main()
