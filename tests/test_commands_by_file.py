import os
import pwd
import shutil
import unittest

from tests.harness import SYSTEM_PATH, Harness

PROFILES = """
[profiles.release]
secrets = ["DUMMY_TOKEN"]
commands = ["scripts/tool", "true"]

[profiles.home]
secrets = ["DUMMY_TOKEN"]
commands = ["~/bin/tool"]
"""
# Says whether it got the secret, and which of the files it is, without printing the value.
TOOL = '#!/bin/sh\n[ -n "$DUMMY_TOKEN" ] && echo "{name} got the secret"\nexit 0\n'


class CommandsByFileTest(unittest.TestCase):
    """An entry written as a path is the file it names, relative to the declaration, from wherever the run starts."""

    def setUp(self):
        self.h = Harness(self)
        self.h.declare(PROFILES)
        self.tool = self.write_tool(self.h.work / "scripts" / "tool", "declared")

    def write_tool(self, path, name):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(TOOL.format(name=name))
        path.chmod(0o755)
        return path

    def assert_refused(self, *args, **kwargs):
        calls = len(self.h.source_calls())
        r = self.h.run(*args, **kwargs)
        self.assertEqual((r.exit_code, r.stdout), (2, b""), r.stderr)
        self.assertEqual(len(self.h.source_calls()), calls)
        return r

    def test_every_spelling_of_the_declared_file_runs_it(self):
        sub = self.h.work / "a" / "b"
        sub.mkdir(parents=True)
        for cwd, spelling in [
            (self.h.work, "scripts/tool"),
            (self.h.work, "./scripts/tool"),
            (self.h.work, str(self.tool)),
            (sub, "../../scripts/tool"),
        ]:
            with self.subTest(spelling):
                r = self.h.run("release", "--", spelling, cwd=cwd)
                self.assertEqual((r.exit_code, r.stdout), (0, b"declared got the secret\n"), r.stderr)

    def test_another_file_with_the_declared_spelling_is_refused(self):
        # Compared as text, a scripts/tool in any folder below the declaration got the secrets.
        sub = self.h.work / "sub"
        self.write_tool(sub / "scripts" / "tool", "other")
        r = self.assert_refused("release", "--", "scripts/tool", cwd=sub)
        self.assertIn(f"runs only scripts/tool, true, not 'scripts/tool' ({sub}/scripts/tool)".encode(), r.stderr)

    def test_a_name_runs_only_when_the_callers_path_leads_to_the_declared_file(self):
        r = self.h.run("release", "--", "tool", parent_env={"PATH": f"{self.tool.parent}:{SYSTEM_PATH}"})
        self.assertEqual((r.exit_code, r.stdout), (0, b"declared got the secret\n"), r.stderr)
        other = self.write_tool(self.h.out / "tool", "other")
        self.assert_refused("release", "--", "tool", parent_env={"PATH": f"{other.parent}:{SYSTEM_PATH}"})

    def test_the_declared_file_is_what_runs_even_where_the_command_gets_another_path(self):
        # Without PATH in passthrough, the command's own PATH does not lead to the file that the caller's PATH led to.
        text = (self.h.work / "secrets.toml").read_text()
        self.h.write_declaration(text.replace('passthrough = ["PATH", ', "passthrough = ["))
        r = self.h.run("release", "--", "tool", parent_env={"PATH": f"{self.tool.parent}:{SYSTEM_PATH}"})
        self.assertEqual((r.exit_code, r.stdout), (0, b"declared got the secret\n"), r.stderr)

    def test_a_link_to_the_declared_file_under_the_same_name_runs_it(self):
        os.symlink(self.tool, self.h.out / "tool")
        r = self.h.run("release", "--", "tool", parent_env={"PATH": f"{self.h.out}:{SYSTEM_PATH}"})
        self.assertEqual((r.exit_code, r.stdout), (0, b"declared got the secret\n"), r.stderr)

    def test_the_declared_file_under_another_name_is_refused(self):
        # One program installed under several names does what the name says.
        os.symlink(self.tool, self.h.work / "scripts" / "other")
        self.assert_refused("release", "--", "scripts/other")

    def test_an_entry_without_a_slash_is_compared_as_written(self):
        self.assertEqual(self.h.run("release", "--", "true").exit_code, 0)
        self.assert_refused("release", "--", "/usr/bin/true")

    def test_a_tilde_in_an_entry_is_the_accounts_home_not_the_callers_home(self):
        self.write_tool(self.h.home / "bin" / "tool", "other")
        self.assert_refused("home", "--", str(self.h.home / "bin" / "tool"))
        r = self.h.run("check")
        self.assertIn(f"'~/bin/tool' is not a program at {pwd.getpwuid(os.getuid()).pw_dir}/bin/tool", r.stderr.decode())

    def test_check_says_that_a_name_runs_what_the_path_finds_first(self):
        r = self.h.run("check")
        self.assertEqual(r.exit_code, 0, r.stderr)
        self.assertIn(f"command 'true' runs what the PATH it gets finds first, here {shutil.which('true', path=SYSTEM_PATH)}", r.stderr.decode())
        self.assertNotIn("'scripts/tool'", r.stderr.decode())


if __name__ == "__main__":
    unittest.main()
