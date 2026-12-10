import os
import unittest

from tests.harness import SYSTEM_PATH, Harness

PROFILES = """
[profiles.release]
secrets = ["DUMMY_TOKEN"]
commands = ["scripts/tool", "true"]
"""
# Reports whether it got the secret, and which file it is, without printing the value.
TOOL = '#!/bin/sh\n[ -n "$DUMMY_TOKEN" ] && echo "{name} got the secret"\nexit 0\n'


class CommandsByFileTest(unittest.TestCase):
    """A command written as a path is the file it names, relative to the declaration, from wherever the run starts."""

    def setUp(self):
        self.h = Harness(self)
        self.h.declare(PROFILES)
        self.tool = self.write_tool(self.h.work / "scripts" / "tool", "declared")

    def write_tool(self, path, name):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(TOOL.format(name=name))
        path.chmod(0o755)
        return path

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
        # Before, the spelling was compared as text, so a scripts/tool in any folder below the declaration got the secrets.
        sub = self.h.work / "sub"
        self.write_tool(sub / "scripts" / "tool", "impostor")
        r = self.h.run("release", "--", "scripts/tool", cwd=sub)
        self.assertEqual(r.exit_code, 2)
        self.assertEqual(r.stdout, b"")
        self.assertIn(b"runs only scripts/tool, true, not 'scripts/tool'", r.stderr)
        self.assertEqual(self.h.source_calls(), [])

    def test_a_name_on_path_runs_only_when_path_leads_to_the_declared_file(self):
        r = self.h.run("release", "--", "tool", parent_env={"PATH": f"{self.tool.parent}:{SYSTEM_PATH}"})
        self.assertEqual((r.exit_code, r.stdout), (0, b"declared got the secret\n"), r.stderr)
        impostor = self.write_tool(self.h.out / "tool", "impostor")
        r = self.h.run("release", "--", "tool", parent_env={"PATH": f"{impostor.parent}:{SYSTEM_PATH}"})
        self.assertEqual(r.exit_code, 2)
        self.assertEqual(r.stdout, b"")

    def test_a_link_to_the_declared_file_runs_it(self):
        os.symlink(self.tool, self.h.out / "tool")
        r = self.h.run("release", "--", "tool", parent_env={"PATH": f"{self.h.out}:{SYSTEM_PATH}"})
        self.assertEqual((r.exit_code, r.stdout), (0, b"declared got the secret\n"), r.stderr)

    def test_another_name_of_the_same_file_is_refused(self):
        # A multi-call binary is one file under many names; the name decides what it does.
        os.symlink(self.tool, self.h.work / "scripts" / "other")
        r = self.h.run("release", "--", "scripts/other")
        self.assertEqual(r.exit_code, 2)
        self.assertEqual(r.stdout, b"")

    def test_a_bare_name_is_still_compared_as_written(self):
        self.assertEqual(self.h.run("release", "--", "true").exit_code, 0)
        self.assertEqual(self.h.run("release", "--", "/usr/bin/true").exit_code, 2)


if __name__ == "__main__":
    unittest.main()
