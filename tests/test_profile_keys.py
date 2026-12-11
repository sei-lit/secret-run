"""Keys of a profile: more parent variables for its commands, and files where a secret is expected to be."""

import secrets
import sys
import unittest

from tests.harness import COMMANDS, ENV, SYSTEM_PATH, Harness

PROFILES = f"""
[profiles.package]
secrets = ["TOKEN"]
commands = {COMMANDS}
passthrough = ["DUMMY_TOOL_HOME"]
scan = ["./build"]
expected = ["build/*.zip", "build/**/*.tar"]

[profiles.plain]
secrets = ["TOKEN"]
commands = {COMMANDS}
scan = ["./build"]
"""


def write(*paths: str) -> list[str]:
    """A command that writes the value of TOKEN to each path, inside a zip file for a path that ends in .zip."""
    body = "import os, sys, zipfile\nfor path in sys.argv[1:]:\n    os.makedirs(os.path.dirname(path), exist_ok=True)\n"
    body += "    if path.endswith('.zip'):\n        with zipfile.ZipFile(path, 'w') as z: z.writestr('config.txt', os.environ['TOKEN'])\n"
    body += "    else:\n        open(path, 'w').write(os.environ['TOKEN'])\n"
    return [sys.executable, "-c", body, *paths]


class PassthroughTest(unittest.TestCase):
    def setUp(self):
        self.h = Harness(self)
        self.h.put("TOKEN", b"dmytok_" + secrets.token_hex(12).encode())

    def test_the_passthrough_of_a_profile_reaches_its_commands_and_no_others(self):
        self.h.declare(PROFILES)
        for profile, expected in (("package", True), ("plain", False)):
            with self.subTest(profile):
                r = self.h.run(profile, "--", ENV, parent_env={"DUMMY_TOOL_HOME": "/dummy/tool"})
                self.assertEqual(r.exit_code, 0, r.stderr)
                self.assertTrue({"PATH", "HOME"} <= r.child_env_names())
                self.assertEqual("DUMMY_TOOL_HOME" in r.child_env_names(), expected)

    def test_the_passthrough_of_a_profile_cannot_have_the_variable_of_a_secret(self):
        for variable, keys in (("TOKEN", {}), ("TOOL_TOKEN", {"TOKEN": 'env = "TOOL_TOKEN"'})):
            with self.subTest(variable):
                self.h.declare(f"[profiles.p]\ncommands = {COMMANDS}\npassthrough = ['{variable}']\n", keys=keys)
                r = self.h.run("check")
                self.assertEqual(r.exit_code, 2)
                self.assertIn(f"profiles.p.passthrough has {variable}, the variable of a secret".encode(), r.stderr)

    def test_check_looks_for_a_command_on_the_path_that_the_profile_passes(self):
        tools = self.h.root / "tools"
        tools.mkdir()
        (tools / "dummy-tool").write_text("#!/bin/sh\n")
        (tools / "dummy-tool").chmod(0o755)
        profiles = '[profiles.with]\ncommands = ["dummy-tool"]\npassthrough = ["PATH"]\n\n[profiles.without]\ncommands = ["dummy-tool"]\n'
        self.h.write_declaration(f'version = 1\npassthrough = ["HOME"]\n\n{profiles}')
        r = self.h.run("check", parent_env={"PATH": f"{tools}:{SYSTEM_PATH}"})
        self.assertEqual(r.exit_code, 0, r.stderr)
        self.assertIn(f"profile 'with': command 'dummy-tool' runs what the PATH it gets finds first, here {tools}".encode(), r.stderr)
        self.assertIn(b"profile 'without': command 'dummy-tool' is not found from here on the PATH it gets", r.stderr)


class ExpectedTest(unittest.TestCase):
    def setUp(self):
        self.h = Harness(self)
        self.h.put("TOKEN", b"dmytok_" + secrets.token_hex(12).encode())
        self.h.declare(PROFILES)
        self.build = self.h.work / "build"
        self.build.mkdir()

    def test_a_secret_in_an_expected_file_is_reported_and_the_command_s_exit_code_kept(self):
        # Design review: a package that is right to hold the value made every run exit with 86.
        for path in ("build/app.zip", "build/out/a/app.tar"):
            with self.subTest(path):
                r = self.h.run("package", "--", *write(path))
                self.assertEqual(r.exit_code, 0, r.stderr)
                place = f"{self.h.work / path}!config.txt" if path.endswith(".zip") else str(self.h.work / path)
                self.assertEqual(r.stderr.decode(), f"secret-run: TOKEN is in {place}, where the profile expects it\n")

    def test_without_expected_the_same_file_exits_86(self):
        r = self.h.run("plain", "--", *write("build/app.zip"))
        self.assertEqual(r.exit_code, 86, r.stderr)
        self.assertIn(b"was written to", r.stderr)

    def test_a_secret_also_in_a_file_that_is_not_expected_exits_86(self):
        r = self.h.run("package", "--", *write("build/app.zip", "build/log.txt"))
        self.assertEqual(r.exit_code, 86, r.stderr)
        self.assertIn(b"where the profile expects it\n", r.stderr)
        self.assertIn(f"secret-run: TOKEN was written to {self.build / 'log.txt'}\n".encode(), r.stderr)

    def test_check_warns_of_an_expected_file_in_no_place_that_is_looked_at(self):
        elsewhere = self.h.out / "dist" / "*.zip"
        self.h.declare(f'[profiles.p]\nsecrets = ["TOKEN"]\ncommands = {COMMANDS}\nscan = ["./build"]\nexpected = ["{elsewhere}"]\n')
        r = self.h.run("check")
        self.assertEqual(r.exit_code, 0, r.stderr)
        self.assertIn(f"expected {elsewhere} is in no scan folder".encode(), r.stderr)


if __name__ == "__main__":
    unittest.main()
