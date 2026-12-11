import json
import secrets
import signal
import unittest

from tests.harness import COMMANDS, ENV, Harness

PROFILES = f"""
[profiles.none]

[profiles.build]
secrets = []

[profiles.upload]
secrets = ["DUMMY_TOKEN", "DUMMY_PASS"]
commands = {COMMANDS}
"""


class ClosedEnvironmentTest(unittest.TestCase):
    def setUp(self):
        self.h = Harness(self)
        self.h.declare(PROFILES)

    def test_parent_variables_outside_passthrough_do_not_reach_the_command(self):
        # Trials i1 and P1: an unrelated session token and every secret are already in the parent.
        parent = {"PARENT_SESSION_TOKEN": "dummy-inherited-" + secrets.token_hex(4), **self.h.values}
        for profile in ("none", "build"):
            with self.subTest(profile=profile):
                r = self.h.run(profile, "--", ENV, parent_env=parent)
                self.assertEqual(r.exit_code, 0, r.stderr)
                self.assertEqual(r.child_env_names(), {"PATH", "HOME", "TMPDIR"})

    def test_a_profile_adds_only_its_own_secrets(self):
        r = self.h.run("upload", "--", ENV)
        self.assertEqual(r.exit_code, 0, r.stderr)
        self.assertEqual(r.child_env_names(), {"PATH", "HOME", "TMPDIR", "DUMMY_TOKEN", "DUMMY_PASS"})
        self.assertEqual(self.h.source_calls(), [self.h.ref("DUMMY_TOKEN"), self.h.ref("DUMMY_PASS")])

    def test_the_command_receives_each_value_without_the_trailing_newline_of_the_source(self):
        received = self.h.out / "env.json"
        r = self.h.run("upload", "--", *self.h.child("--env-json", str(received)))
        self.assertEqual(r.exit_code, 0, r.stderr)
        env = json.loads(received.read_text())
        self.assertEqual(env["DUMMY_TOKEN"], self.h.values["DUMMY_TOKEN"])
        self.assertEqual(env["DUMMY_PASS"], self.h.values["DUMMY_PASS"])

    def test_the_exit_code_of_the_command_is_returned(self):
        r = self.h.run("none", "--", *self.h.child("--exit", "7"))
        self.assertEqual(r.exit_code, 7)

    def test_a_command_that_does_not_exist_exits_127(self):
        r = self.h.run("none", "--", "no-such-command-" + secrets.token_hex(4))
        self.assertEqual(r.exit_code, 127)

    def test_a_command_killed_by_a_signal_exits_128_plus_the_signal_number(self):
        r = self.h.run("none", "--", "/bin/sh", "-c", "kill -TERM $$")
        self.assertEqual(r.exit_code, 128 + signal.SIGTERM)

    def test_a_file_that_is_not_executable_exits_126(self):
        script = self.h.work / "not-executable"
        script.write_text("#!/bin/sh\n")
        r = self.h.run("none", "--", str(script))
        self.assertEqual(r.exit_code, 126)

    def test_a_value_that_cannot_be_put_in_the_environment_exits_2(self):
        for label, value in (("empty", ""), ("NUL byte", "before\0after")):
            with self.subTest(label):
                self.h.values_file.write_text(json.dumps({self.h.ref("DUMMY_TOKEN"): value, self.h.ref("DUMMY_PASS"): "x" * 8}))
                received = self.h.out / "env.json"
                r = self.h.run("upload", "--", *self.h.child("--env-json", str(received)))
                self.assertEqual(r.exit_code, 2)
                self.assertIn(b"DUMMY_TOKEN", r.stderr)
                self.assertFalse(received.exists())

    def test_a_secret_that_cannot_be_read_exits_2_before_the_command_starts(self):
        self.h.values_file.write_text("{}")
        received = self.h.out / "env.json"
        r = self.h.run("upload", "--", *self.h.child("--env-json", str(received)))
        self.assertEqual(r.exit_code, 2)
        self.assertIn(b"DUMMY_TOKEN", r.stderr)
        self.assertFalse(received.exists())


if __name__ == "__main__":
    unittest.main()
