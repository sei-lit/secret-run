import gzip
import json
import os
import re
import signal
import stat
import unittest
from pathlib import Path

from tests.harness import COMMANDS, Harness

PROFILES = f"""
[profiles.none]

[profiles.sign]
secrets = ["DUMMY_PEM", "DUMMY_ESCAPED_PEM", "DUMMY_TOKEN"]
commands = {COMMANDS}
"""
KEYS = ("DUMMY_PEM", "DUMMY_ESCAPED_PEM")


class AsFileTest(unittest.TestCase):
    def setUp(self):
        self.h = Harness(self)
        self.h.declare(PROFILES, as_file=KEYS)

    def test_as_file_secrets_reach_the_command_as_paths_to_owner_only_files(self):
        received, state = self.h.out / "env.json", self.h.out / "state"
        r = self.h.run("sign", "--", *self.h.child("--env-json", str(received), "--still-there", "DUMMY_PEM", str(state)))
        self.assertEqual(r.exit_code, 0, r.stderr)
        env = json.loads(received.read_text())
        self.assertEqual(env["DUMMY_TOKEN"], self.h.values["DUMMY_TOKEN"])
        for name in KEYS:
            with self.subTest(name):
                self.assertNotEqual(env[name], self.h.values[name])
                self.assertFalse(Path(env[name]).exists(), "removed after the run")
        self.assertEqual(state.read_text(), "present")

    def test_values_passed_as_files_appear_nowhere_the_command_writes(self):
        # Trials F3 and P3: the command writes every value it holds in every form; it holds only paths.
        r = self.h.run("sign", "--", *self.h.child("--emit"))
        # The one value it holds in its environment is found in the files it wrote beside the declaration and under HOME.
        self.assertEqual(r.exit_code, 86, r.stderr)
        self.assertEqual(set(re.findall(rb"secret-run: (\w+) was written to", r.stderr)), {b"DUMMY_TOKEN"})
        written = r.stdout + r.stderr
        for path in (self.h.work / "fake.log", self.h.home / "fake-outside.log"):
            written += path.read_bytes()
        written += gzip.decompress((self.h.work / "fake.log.gz").read_bytes())
        self.assertEqual([leak for leak in self.h.leaks(written) if leak[0] in KEYS], [])

    def test_the_file_holds_the_value_with_mode_600(self):
        recorded, go = self.h.out / "path", self.h.out / "go"
        probe = self.h.start("sign", "--", *self.h.child("--record-env", "DUMMY_PEM", str(recorded), "--wait-for", str(go)))
        self.h.wait_for_file(recorded)
        path = Path(recorded.read_text())
        self.assertEqual(path.read_text(), self.h.values["DUMMY_PEM"])
        self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
        go.touch()
        probe.communicate(timeout=60)
        self.assertEqual(probe.returncode, 0)


class LeftoverFilesTest(unittest.TestCase):
    def setUp(self):
        self.h = Harness(self)
        self.h.declare(PROFILES, as_file=KEYS)

    def test_the_files_of_a_run_killed_with_sigkill_are_removed(self):
        # Trial a1: the wrapper is killed with SIGKILL, which it cannot catch.
        recorded = self.h.out / "path"
        r = self.h.run("sign", "--", *self.h.child("--record-env", "DUMMY_PEM", str(recorded), "--kill-parent"))
        self.assertEqual(r.exit_code, -signal.SIGKILL)
        self.assertFalse(Path(recorded.read_text()).exists())

    def test_files_that_no_run_holds_any_more_are_removed_by_the_next_run(self):
        self.assertEqual(self.h.run("none", "--", "true").exit_code, 0)
        left = self.h.tmp / f"secret-run-{os.getuid()}" / "run-left"
        left.mkdir(mode=0o700)
        (left / ".lock").touch()
        (left / "DUMMY_PEM").write_text(self.h.values["DUMMY_PEM"])
        self.assertEqual(self.h.run("none", "--", "true").exit_code, 0)
        self.assertFalse(left.exists())

    def test_a_run_does_not_remove_the_files_of_a_run_that_is_still_going(self):
        recorded, go, state = self.h.out / "path", self.h.out / "go", self.h.out / "state"
        child = self.h.child("--record-env", "DUMMY_PEM", str(recorded), "--wait-for", str(go), "--still-there", "DUMMY_PEM", str(state))
        first = self.h.start("sign", "--", *child)
        self.h.wait_for_file(recorded)
        self.assertEqual(self.h.run("none", "--", "true").exit_code, 0)
        go.touch()
        first.communicate(timeout=60)
        self.assertEqual(first.returncode, 0)
        self.assertEqual(state.read_text(), "present")

    def test_a_shared_directory_for_the_files_is_refused(self):
        shared = self.h.tmp / f"secret-run-{os.getuid()}"
        shared.mkdir(mode=0o755)
        shared.chmod(0o755)
        r = self.h.run("sign", "--", "true")
        self.assertEqual(r.exit_code, 2)
        self.assertIn(b"700", r.stderr)


class FileOptionTest(unittest.TestCase):
    def setUp(self):
        self.h = Harness(self)
        self.h.declare(PROFILES, as_file=KEYS)

    def test_file_replaces_the_placeholder_with_a_path_and_keeps_the_value_out_of_the_environment(self):
        received, copy = self.h.out / "env.json", self.h.out / "copy"
        argv = self.h.child("--env-json", str(received), "--copy-file", "{DUMMY_TOKEN}", str(copy))
        r = self.h.run("sign", "--file", "DUMMY_TOKEN", "--", *argv)
        self.assertEqual(r.exit_code, 0, r.stderr)
        self.assertEqual(copy.read_text(), self.h.values["DUMMY_TOKEN"])
        self.assertNotIn("DUMMY_TOKEN", json.loads(received.read_text()))

    def test_file_needs_a_secret_of_the_profile_and_a_placeholder_and_reads_nothing_otherwise(self):
        cases = {
            "secret outside the profile": ["sign", "--file", "DUMMY_PASS", "--", "cat", "{DUMMY_PASS}"],
            "no placeholder": ["sign", "--file", "DUMMY_TOKEN", "--", "cat", "DUMMY_TOKEN"],
            "placeholder only in the command name": ["sign", "--file=DUMMY_TOKEN", "--", "{DUMMY_TOKEN}"],
            "no name": ["sign", "--file", "--", "true"],
            "unknown option": ["sign", "--files", "DUMMY_TOKEN", "--", "true"],
        }
        for label, args in cases.items():
            with self.subTest(label):
                r = self.h.run(*args)
                self.assertEqual(r.exit_code, 2, r.stderr)
                self.assertEqual(self.h.source_calls(), [])


if __name__ == "__main__":
    unittest.main()
