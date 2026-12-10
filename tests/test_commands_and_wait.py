import signal
import sys
import time
import unittest
from pathlib import Path

from tests.harness import Harness

PROFILES = f"""
[profiles.none]

[profiles.upload]
secrets = ["DUMMY_TOKEN"]
commands = ["{sys.executable}"]
scan = ["."]

[profiles.sign]
secrets = ["DUMMY_PEM"]
commands = ["{sys.executable}"]
"""


class CommandsTest(unittest.TestCase):
    def setUp(self):
        self.h = Harness(self)
        self.h.declare(PROFILES, as_file=("DUMMY_PEM",))

    def test_a_command_the_profile_does_not_list_is_refused_before_any_secret_is_read(self):
        marker = self.h.out / "ran"
        r = self.h.run("upload", "--", "/bin/sh", "-c", f"touch {marker}; printenv DUMMY_TOKEN | rev")
        self.assertEqual(r.exit_code, 2)
        self.assertIn(b"/bin/sh", r.stderr)
        self.assertEqual(self.h.source_calls(), [])
        self.assertFalse(marker.exists())

    def test_the_listed_command_runs(self):
        r = self.h.run("upload", "--", *self.h.child("--exit", "4"))
        self.assertEqual(r.exit_code, 4, r.stderr)

    def test_a_profile_without_secrets_runs_any_command(self):
        r = self.h.run("none", "--", "/bin/sh", "-c", "exit 5")
        self.assertEqual(r.exit_code, 5, r.stderr)


class WaitTest(unittest.TestCase):
    def setUp(self):
        self.h = Harness(self)
        self.h.declare(PROFILES, as_file=("DUMMY_PEM",))

    def test_a_value_written_by_a_process_left_running_is_still_found(self):
        r =self.h.run("upload", "--", *self.h.child("--background-write", "1", str(self.h.work / "late.log")))
        self.assertEqual(r.exit_code, 86, r.stderr)
        self.assertIn(b"late.log", r.stderr)

    def test_a_process_left_running_too_long_is_reported_and_the_run_ends(self):
        started = time.monotonic()
        r = self.h.run("upload", "--", *self.h.child("--background-write", "30", str(self.h.out / "never.log")))
        self.assertLess(time.monotonic() - started, 20)
        self.assertEqual(r.exit_code, 0, r.stderr)
        self.assertIn(b"still running", r.stderr)

    def test_sigterm_reaches_the_command_and_the_secret_files_are_still_removed(self):
        recorded = self.h.out / "path"
        run = self.h.start("sign", "--", *self.h.child("--record-env", "DUMMY_PEM", str(recorded), "--sleep", "30"))
        self.h.wait_for_file(recorded)
        run.send_signal(signal.SIGTERM)
        run.communicate(timeout=20)
        self.assertEqual(run.returncode, 128 + signal.SIGTERM)
        self.assertFalse(Path(recorded.read_text()).exists())


if __name__ == "__main__":
    unittest.main()
