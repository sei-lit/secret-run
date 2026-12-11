"""What a command leaves running after it ends: waited for, and stopped unless the profile keeps it."""

import os
import signal
import sys
import time
import unittest
from pathlib import Path

from tests.harness import FAKES, Harness

PROFILES = f"""
[profiles.none]

[profiles.upload]
secrets = ["DUMMY_TOKEN"]
commands = ["{sys.executable}"]
scan = ["."]
passthrough = ["PYTHONPATH"]

[profiles.killed]
secrets = ["DUMMY_TOKEN", "DUMMY_PEM"]
commands = ["{sys.executable}"]
scan = ["."]
"""


def running(pid: int, wait: float = 3) -> bool:
    """Whether the process is still there after up to wait seconds, which its new parent may take to reap it."""
    deadline = time.monotonic() + wait
    while True:
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            return False
        if time.monotonic() > deadline:
            return True
        time.sleep(0.1)


class LingeringTest(unittest.TestCase):
    def setUp(self):
        self.h = Harness(self)
        self.h.declare(PROFILES)

    def daemon(self, profile: str, seconds: str, linger: str = "30"):
        """A run whose command leaves a process in a new session that writes the value to work/late.log after seconds."""
        pid_file = self.h.out / "daemon.pid"
        r = self.h.run(profile, "--", *self.h.child("--daemon-write", seconds, str(self.h.work / "late.log"), linger, str(pid_file)))
        pid = int(pid_file.read_text())
        self.addCleanup(lambda: running(pid, 0) and os.kill(pid, signal.SIGKILL))
        return r, pid

    def test_a_process_left_in_a_new_session_that_holds_a_value_is_waited_for_and_then_stopped(self):
        r, pid = self.daemon("upload", "2")
        self.assertEqual(r.exit_code, 86, r.stderr)
        self.assertIn(b"late.log", r.stderr)
        self.assertIn(f"(pid {pid}, holding DUMMY_TOKEN)".encode(), r.stderr)
        self.assertIn(b"stopped", r.stderr)
        self.assertFalse(running(pid))

    def test_a_profile_can_keep_what_its_command_leaves_running(self):
        self.h.declare(PROFILES + f'[profiles.keep]\nsecrets = ["DUMMY_TOKEN"]\ncommands = ["{sys.executable}"]\nscan = ["."]\nlinger = "keep"\n')
        r, pid = self.daemon("keep", "1")
        self.assertEqual(r.exit_code, 86, r.stderr)
        self.assertIn(b"which the profile allows", r.stderr)
        self.assertNotIn(b"stopped", r.stderr)
        self.assertTrue(running(pid, 0))

    def test_a_process_left_in_the_process_group_is_stopped_before_it_writes(self):
        late = self.h.out / "late.log"
        started = time.monotonic()
        r = self.h.run("upload", "--", *self.h.child("--background-write", "7", str(late)))
        self.assertEqual(r.exit_code, 0, r.stderr)
        self.assertIn(b"stopped", r.stderr)
        time.sleep(max(8 - (time.monotonic() - started), 0))
        self.assertFalse(late.exists())

    def test_a_profile_without_secrets_does_not_wait_for_what_its_command_leaves_running(self):
        started = time.monotonic()
        r = self.h.run("none", "--", *self.h.child("--background-write", "6", str(self.h.out / "late.log")))
        self.assertEqual(r.exit_code, 0, r.stderr)
        self.assertLess(time.monotonic() - started, 4)

    def test_a_daemon_started_with_a_secret_does_not_answer_a_later_run_without_it(self):
        daemon = [sys.executable, str(FAKES / "fake_daemon.py"), str(self.h.root / "daemon")]
        built = self.h.run("upload", "--", *daemon, "build")
        self.assertIn(b"built", built.stdout, built.stderr)
        status = self.h.run("none", "--", *daemon, "status")
        self.addCleanup(self.h.run, "none", "--", *daemon, "stop")
        self.assertIn(b"last build -; own environment -", status.stdout, status.stderr)
        self.assertEqual(self.h.leaks(status.stdout), [])

    def test_a_run_inside_a_command_does_not_stop_the_command_that_holds_the_same_value(self):
        inner = [sys.executable, "-m", "secret_run", "upload", "--", sys.executable, "-c", "pass"]
        record = self.h.out / "inner.txt"
        outer = f"import subprocess, sys\nr = subprocess.run({inner!r}, capture_output=True)\nopen({str(record)!r}, 'wb').write(b'%d ' % r.returncode + r.stderr)"
        r = self.h.run("upload", "--", sys.executable, "-c", outer)
        self.assertEqual(r.exit_code, 0, r.stderr)
        self.assertEqual(record.read_bytes(), b"0 ")
        self.assertNotIn(b"stopped", r.stderr)

    def test_a_run_does_not_stop_the_command_of_another_run_of_the_same_profile(self):
        started = self.h.out / "first.started"
        first = self.h.start("upload", "--", *self.h.child("--record-env", "PATH", str(started), "--sleep", "6"))
        self.h.wait_for_file(started)
        second = self.h.run("upload", "--", *self.h.child("--exit", "0"))
        self.assertEqual(second.exit_code, 0, second.stderr)
        self.assertNotIn(b"stopped", second.stderr)
        first.communicate(timeout=30)
        self.assertEqual(first.returncode, 0)

    def test_when_secret_run_is_killed_the_command_is_stopped_and_the_files_are_still_looked_at(self):
        self.h.declare(PROFILES, as_file=("DUMMY_PEM",))
        pid_file, log = self.h.out / "command.pid", self.h.work / "dev.log"
        server = f"import os, time\nopen({str(pid_file)!r}, 'w').write(str(os.getpid()))\n"
        server += f"while True:\n    open({str(log)!r}, 'a').write(os.environ['DUMMY_TOKEN'] + '\\n')\n    time.sleep(0.2)\n"
        run = self.h.start("killed", "--", sys.executable, "-c", server)
        self.h.wait_for_file(log)
        pid = int(pid_file.read_text())
        self.addCleanup(lambda: running(pid, 0) and os.kill(pid, signal.SIGKILL))
        run.kill()
        _, stderr = run.communicate(timeout=30)
        self.assertIn(b"dev.log", stderr)
        self.assertFalse(running(pid))
        self.assertEqual(list(self.h.tmp.glob("secret-run-*/run-*")), [])

    def test_linger_is_stop_or_keep(self):
        self.h.declare(f'[profiles.p]\nsecrets = ["DUMMY_TOKEN"]\ncommands = ["{sys.executable}"]\nlinger = "forever"\n')
        r = self.h.run("check")
        self.assertEqual(r.exit_code, 2)
        self.assertIn(b'profiles.p.linger must be "stop" or "keep"', r.stderr)


if __name__ == "__main__":
    unittest.main()
