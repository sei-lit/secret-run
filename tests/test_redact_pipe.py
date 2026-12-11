"""`secret-run redact`: a filter for a pipe that replaces each recorded secret, as the hook does, while the output streams."""

import json
import os
import select
import shutil
import subprocess
import sys
import time
import unittest

from tests.harness import REPO, SYSTEM_PATH, Harness
from tests.test_hook import every_form

PROFILES = f"""
[profiles.upload]
secrets = ["DUMMY_PEM", "DUMMY_ESCAPED_PEM", "DUMMY_TOKEN", "DUMMY_PASS"]
commands = ["{sys.executable}"]

[profiles.redact]
commands = ["{sys.executable}"]
"""
BASH = shutil.which("bash", path=SYSTEM_PATH)


class RedactPipeTest(unittest.TestCase):
    def setUp(self):
        self.h = Harness(self)
        self.h.declare(PROFILES)
        self.state = self.h.home / ".local" / "state" / "secret-run"

    def record(self) -> None:
        r = self.h.run("upload", "--", sys.executable, "-c", "pass")
        self.assertEqual(r.exit_code, 0, r.stderr)

    def start(self) -> subprocess.Popen:
        proc = self.h.start("redact", stdin=subprocess.PIPE, cwd=self.h.out)
        self.addCleanup(lambda: proc.poll() is None and proc.kill())
        return proc

    def read_for(self, proc: subprocess.Popen, seconds: float) -> bytes:
        """What the filter prints within seconds, without waiting for it to end."""
        out, deadline = b"", time.monotonic() + seconds
        while (left := deadline - time.monotonic()) > 0:
            if select.select([proc.stdout], [], [], left)[0]:
                chunk = os.read(proc.stdout.fileno(), 65536)
                if not chunk:
                    break
                out += chunk
        return out

    def test_every_form_of_a_recorded_secret_is_replaced_and_other_bytes_pass_unchanged(self):
        self.record()
        text = b"plain \xff\xfe bytes\n" + every_form(self.h.values).encode() + b"last line without newline"
        r = self.h.run("redact", input=text, cwd=self.h.out)
        self.assertEqual(r.exit_code, 0, r.stderr)
        self.assertEqual(self.h.leaks(r.stdout), [])
        self.assertTrue(r.stdout.startswith(b"plain \xff\xfe bytes\n"))
        self.assertTrue(r.stdout.endswith(b"last line without newline"))
        for name in self.h.values:
            self.assertIn(f"[REDACTED:{name}]".encode(), r.stdout)

    def test_without_any_recorded_secret_everything_passes_unchanged(self):
        r = self.h.run("redact", input=b"nothing to hide\n", cwd=self.h.out)
        self.assertEqual((r.exit_code, r.stdout, r.stderr), (0, b"nothing to hide\n", b""))

    def test_a_line_goes_out_while_the_command_still_runs(self):
        self.record()
        proc = self.start()
        proc.stdin.write(f"token {self.h.values['DUMMY_TOKEN']}\nwaiting for more".encode())
        proc.stdin.flush()
        self.assertEqual(self.read_for(proc, 3), b"token [REDACTED:DUMMY_TOKEN]\nwaiting for more")

    def test_a_value_that_has_started_is_held_until_its_end_arrives(self):
        self.record()
        token = self.h.values["DUMMY_TOKEN"].encode()
        proc = self.start()
        proc.stdin.write(b"token " + token[:10])
        proc.stdin.flush()
        self.assertEqual(self.read_for(proc, 1.5), b"token ")
        proc.stdin.write(token[10:] + b" sent\n")
        proc.stdin.close()
        self.assertEqual(proc.stdout.read(), b"[REDACTED:DUMMY_TOKEN] sent\n")

    def test_a_secret_recorded_after_the_filter_started_is_replaced(self):
        proc = self.start()
        proc.stdin.write(b"before any run\n")
        proc.stdin.flush()
        self.assertEqual(self.read_for(proc, 1.5), b"before any run\n")
        self.record()
        proc.stdin.write(f"pass {self.h.values['DUMMY_PASS']}\n".encode())
        proc.stdin.close()
        self.assertEqual(proc.stdout.read(), b"pass [REDACTED:DUMMY_PASS]\n")

    def test_an_index_written_before_normalizing_is_still_used(self):
        self.record()
        for path in self.state.glob("*.index.json"):
            entry = json.loads(path.read_text())
            del entry["normalized"]
            path.write_text(json.dumps(entry))
        r = self.h.run("redact", input=f"token={self.h.values['DUMMY_TOKEN']}\n".encode(), cwd=self.h.out)
        self.assertEqual(r.stdout, b"token=[REDACTED:DUMMY_TOKEN]\n", r.stderr)

    def test_with_a_state_folder_it_cannot_trust_nothing_more_is_shown(self):
        self.record()
        self.state.chmod(0o755)
        r = self.h.run("redact", input=f"token {self.h.values['DUMMY_TOKEN']}\n".encode(), cwd=self.h.out)
        self.assertEqual(r.exit_code, 1)
        self.assertEqual(r.stdout, b"")
        self.assertIn(b"the rest of the output is not shown", r.stderr)

    def test_with_pipefail_the_exit_code_of_the_command_is_kept(self):
        self.record()
        script = f"set -o pipefail; {sys.executable} -c 'import sys; print(sys.argv[1]); sys.exit(3)' {self.h.values['DUMMY_TOKEN']} 2>&1 | {sys.executable} -m secret_run redact"
        env = {"PATH": SYSTEM_PATH, "HOME": str(self.h.home), "PYTHONPATH": str(REPO)}
        r = subprocess.run([BASH, "-c", script], env=env, capture_output=True, timeout=60)
        self.assertEqual(r.returncode, 3, r.stderr)
        self.assertEqual(r.stdout, b"[REDACTED:DUMMY_TOKEN]\n")

    def test_a_profile_named_redact_still_runs_a_command(self):
        r = self.h.run("redact", "--", sys.executable, "-c", "print('ran')")
        self.assertEqual((r.exit_code, r.stdout), (0, b"ran\n"), r.stderr)
