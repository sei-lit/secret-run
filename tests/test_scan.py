import os
import re
import struct
import time
import unittest

from tests.harness import COMMANDS, Harness

PROFILES = f"""
[profiles.upload]
secrets = ["DUMMY_ESCAPED_PEM", "DUMMY_TOKEN", "DUMMY_PASS"]
commands = {COMMANDS}
scan = [".", "~"]

[profiles.unscanned]
secrets = ["DUMMY_TOKEN"]
commands = {COMMANDS}

[profiles.sign]
secrets = ["DUMMY_PEM"]
commands = {COMMANDS}

[profiles.sign-scanning-tmp]
secrets = ["DUMMY_PEM"]
commands = {COMMANDS}
scan = ["{{tmp}}"]

[profiles.misspelled]
secrets = ["DUMMY_TOKEN"]
commands = {COMMANDS}
scan = ["./biuld"]
"""
REPORT = re.compile(rb"^secret-run: (\w+) was written to (.+)$", re.MULTILINE)


class ScanTest(unittest.TestCase):
    def setUp(self):
        self.h = Harness(self)
        self.h.declare(PROFILES.replace("{tmp}", str(self.h.tmp)), as_file=("DUMMY_PEM",))

    def reported(self, stderr: bytes) -> set[tuple[str, str]]:
        return {
            (secret.decode(), path.decode().replace(str(self.h.work), "work").replace(str(self.h.home), "home"))
            for secret, path in REPORT.findall(stderr)
        }

    def test_a_value_written_to_a_file_fails_the_run_with_86_and_names_secret_and_file(self):
        # Trials P2 and b1: plain logs, a gzip log, a zip archive and a file under HOME.
        r = self.h.run("upload", "--", *self.h.child("--emit"))
        self.assertEqual(r.exit_code, 86, r.stderr)
        files = ["work/fake.log", "work/fake.log.gz (gzip)", "work/fake.zip!child.log", "work/fake.zip!grandchild.log", "home/fake-outside.log"]
        secrets = ["DUMMY_ESCAPED_PEM", "DUMMY_TOKEN", "DUMMY_PASS"]
        self.assertEqual(self.reported(r.stderr), {(s, f) for s in secrets for f in files})
        self.assertEqual(self.h.leaks(r.stderr), [])
        self.assertEqual(self.h.leaks(r.stdout), [])

    def test_a_run_that_writes_no_value_keeps_the_exit_code_of_the_command(self):
        r = self.h.run("upload", "--", *self.h.child("--exit", "3"))
        self.assertEqual(r.exit_code, 3, r.stderr)
        self.assertEqual(self.reported(r.stderr), set())

    def test_86_says_what_the_command_exited_with(self):
        # Design review: 86 replaced the command's own exit code, which was then lost.
        r = self.h.run("upload", "--", "/bin/sh", "-c", 'printf %s "$DUMMY_TOKEN" > written.log; exit 3')
        self.assertEqual(r.exit_code, 86, r.stderr)
        self.assertIn(b"/bin/sh exited with 3", r.stderr)

    def test_a_file_that_the_run_before_wrote_just_before_is_not_reported_again(self):
        # Design review: a run started within a second of the previous one reported that run's file as its own.
        first = self.h.run("upload", "--", "/bin/sh", "-c", 'printf %s "$DUMMY_TOKEN" > written.log')
        self.assertEqual(first.exit_code, 86, first.stderr)
        os.utime(self.h.work / "written.log")
        r = self.h.run("upload", "--", "true")
        self.assertEqual(r.exit_code, 0, r.stderr)

    def test_a_file_that_the_command_writes_again_is_reported_again(self):
        (self.h.work / "written.log").write_text("nothing secret\n")
        r = self.h.run("upload", "--", "/bin/sh", "-c", 'printf %s "$DUMMY_TOKEN" > written.log')
        self.assertEqual(r.exit_code, 86, r.stderr)

    def test_a_scan_folder_that_is_not_there_is_reported(self):
        # Design review: a misspelled scan folder was looked at silently, so nothing was found.
        r = self.h.run("misspelled", "--", "true")
        self.assertEqual(r.exit_code, 0, r.stderr)
        self.assertIn(f"{self.h.work}/biuld is not a folder".encode(), r.stderr)

    def test_files_that_changed_before_the_run_are_not_reported(self):
        (self.h.work / "old.log").write_text(self.h.values["DUMMY_TOKEN"])
        time.sleep(2)
        r = self.h.run("upload", "--", "true")
        self.assertEqual(r.exit_code, 0, r.stderr)

    def test_a_profile_without_scan_looks_beside_the_declaration_and_under_your_home(self):
        r = self.h.run("unscanned", "--", *self.h.child("--emit"))
        self.assertEqual(r.exit_code, 86, r.stderr)
        files = ["work/fake.log", "work/fake.log.gz (gzip)", "work/fake.zip!child.log", "work/fake.zip!grandchild.log", "home/fake-outside.log"]
        self.assertEqual(self.reported(r.stderr), {("DUMMY_TOKEN", f) for f in files})

    def test_a_named_pipe_in_a_scanned_folder_does_not_stop_the_scan(self):
        r = self.h.run("upload", "--", *self.h.child("--mkfifo", str(self.h.work / "pipe")))
        self.assertEqual(r.exit_code, 0, r.stderr)

    def test_a_file_that_cannot_be_read_is_reported_as_not_looked_at(self):
        locked = self.h.work / "locked.log"
        r = self.h.run("upload", "--", "/bin/sh", "-c", f"echo hidden > {locked} && chmod 000 {locked}")
        self.assertEqual(r.exit_code, 0, r.stderr)
        self.assertIn(f"could not look inside {locked}".encode(), r.stderr)

    def test_an_encrypted_zip_member_is_reported_as_not_looked_at(self):
        archive = self.h.work / "encrypted.zip"
        # A local file header whose flag bit 0 marks the member as encrypted.
        member = b"secret.log"
        header = b"PK\x03\x04" + struct.pack("<HHHHHIIIHH", 20, 1, 0, 0, 0, 0, 4, 4, len(member), 0) + member + b"xxxx"
        central = b"PK\x01\x02" + struct.pack("<HHHHHHIIIHHHHHII", 20, 20, 1, 0, 0, 0, 0, 4, 4, len(member), 0, 0, 0, 0, 0, 0) + member
        end = b"PK\x05\x06" + struct.pack("<HHHHIIH", 0, 0, 1, 1, len(central), len(header), 0)
        r = self.h.run("upload", "--", *self.h.child("--write-bytes", str(archive), (header + central + end).hex()))
        self.assertEqual(r.exit_code, 0, r.stderr)
        self.assertIn(f"could not look inside {archive}".encode(), r.stderr)

    def test_the_secret_files_of_another_run_are_not_reported(self):
        recorded, go = self.h.out / "path", self.h.out / "go"
        first = self.h.start("sign", "--", *self.h.child("--record-env", "DUMMY_PEM", str(recorded), "--wait-for", str(go)))
        self.h.wait_for_file(recorded)
        r = self.h.run("sign-scanning-tmp", "--", "true")
        go.touch()
        first.communicate(timeout=60)
        self.assertEqual(r.exit_code, 0, r.stderr)
        self.assertEqual(first.returncode, 0)


if __name__ == "__main__":
    unittest.main()
