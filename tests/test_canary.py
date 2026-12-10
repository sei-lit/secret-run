import base64
import json
import shutil
import subprocess
import unittest

from tests.harness import COMMANDS, Harness

PROFILES = f"""
[profiles.none]

[profiles.upload]
secrets = ["DUMMY_TOKEN", "DUMMY_PASS"]
commands = {COMMANDS}

[profiles.sign]
secrets = ["DUMMY_PEM"]
commands = {COMMANDS}
"""
EMITTED = ["./fake.log", "./fake.log.gz (gzip)", "./fake.zip!child.log", "./fake.zip!grandchild.log"]


class CanaryTest(unittest.TestCase):
    def setUp(self):
        self.h = Harness(self)
        self.h.declare(PROFILES, as_file=("DUMMY_PEM",))

    def record(self) -> dict:
        return json.loads((self.h.work / "secrets.canary.json").read_text())

    def test_every_place_a_fake_value_was_written_to_is_recorded_without_reading_a_secret(self):
        # Trial c1: stdout, stderr, logs, gzip, zip and a file under HOME.
        r = self.h.run("canary", "upload", "--look-in", "~", "--", *self.h.child("--emit", "--exit", "3"))
        self.assertEqual(r.exit_code, 3, r.stderr)
        entry = self.record()["upload"]
        places = ["stderr", "stdout", *EMITTED, "~/fake-outside.log"]
        self.assertEqual(entry["written_to"], {"DUMMY_TOKEN": places, "DUMMY_PASS": places})
        self.assertEqual(entry["exit_code"], 3)
        self.assertIn("~", entry["looked_in"])
        self.assertEqual(self.h.source_calls(), [])
        self.assertFalse((self.h.home / ".local" / "state" / "secret-run").exists())

    def test_folders_outside_the_default_ones_are_looked_at_only_when_named(self):
        r = self.h.run("canary", "upload", "--", *self.h.child("--emit"))
        self.assertEqual(r.exit_code, 0, r.stderr)
        entry = self.record()["upload"]
        self.assertEqual(entry["written_to"]["DUMMY_TOKEN"], ["stderr", "stdout", *EMITTED])
        self.assertNotIn("~", entry["looked_in"])
        self.assertIn(".", entry["looked_in"])

    def test_a_secret_passed_as_a_file_gets_a_fake_key_that_is_followed_where_it_is_copied(self):
        copied = self.h.out / "copied.pem"
        child = self.h.child("--copy-file", "{DUMMY_PEM}", str(copied))
        r = self.h.run("canary", "sign", "--file", "DUMMY_PEM", f"--look-in={self.h.out}", "--", *child)
        self.assertEqual(r.exit_code, 0, r.stderr)
        self.assertEqual(self.record()["sign"]["written_to"], {"DUMMY_PEM": [str(copied)]})
        self.assertTrue(copied.read_text().startswith("-----BEGIN PRIVATE KEY-----\n"))
        self.assertEqual(self.h.source_calls(), [])

    @unittest.skipUnless(shutil.which("openssl"), "needs openssl to parse the key")
    def test_the_fake_key_parses_as_a_p256_private_key(self):
        # A command that parses its key (xcodebuild, an App Store Connect client) refused the earlier PEM-shaped fake
        # before it wrote anything, so the canary run learned nothing about it.
        copied = self.h.out / "copied.pem"
        child = self.h.child("--copy-file", "{DUMMY_PEM}", str(copied))
        r = self.h.run("canary", "sign", "--file", "DUMMY_PEM", "--", *child)
        self.assertEqual(r.exit_code, 0, r.stderr)
        parsed = subprocess.run(["openssl", "pkey", "-in", str(copied), "-noout", "-text"], capture_output=True)
        self.assertEqual(parsed.returncode, 0, parsed.stderr)
        self.assertIn(b"prime256v1", parsed.stdout)
        body = b"".join(copied.read_bytes().splitlines()[1:-1])
        self.assertNotEqual(base64.b64decode(body), base64.b64decode(b"".join(self.second_key().splitlines()[1:-1])))

    def second_key(self) -> bytes:
        copied = self.h.out / "second.pem"
        self.h.run("canary", "sign", "--file", "DUMMY_PEM", "--", *self.h.child("--copy-file", "{DUMMY_PEM}", str(copied)))
        return copied.read_bytes()

    def test_each_profile_keeps_its_own_entry(self):
        self.h.run("canary", "upload", "--", "true")
        self.h.run("canary", "sign", "--", "true")
        self.assertEqual(self.record().keys(), {"upload", "sign"})

    def test_a_profile_without_secrets_is_refused(self):
        r = self.h.run("canary", "none", "--", "true")
        self.assertEqual(r.exit_code, 2)
        self.assertIn(b"no secrets", r.stderr)

    def test_look_in_is_only_for_canary(self):
        r = self.h.run("upload", "--look-in", ".", "--", "true")
        self.assertEqual(r.exit_code, 2)
        self.assertIn(b"unknown option --look-in", r.stderr)


if __name__ == "__main__":
    unittest.main()
