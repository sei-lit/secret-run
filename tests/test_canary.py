import json
import unittest

from tests.harness import COMMANDS, Harness, dummy_credential

PROFILES = f"""
[profiles.none]

[profiles.upload]
secrets = ["DUMMY_TOKEN", "DUMMY_PASS"]
commands = {COMMANDS}

[profiles.sign]
secrets = ["DUMMY_PEM"]
commands = {COMMANDS}

[profiles.sign-escaped]
secrets = ["DUMMY_ESCAPED_PEM"]
commands = {COMMANDS}

[profiles.publish]
secrets = ["CREDENTIAL", "BLOB"]
commands = {COMMANDS}
"""
EMITTED = ["./fake.log", "./fake.log.gz (gzip)", "./fake.zip!child.log", "./fake.zip!grandchild.log"]


class CanaryTest(unittest.TestCase):
    def setUp(self):
        self.h = Harness(self)
        self.credential = dummy_credential()
        self.h.put("CREDENTIAL", json.dumps(self.credential, indent=2).encode())
        self.h.put("BLOB", bytes(range(256)) * 4, end=b"")
        self.h.declare(PROFILES, as_file=("DUMMY_PEM", "DUMMY_ESCAPED_PEM", "CREDENTIAL", "BLOB"))

    def record(self) -> dict:
        return json.loads((self.h.work / "secrets.canary.json").read_text())

    def test_every_place_a_fake_value_was_written_to_is_recorded_and_no_real_value_reaches_the_command(self):
        # Trial c1: stdout, stderr, logs, gzip, zip and a file under HOME.
        r = self.h.run("canary", "upload", "--look-in", "~", "--", *self.h.child("--emit", "--exit", "3"))
        self.assertEqual(r.exit_code, 3, r.stderr)
        entry = self.record()["upload"]
        places = ["stderr", "stdout", *EMITTED, "~/fake-outside.log"]
        self.assertEqual(entry["written_to"], {"DUMMY_TOKEN": places, "DUMMY_PASS": places})
        self.assertEqual(entry["exit_code"], 3)
        self.assertIn("~", entry["looked_in"])
        self.assertEqual(self.h.source_calls(), [self.h.ref("DUMMY_TOKEN"), self.h.ref("DUMMY_PASS")])
        written = r.stdout + r.stderr + (self.h.work / "fake.log").read_bytes() + (self.h.home / "fake-outside.log").read_bytes()
        self.assertEqual(self.h.leaks(written), [])
        self.assertFalse((self.h.home / ".local" / "state" / "secret-run").exists())

    def test_a_fake_value_has_the_shape_of_the_real_one_so_a_tool_that_parses_it_goes_on(self):
        # Design review: a fake PEM key stopped a tool that reads a JSON credential before it wrote anything.
        for field, shape in (("account", r"[a-z]{8}@[a-z]{5}-[a-z]{9}\.[a-z]{7}\.[a-z]{3}"), ("key_id", r"([a-z][0-9]){20}")):
            with self.subTest(field):
                r = self.h.run("canary", "publish", "--", *self.h.tool("json-field", "CREDENTIAL", field))
                self.assertEqual(r.exit_code, 0, r.stderr)
                printed = r.stdout.decode().removeprefix(f"{field}: ").strip()
                self.assertRegex(printed, f"^{shape}$")
                self.assertNotEqual(printed, self.credential[field])

    def test_no_part_of_a_real_value_is_in_a_fake_one(self):
        for name, path in (("CREDENTIAL", self.h.out / "credential.json"), ("BLOB", self.h.out / "blob")):
            with self.subTest(name):
                r = self.h.run("canary", "publish", "--", *self.h.tool("dump", name, str(path)))
                self.assertEqual(r.exit_code, 0, r.stderr)
                fake, real = path.read_bytes(), self.h.raw[name][0]
                if name == "BLOB":
                    self.assertEqual(len(fake), len(real))
                    parts = [real]
                else:
                    self.assertEqual(json.loads(fake).keys(), self.credential.keys())
                    parts = [str(v).encode() for v in self.credential.values() if len(str(v)) >= 4]
                written = r.stdout + r.stderr + fake + (self.h.work / "secrets.canary.json").read_bytes()
                self.assertEqual([part for part in parts if part in written], [])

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
        self.assertNotEqual(copied.read_text(), self.h.values["DUMMY_PEM"])
        self.assertEqual(self.h.source_calls(), [self.h.ref("DUMMY_PEM")])

    def test_a_key_stored_on_one_line_keeps_its_armor_and_line_lengths(self):
        copied = self.h.out / "copied.pem"
        child = self.h.child("--copy-file", "{DUMMY_ESCAPED_PEM}", str(copied))
        r = self.h.run("canary", "sign-escaped", "--file", "DUMMY_ESCAPED_PEM", "--", *child)
        self.assertEqual(r.exit_code, 0, r.stderr)
        real, fake = self.h.values["DUMMY_ESCAPED_PEM"], copied.read_text()
        self.assertEqual([len(line) for line in fake.split("\\n")], [len(line) for line in real.split("\\n")])
        self.assertEqual(fake.split("\\n")[0], "-----BEGIN PRIVATE KEY-----")
        self.assertNotEqual(fake.split("\\n")[1], real.split("\\n")[1])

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
