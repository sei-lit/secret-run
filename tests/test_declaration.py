import os
import shutil
import unittest

from tests.harness import SYSTEM_PATH, Harness

VALID = """\
version = 1
passthrough = ["PATH"]
default_source = "vault"

[sources.vault]
command = ["example-cli", "read", "{ref}"]

[secrets.API_TOKEN]
ref = "example-vault/api/token"

[profiles.deploy]
secrets = ["API_TOKEN"]
commands = ["example-deploy"]
"""

MISTAKES = {
    "no version": VALID.replace("version = 1\n", ""),
    "a version this tool does not read": VALID.replace("version = 1", "version = 3"),
    "the version as a string": VALID.replace("version = 1", 'version = "1"'),
    "a misspelled top-level key": 'pasthrough = ["HOME"]\n' + VALID,
    "a misspelled key in a secret": VALID.replace('ref = "', 'reff = "'),
    "a misspelled key in a profile": VALID.replace("secrets = [", "secret = ["),
    "a profile naming an undeclared secret": VALID.replace('secrets = ["API_TOKEN"]', 'secrets = ["API_TOKN"]'),
    "a secret that is also passed through": VALID.replace('passthrough = ["PATH"]', 'passthrough = ["PATH", "API_TOKEN"]'),
    "a secret without a source": VALID.replace('default_source = "vault"\n', ""),
    "a source that is not declared": VALID.replace('default_source = "vault"', 'default_source = "other"'),
    "a source command without {ref}": VALID.replace('"{ref}"', '"fixed"'),
    "a profile with secrets but no commands": VALID.replace('commands = ["example-deploy"]\n', ""),
    "a reserved profile name": VALID.replace("[profiles.deploy]", "[profiles.check]"),
    "the profile name of the hook": VALID.replace("[profiles.deploy]", "[profiles.hook]"),
    "a secret name that is not an environment variable name": VALID.replace("API_TOKEN]", '"API-TOKEN"]'),
    "a passthrough entry that is not a list": VALID.replace('passthrough = ["PATH"]', 'passthrough = "PATH"'),
    "text that is not TOML": "version = = 1\n",
    "allow_short that is not true or false": VALID.replace("[profiles.deploy]", 'allow_short = "yes"\n\n[profiles.deploy]'),
}


class DeclarationTest(unittest.TestCase):
    def setUp(self):
        self.h = Harness(self)

    def test_check_accepts_a_valid_declaration(self):
        self.h.write_declaration(VALID)
        r = self.h.run("check")
        self.assertEqual(r.exit_code, 0, r.stderr)
        self.assertIn(b"ok", r.stdout)

    def test_check_warns_about_scan_folders_and_commands_that_are_not_there(self):
        # Design review: check said ok for a misspelled scan folder.
        self.h.write_declaration(
            VALID.replace('commands = ["example-deploy"]', 'commands = ["example-deploy", "/bin/sh", "sh"]\nscan = [".", "./biuld"]')
        )
        r = self.h.run("check")
        self.assertEqual(r.exit_code, 0, r.stderr)
        self.assertIn(b"ok", r.stdout)
        warnings = r.stderr.decode().splitlines()
        self.assertEqual(len(warnings), 3, r.stderr)
        self.assertIn(f"scan folder {self.h.work}/biuld does not exist", warnings[0])
        self.assertIn("command 'example-deploy' is not found", warnings[1])
        self.assertIn(f"command 'sh' runs what the PATH it gets finds first, here {shutil.which('sh', path=SYSTEM_PATH)}", warnings[2])

    def test_check_looks_for_commands_on_the_path_that_they_get(self):
        self.h.write_declaration(VALID.replace('passthrough = ["PATH"]', "passthrough = []").replace('"example-deploy"', '"sh"'))
        r = self.h.run("check", parent_env={"PATH": "/nonexistent"})
        self.assertEqual(r.exit_code, 0, r.stderr)
        self.assertIn(f"command 'sh' runs what the PATH it gets finds first, here {shutil.which('sh', path=os.defpath)}", r.stderr.decode())

    def test_the_declaration_is_found_in_a_parent_directory(self):
        self.h.write_declaration(VALID)
        nested = self.h.work / "a" / "b"
        nested.mkdir(parents=True)
        r = self.h.run("check", cwd=nested)
        self.assertEqual(r.exit_code, 0, r.stderr)

    def test_check_exits_2_and_names_the_file_for_each_mistake(self):
        for label, text in MISTAKES.items():
            with self.subTest(label):
                self.h.write_declaration(text)
                r = self.h.run("check")
                self.assertEqual(r.exit_code, 2, r.stderr)
                self.assertIn(b"secrets.toml", r.stderr)

    def test_a_mistake_in_the_declaration_stops_the_command_from_starting(self):
        self.h.write_declaration(MISTAKES["a misspelled key in a secret"])
        received = self.h.out / "env.json"
        r = self.h.run("deploy", "--", *self.h.child("--env-json", str(received)))
        self.assertEqual(r.exit_code, 2)
        self.assertFalse(received.exists())

    def test_running_without_a_declaration_exits_2(self):
        r = self.h.run("deploy", "--", "true", cwd=self.h.home)
        self.assertEqual(r.exit_code, 2)
        self.assertIn(b"secrets.toml", r.stderr)

    def test_an_unknown_profile_exits_2(self):
        self.h.write_declaration(VALID)
        r = self.h.run("publish", "--", "true")
        self.assertEqual(r.exit_code, 2)
        self.assertIn(b"publish", r.stderr)

    def test_usage_mistakes_exit_2(self):
        self.h.write_declaration(VALID)
        for args in (["deploy", "true"], ["--", "true"], ["deploy", "--"], ["deploy", "extra", "--", "true"], []):
            with self.subTest(args=args):
                self.assertEqual(self.h.run(*args).exit_code, 2)

    def test_help_exits_0(self):
        r = self.h.run("--help")
        self.assertEqual(r.exit_code, 0)
        self.assertIn(b"usage", r.stdout)


if __name__ == "__main__":
    unittest.main()
