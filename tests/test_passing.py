"""Ways to pass a secret other than a variable named after it: another variable, a file with a suffix, standard input."""

import base64
import json
import secrets
import sys
import unittest

from tests.harness import COMMANDS, Harness

PROFILES = f"""
[profiles.tool]
secrets = ["TOKEN", "CREDENTIALS"]
commands = {COMMANDS}

[profiles.archive]
secrets = ["PASSWORD"]
commands = {COMMANDS}
"""
KEYS = {
    "TOKEN": 'env = "TOOL_TOKEN"',
    "CREDENTIALS": 'env = "TOOL_CREDENTIALS"\nsuffix = ".json"',
    "PASSWORD": "stdin = true",
}
SIGN = f"""
[profiles.sign]
secrets = ["KEYSTORE"]
commands = {COMMANDS}
"""


def script(body: str) -> list[str]:
    return [sys.executable, "-c", f"import json, os, sys\n{body}"]


class PassingTest(unittest.TestCase):
    def setUp(self):
        self.h = Harness(self)
        self.token = b"dmytok_" + secrets.token_hex(12).encode()
        self.credentials = json.dumps({"kind": "dummy", "secret": "dmy" + secrets.token_hex(12)}).encode()
        self.password = b"dmy-" + secrets.token_hex(12).encode()
        self.h.put("TOKEN", self.token)
        self.h.put("CREDENTIALS", self.credentials)
        self.h.put("PASSWORD", self.password)
        self.h.declare(PROFILES, as_file=("CREDENTIALS",), keys=KEYS)

    def test_a_secret_with_env_is_in_that_variable_and_not_in_one_named_after_it(self):
        body = "print(sorted(set(os.environ) & {'TOKEN', 'TOOL_TOKEN', 'CREDENTIALS'}))\nprint(os.environ['TOOL_TOKEN'])"
        r = self.h.run("tool", "--", *script(body))
        self.assertEqual(r.exit_code, 0, r.stderr)
        self.assertEqual(r.stdout, b"['TOOL_TOKEN']\n[REDACTED:TOKEN]\n")

    def test_the_file_of_a_secret_has_the_suffix_and_its_path_is_in_the_variable_of_env(self):
        body = "path = os.environ['TOOL_CREDENTIALS']\nprint(os.path.basename(path))\nopen(sys.argv[1], 'wb').write(open(path, 'rb').read())"
        received = self.h.out / "credentials"
        r = self.h.run("tool", "--", *script(body), str(received))
        self.assertEqual(r.exit_code, 0, r.stderr)
        self.assertEqual(r.stdout, b"CREDENTIALS.json\n")
        self.assertEqual(received.read_bytes(), self.credentials)

    def test_a_file_named_by_the_file_option_has_the_suffix_too(self):
        r = self.h.run("tool", "--file", "CREDENTIALS", "--", *script("print(sys.argv[1].rsplit('/', 1)[1])"), "{CREDENTIALS}")
        self.assertEqual(r.exit_code, 0, r.stderr)
        self.assertEqual(r.stdout, b"CREDENTIALS.json\n")

    def test_a_secret_with_stdin_is_what_the_command_reads_and_is_redacted(self):
        body = "data = sys.stdin.buffer.read()\nprint('PASSWORD' in os.environ, len(data))\nprint(data.decode())"
        r = self.h.run("archive", "--", *script(body))
        self.assertEqual(r.exit_code, 0, r.stderr)
        self.assertEqual(r.stdout, f"False {len(self.password)}\n[REDACTED:PASSWORD]\n".encode())

    def test_a_canary_run_writes_the_fake_value_to_stdin_and_records_where_it_went(self):
        r = self.h.run("canary", "archive", "--", *script("print(sys.stdin.read())"))
        self.assertEqual(r.exit_code, 0, r.stderr)
        record = json.loads((self.h.work / "secrets.canary.json").read_text())
        self.assertEqual(record["archive"]["written_to"], {"PASSWORD": ["stdout"]})

    def test_a_command_that_does_not_read_a_long_value_from_stdin_still_ends(self):
        self.h.put("PASSWORD", b"dmy-" + secrets.token_hex(1 << 19).encode())
        self.h.declare(PROFILES, as_file=("CREDENTIALS",), keys=KEYS)
        r = self.h.run("archive", "--", "true")
        self.assertEqual((r.exit_code, r.stderr), (0, b""))

    def test_a_secret_with_stdin_cannot_be_named_by_the_file_option(self):
        r = self.h.run("archive", "--file", "PASSWORD", "--", "true", "{PASSWORD}")
        self.assertEqual(r.exit_code, 2)
        self.assertIn(b"--file PASSWORD: the secret 'PASSWORD' goes to the command's standard input", r.stderr)


class BinaryAndDecodeTest(unittest.TestCase):
    """A value that the source prints with no newline after it, or as base64."""

    def setUp(self):
        self.h = Harness(self)
        self.value = secrets.token_bytes(300) + b"\n"

    def run_with(self, keys: str, then: str = "") -> tuple[bytes, bytes]:
        """What the command found in its file, and what it printed after it ran then."""
        self.h.declare(SIGN, as_file=("KEYSTORE",), keys={"KEYSTORE": keys})
        path = self.h.out / "received"
        copy = "open(sys.argv[1], 'wb').write(open(os.environ['KEYSTORE'], 'rb').read())\n"
        r = self.h.run("sign", "--", *script(copy + then), str(path))
        self.assertEqual(r.exit_code, 0, r.stderr)
        return path.read_bytes(), r.stdout

    def test_with_binary_a_value_that_ends_in_a_newline_byte_keeps_it(self):
        # Design review: a source that prints raw bytes and no newline after them gave the command one byte less.
        self.h.put("KEYSTORE", self.value, end=b"")
        self.assertEqual(self.run_with("")[0], self.value[:-1])
        self.assertEqual(self.run_with("binary = true")[0], self.value)

    def test_with_decode_the_command_gets_the_decoded_value_and_the_base64_the_source_printed_is_redacted(self):
        printed = base64.encodebytes(self.value)
        for end in (b"", b"\n"):
            with self.subTest(end=end):
                self.h.put("KEYSTORE", printed, end=end)
                received, output = self.run_with('decode = "base64"', f"sys.stdout.write({printed.decode()!r})")
                self.assertEqual((received, output), (self.value, b"[REDACTED:KEYSTORE]\n"))

    def test_with_decode_text_that_is_not_base64_as_base64_writes_it_stops_the_run(self):
        for label, printed in (("not base64", b"dmy!" + secrets.token_hex(8).encode()), ("no padding", b"ZG15LXZhbHVlLTE")):
            with self.subTest(label):
                self.h.put("KEYSTORE", printed)
                self.h.declare(SIGN, keys={"KEYSTORE": 'decode = "base64"'})
                r = self.h.run("sign", "--", "true")
                self.assertEqual(r.exit_code, 2)
                self.assertIn(b"that is not base64 as base64 writes it", r.stderr)
                self.assertNotIn(printed, r.stderr)


class DeclarationTest(unittest.TestCase):
    """Keys that cannot go together are mistakes that check reports."""

    def setUp(self):
        self.h = Harness(self)
        self.h.put("TOKEN", b"dmytok_" + secrets.token_hex(12).encode())
        self.h.put("OTHER", b"dmytok_" + secrets.token_hex(12).encode())

    def test_each_mistake_is_reported(self):
        two = f"[profiles.both]\nsecrets = ['TOKEN', 'OTHER']\ncommands = {COMMANDS}\n"
        mistakes = [
            ({"TOKEN": 'env = "PATH"'}, "", "secrets.TOKEN.env 'PATH' is also in passthrough"),
            ({"TOKEN": 'env = "TOOL-TOKEN"'}, "", "'TOOL-TOKEN' is not a valid environment variable name"),
            ({"TOKEN": 'env = "OTHER"'}, two, "profiles.both has two secrets in the variable OTHER"),
            ({"TOKEN": 'suffix = "/x.json"'}, "", "secrets.TOKEN.suffix must not contain /"),
            ({"TOKEN": "stdin = true\nas_file = true"}, "", "stdin = true does not go with as_file, env or suffix"),
            ({"TOKEN": "stdin = true", "OTHER": "stdin = true"}, two, "profiles.both has more than one secret with stdin = true"),
            ({"TOKEN": 'decode = "rot13"'}, "", "secrets.TOKEN.decode must be \"base64\", not 'rot13'"),
            ({"TOKEN": 'decode = "base64"\nbinary = true'}, "", "decode keeps every byte of the decoded value"),
        ]
        for keys, profiles, message in mistakes:
            with self.subTest(message):
                self.h.declare(profiles, keys=keys)
                r = self.h.run("check")
                self.assertEqual(r.exit_code, 2, r.stdout)
                self.assertIn(message.encode(), r.stderr)

    def test_two_secrets_with_stdin_in_different_profiles_are_fine(self):
        one = f"[profiles.one]\nsecrets = ['TOKEN']\ncommands = {COMMANDS}\n[profiles.other]\nsecrets = ['OTHER']\ncommands = {COMMANDS}\n"
        self.h.declare(one, keys={"TOKEN": "stdin = true", "OTHER": "stdin = true"})
        self.assertEqual(self.h.run("check").exit_code, 0)


if __name__ == "__main__":
    unittest.main()
