import base64
import json
import sys
import unittest

from tests.harness import COMMANDS, FAKES, PASSTHROUGH, Harness, toml_list


class SourceDecodeTest(unittest.TestCase):
    """A source that prints base64, as a store that keeps a multi-line key as one encoded line does."""

    def setUp(self):
        self.h = Harness(self)
        values = json.loads(self.h.values_file.read_text())
        pem = self.h.values["DUMMY_PEM"]
        encoded = base64.b64encode(pem.encode()).decode()
        values["encoded/pem"] = encoded
        values["wrapped/pem"] = "\n".join(encoded[i : i + 76] for i in range(0, len(encoded), 76))
        values["encoded/broken"] = "not base64!"
        self.h.values_file.write_text(json.dumps(values))

    def declare(self, ref: str, decode: str = 'decode = "base64"') -> None:
        source = [sys.executable, str(FAKES / "fake_source.py"), str(self.h.values_file), str(self.h.source_log), "{ref}"]
        self.h.write_declaration(
            f"""
version = 1
passthrough = {toml_list(PASSTHROUGH)}

[sources.encoded]
command = {toml_list(source)}
{decode}

[secrets.DUMMY_PEM]
ref = "{ref}"
source = "encoded"

[profiles.sign]
secrets = ["DUMMY_PEM"]
commands = {COMMANDS}
"""
        )

    def test_the_command_gets_the_decoded_value_and_every_form_of_it_is_redacted(self):
        for ref in ("encoded/pem", "wrapped/pem"):
            with self.subTest(ref):
                self.declare(ref)
                received = self.h.out / f"{ref.replace('/', '-')}.json"
                r = self.h.run("sign", "--", *self.h.child("--env-json", str(received), "--emit"))
                self.assertEqual(r.exit_code, 0, r.stderr)
                self.assertEqual(json.loads(received.read_text())["DUMMY_PEM"], self.h.values["DUMMY_PEM"])
                self.assertEqual(self.h.leaks(r.stdout + r.stderr), [])

    def test_without_decode_the_decoded_value_is_not_known_to_secret_run(self):
        # The case that asked for decode: the encoded line is the secret, so the key it holds goes through unredacted.
        self.declare("encoded/pem", decode="")
        r = self.h.run("sign", "--", "/bin/sh", "-c", 'printf %s "$DUMMY_PEM" | base64 -d 2>/dev/null || printf %s "$DUMMY_PEM" | base64 -D')
        self.assertEqual(r.exit_code, 0, r.stderr)
        self.assertIn(("DUMMY_PEM", "raw"), self.h.leaks(r.stdout))

    def test_a_value_that_is_not_base64_is_not_started(self):
        self.declare("encoded/broken")
        r = self.h.run("sign", "--", "true")
        self.assertEqual(r.exit_code, 2)
        self.assertIn(b"not base64", r.stderr)
        self.assertNotIn(b"not base64!", r.stderr)

    def test_an_unknown_decoding_is_a_mistake(self):
        self.declare("encoded/pem", decode='decode = "rot13"')
        r = self.h.run("check")
        self.assertEqual(r.exit_code, 2)
        self.assertIn(b"decode must be one of base64", r.stderr)


if __name__ == "__main__":
    unittest.main()
