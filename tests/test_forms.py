"""The forms of a value that the design review wrote out, through the relay, the scan and the hook."""

import base64
import json
import re
import secrets
import unittest

from tests.fakes.fake_tool import FORMS
from tests.harness import COMMANDS, Harness
from tests.test_hook import bash_event

PROFILES = f"""
[profiles.forms]
secrets = ["API_KEY"]
commands = {COMMANDS}
scan = ["./build"]

[profiles.keystore]
secrets = ["KEYSTORE"]
commands = {COMMANDS}

[profiles.padded]
secrets = ["CRLF_KEY", "SPACE_KEY"]
commands = {COMMANDS}
"""
REPORT = re.compile(r"^secret-run: API_KEY was written to .*/build/forms/(.+)\.txt$", re.MULTILINE)


def redacted(label: str, value: bytes) -> str:
    """A form once redacted: of the base64 of user:value, the 7 characters that also hold user: are left."""
    left = base64.b64encode(b"user:" + value)[:7].decode() if label == "base64-of-user-colon-value" else ""
    return left + "[REDACTED:API_KEY]"


class FormsTest(unittest.TestCase):
    def setUp(self):
        self.h = Harness(self)
        # Characters that XML and properties files escape, and a colon and space that a comparison leaves out.
        self.value = b"dmy_" + secrets.token_hex(12).encode() + b"&<=: x"
        self.h.put("API_KEY", self.value)
        self.h.put("KEYSTORE", secrets.token_bytes(2047) + b"k")
        self.h.put("CRLF_KEY", b"dmy_" + secrets.token_hex(12).encode(), end=b"\r\n")
        self.h.put("SPACE_KEY", b"dmy_" + secrets.token_hex(12).encode(), end=b" \n")
        self.h.declare(PROFILES, as_file=("KEYSTORE",))

    def test_each_form_in_output_is_redacted(self):
        r = self.h.run("forms", "--", *self.h.tool("forms", "API_KEY"))
        self.assertEqual(r.exit_code, 0, r.stderr)
        self.assertEqual(r.stdout.decode(), "".join(f"{label}: {redacted(label, self.value)}\n" for label in FORMS))

    def test_each_form_written_to_a_file_is_found(self):
        r = self.h.run("forms", "--", *self.h.tool("forms", "API_KEY", "build/forms"))
        self.assertEqual(r.exit_code, 86, r.stderr)
        self.assertEqual(sorted(REPORT.findall(r.stderr.decode())), sorted(FORMS))

    def test_each_form_that_claude_reads_is_redacted_by_the_hook(self):
        r = self.h.run("forms", "--", *self.h.tool("forms", "API_KEY", str(self.h.out / "forms")))
        self.assertEqual(r.exit_code, 0, r.stderr)
        for label in FORMS:
            with self.subTest(form=label):
                event = bash_event((self.h.out / "forms" / f"{label}.txt").read_text())
                hooked = self.h.run("hook", input=json.dumps(event).encode())
                self.assertEqual(hooked.exit_code, 0, hooked.stderr)
                updated = json.loads(hooked.stdout)["hookSpecificOutput"]["updatedToolOutput"]
                self.assertEqual(updated["stdout"], redacted(label, self.value))

    def test_the_base64_of_a_binary_value_cut_into_lines_is_redacted_whole(self):
        r = self.h.run("keystore", "--", *self.h.tool("forms", "KEYSTORE"))
        self.assertEqual(r.exit_code, 0, r.stderr)
        self.assertIn(b"\nbase64-wrapped: [REDACTED:KEYSTORE]\nhex-colon: ", r.stdout)

    def test_a_value_fetched_with_a_carriage_return_or_space_at_its_end_is_redacted_without_it(self):
        for name in ("CRLF_KEY", "SPACE_KEY"):
            with self.subTest(secret=name):
                r = self.h.run("padded", "--", *self.h.tool("forms", name))
                self.assertEqual(r.exit_code, 0, r.stderr)
                self.assertIn(f"\ntrimmed: [REDACTED:{name}]\n".encode(), r.stdout)
                self.assertIn(f"\nbase64-trimmed: [REDACTED:{name}]\n".encode(), r.stdout)


if __name__ == "__main__":
    unittest.main()
