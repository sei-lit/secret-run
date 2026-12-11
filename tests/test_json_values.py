"""A secret that is a JSON value: each string in it that may be secret on its own is redacted and looked for."""

import json
import re
import secrets
import sys
import unittest

from tests.harness import COMMANDS, Harness, dummy_credential
from tests.test_hook import bash_event

PROFILES = f"""
[profiles.contact]
secrets = ["CONTACT"]
commands = {COMMANDS}
scan = ["./build"]

[profiles.credential]
secrets = ["CREDENTIAL"]
commands = {COMMANDS}
scan = ["./build"]

[profiles.settings]
secrets = ["SETTINGS"]
commands = {COMMANDS}
"""
# Personal details kept as one value, with no field that looks made by a program.
CONTACT = {"firstName": "Dmy", "lastName": "Dummyfamily", "email": "dummy.reviewer@example.com", "phone": "+00 00 0000 0000"}
REPORT = re.compile(rb"^secret-run: (\w+) was written to (.+)$", re.MULTILINE)


def script(body: str) -> list[str]:
    """A command that reads the JSON value in the variable named by its argument as v, then runs body."""
    return [sys.executable, "-c", f"import base64, json, os, sys, textwrap\nv = json.loads(os.environ[sys.argv[1]])\n{body}"]


class JsonValueTest(unittest.TestCase):
    def setUp(self):
        self.h = Harness(self)
        self.credential = dummy_credential()
        # Not token_hex: now and then it is nearly all digits, and a string of digits does not look made by a program.
        self.token = "dmytok_" + "".join(secrets.choice("abcdef") + secrets.choice("0123456789") for _ in range(12))
        self.h.put("CONTACT", json.dumps(CONTACT).encode())
        self.h.put("CREDENTIAL", json.dumps(self.credential, indent=2).encode())
        config = json.dumps({"endpoint": "https://settings.example.com/" + "dummy/" * 30, "api_token": self.token})
        self.h.put("SETTINGS", json.dumps({"name": "dummy-settings", "client_id": "dmy-a1b2c3d4e5f6g7h8", "config": config}).encode())
        self.h.declare(PROFILES)
        (self.h.work / "build").mkdir()

    def run_script(self, profile: str, name: str, body: str):
        r = self.h.run(profile, "--", *script(body), name)
        self.assertEqual(r.exit_code, 0, r.stderr)
        return r

    def test_each_field_of_a_value_without_ids_is_redacted_alone_and_inside_other_json(self):
        body = "for k in ('lastName', 'email', 'phone', 'firstName'): print(v[k])\n"
        body += "print(json.dumps({'contactEmail': v['email'], 'contactPhone': v['phone']}))"
        r = self.run_script("contact", "CONTACT", body)
        redacted = "[REDACTED:CONTACT]"
        # The first name is shorter than 8 bytes, so it is not looked for.
        lines = [redacted, redacted, redacted, "Dmy", json.dumps({"contactEmail": redacted, "contactPhone": redacted})]
        self.assertEqual(r.stdout.decode().splitlines(), lines)

    def test_a_field_written_to_a_file_is_found(self):
        r = self.h.run("contact", "--", *script("open('build/body.json', 'w').write(v['email'])"), "CONTACT")
        self.assertEqual(r.exit_code, 86, r.stderr)
        self.assertEqual(REPORT.findall(r.stderr), [(b"CONTACT", str(self.h.work / "build" / "body.json").encode())])

    def test_the_hook_redacts_a_field_on_its_own(self):
        self.run_script("contact", "CONTACT", "pass")
        event = bash_event(f"reviewer: {CONTACT['email']}\n")
        r = self.h.run("hook", input=json.dumps(event).encode())
        self.assertEqual(r.exit_code, 0, r.stderr)
        self.assertEqual(json.loads(r.stdout)["hookSpecificOutput"]["updatedToolOutput"]["stdout"], "reviewer: [REDACTED:CONTACT]\n")

    def test_an_id_and_a_key_are_redacted_in_the_forms_that_tools_print_them_in(self):
        body = "print('id:', v['key_id'])\n"
        body += "print('id base64:', base64.b64encode(v['key_id'].encode()).decode())\n"
        body += "print('key base64:', base64.b64encode(v['private_key'].encode()).decode())\n"
        body += "lines = v['private_key'].splitlines()[1:-1]\n"
        body += "print('body:'); print('\\n'.join(textwrap.wrap(''.join(lines), 76)))"
        r = self.run_script("credential", "CREDENTIAL", body)
        redacted = "[REDACTED:CREDENTIAL]"
        self.assertEqual(r.stdout.decode().splitlines(), [f"id: {redacted}", f"id base64: {redacted}", f"key base64: {redacted}", "body:", redacted])

    def test_lines_that_every_value_of_its_kind_has_are_not_redacted(self):
        # Design review: the fixed lines of a credential's JSON were redacted wherever they were printed.
        body = "print(json.dumps({k: v[k] for k in ('kind', 'workspace', 'account', 'token_uri')}, indent=2))"
        r = self.run_script("credential", "CREDENTIAL", body)
        fields = ("kind", "workspace", "account", "token_uri")
        self.assertEqual(r.stdout.decode(), json.dumps({k: self.credential[k] for k in fields}, indent=2) + "\n")

    def test_a_file_with_only_those_lines_is_not_reported(self):
        body = "open('build/other.json', 'w').write(json.dumps({k: v[k] for k in ('kind', 'token_uri')}, indent=2))"
        r = self.h.run("credential", "--", *script(body), "CREDENTIAL")
        self.assertEqual((r.exit_code, REPORT.findall(r.stderr)), (0, []), r.stderr)

    def test_a_token_in_json_kept_inside_a_string_that_does_not_look_made_is_redacted_on_its_own(self):
        r = self.run_script("settings", "SETTINGS", "print(json.loads(v['config'])['api_token'])")
        self.assertEqual(r.stdout, b"[REDACTED:SETTINGS]\n")


if __name__ == "__main__":
    unittest.main()
