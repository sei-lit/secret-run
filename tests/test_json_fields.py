import json
import sys
import unittest

from tests.harness import COMMANDS, FAKES, PASSTHROUGH, Harness, toml_list

CONTACT = {"firstName": "Dmy", "lastName": "Dummyfamily", "email": "dummy.reviewer@example.com", "phone": "+00 00 0000 0000"}
# Prints each field on its own and in a JSON body, as a dry run that lists the request it would send does.
PRINT_FIELDS = (
    "import json, os; c = json.loads(os.environ['CONTACT']); "
    "print(c['email']); print(c['phone']); print(c['lastName']); "
    "print(json.dumps({'contactEmail': c['email'], 'contactPhone': c['phone']}))"
)


class JsonFieldsTest(unittest.TestCase):
    """A secret that is a JSON object of personal fields, such as an App Review contact."""

    def setUp(self):
        self.h = Harness(self)
        values = json.loads(self.h.values_file.read_text())
        values["contact/json"] = json.dumps(CONTACT)
        values["contact/not-json"] = "dummy-not-json-value"
        self.h.values_file.write_text(json.dumps(values))

    def declare(self, ref: str, json_fields: bool) -> None:
        source = [sys.executable, str(FAKES / "fake_source.py"), str(self.h.values_file), str(self.h.source_log), "{ref}"]
        self.h.write_declaration(
            f"""
version = 1
passthrough = {toml_list(PASSTHROUGH)}

[sources.vault]
command = {toml_list(source)}

[secrets.CONTACT]
ref = "{ref}"
source = "vault"
json_fields = {str(json_fields).lower()}

[profiles.submit]
secrets = ["CONTACT"]
commands = {COMMANDS}
"""
        )

    def test_without_json_fields_each_field_goes_through(self):
        self.declare("contact/json", json_fields=False)
        r = self.h.run("submit", "--", sys.executable, "-c", PRINT_FIELDS)
        self.assertEqual(r.exit_code, 0, r.stderr)
        self.assertIn(CONTACT["email"].encode(), r.stdout)

    def test_with_json_fields_each_long_enough_field_is_redacted_in_every_form(self):
        self.declare("contact/json", json_fields=True)
        r = self.h.run("submit", "--", sys.executable, "-c", PRINT_FIELDS)
        self.assertEqual(r.exit_code, 0, r.stderr)
        for field in ("email", "phone", "lastName"):
            with self.subTest(field):
                self.assertNotIn(CONTACT[field].encode(), r.stdout)
        self.assertEqual(r.stdout.count(b"[REDACTED:CONTACT]"), 5)
        # The first name is shorter than 8 bytes: not redacted, and said so.
        self.assertIn(b"1 string(s) in CONTACT are shorter than 8 bytes", r.stderr)

    def test_a_field_written_to_a_file_is_found(self):
        self.declare("contact/json", json_fields=True)
        self.h.write_declaration((self.h.work / "secrets.toml").read_text().replace("commands =", 'scan = ["."]\ncommands ='))
        script = "import json, os; open('body.json', 'w').write(json.loads(os.environ['CONTACT'])['email'])"
        r = self.h.run("submit", "--", sys.executable, "-c", script)
        self.assertEqual(r.exit_code, 86, r.stderr)
        self.assertIn(b"CONTACT was written to", r.stderr)

    def test_a_value_that_is_not_json_is_not_started(self):
        self.declare("contact/not-json", json_fields=True)
        r = self.h.run("submit", "--", "true")
        self.assertEqual(r.exit_code, 2)
        self.assertIn(b"not JSON", r.stderr)
        self.assertNotIn(b"dummy-not-json-value", r.stderr)


if __name__ == "__main__":
    unittest.main()
