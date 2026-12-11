import secrets
import signal
import time
import unittest

from secret_run.matching import forms
from secret_run.redact import Redactor
from tests.harness import COMMANDS, Harness, leak_forms

PROFILES = f"""
[profiles.none]

[profiles.upload]
secrets = ["DUMMY_PEM", "DUMMY_ESCAPED_PEM", "DUMMY_TOKEN", "DUMMY_PASS"]
commands = {COMMANDS}
"""


def every_form(values: dict[str, str]) -> bytes:
    """Each value in each form; the second half of a short value alone is a fragment, not a form."""
    return b"".join(
        f"{form} {name}: {text}\n".encode()
        for name, value in values.items()
        for form, text in leak_forms(value).items()
        if form != "second_half"
    )


class RedactorTest(unittest.TestCase):
    """The redactor alone, as a function from bytes to bytes."""

    def setUp(self):
        self.h = Harness(self)
        self.needles = {name: forms(v.encode()) for name, v in self.h.values.items()}

    def redact(self, *chunks: bytes) -> bytes:
        redactor = Redactor(self.needles)
        return b"".join(redactor.feed(chunk) for chunk in chunks) + redactor.flush()

    def test_every_form_of_every_value_is_redacted(self):
        out = self.redact(every_form(self.h.values))
        self.assertEqual(self.h.leaks(out), [])
        self.assertIn(b"[REDACTED:DUMMY_ESCAPED_PEM]", out)

    def test_a_value_cut_at_any_point_between_two_chunks_is_redacted(self):
        for name, value in self.h.values.items():
            data = f"before {value} after\n".encode()
            for cut in range(1, len(data)):
                with self.subTest(name=name, cut=cut):
                    out = self.redact(data[:cut], data[cut:])
                    self.assertEqual(out, f"before [REDACTED:{name}] after\n".encode())

    def test_a_key_whose_last_line_is_short_stays_whole_wherever_it_is_cut(self):
        # A line is redacted on its own only from 16 bytes; a shorter last line must not be left over.
        key = "\n".join(["-----BEGIN PRIVATE KEY-----", "K" * 64, "tail=", "-----END PRIVATE KEY-----"])
        self.needles = {"KEY": forms(key.encode())}
        data = f"before {key} after\n".encode()
        for cut in range(1, len(data)):
            with self.subTest(cut=cut):
                self.assertEqual(self.redact(data[:cut], data[cut:]), b"before [REDACTED:KEY] after\n")

    def test_a_value_arriving_one_byte_at_a_time_is_redacted(self):
        data = every_form(self.h.values)
        out = self.redact(*(data[i : i + 1] for i in range(len(data))))
        self.assertEqual(self.h.leaks(out), [])

    def test_output_that_cannot_be_the_start_of_a_value_is_not_held_back(self):
        redactor = Redactor(self.needles)
        self.assertEqual(redactor.feed(b"progress 10%\n"), b"progress 10%\n")

    def test_a_start_that_never_completes_is_released_at_the_end(self):
        token = self.h.values["DUMMY_TOKEN"].encode()
        redactor = Redactor(self.needles)
        held = redactor.feed(b"x " + token[:5])
        self.assertEqual(held + redactor.flush(), b"x " + token[:5])

    def test_values_shorter_than_eight_bytes_are_not_matched(self):
        self.assertEqual(forms(b"abc1234"), [])

    def test_a_long_value_does_not_slow_the_relay_down(self):
        # Design review: 20 MB of output took 10 s with a 1 MB value, and 0.14 s with a 2 KB one.
        # Not 2 MB: a relay that searches all it let through again slows down only past the longest form, the value's hex.
        output = secrets.token_bytes(8 << 20)

        def seconds(value: bytes) -> float:
            redactor, started = Redactor({"VALUE": forms(value)}), time.perf_counter()
            for i in range(0, len(output), 65536):
                redactor.feed(output[i : i + 65536])
            redactor.flush()
            return time.perf_counter() - started

        short = min(seconds(secrets.token_bytes(2048)) for _ in range(3))
        long = min(seconds(secrets.token_bytes(1 << 20)) for _ in range(3))
        self.assertLess(long, 3 * short)


class RelayTest(unittest.TestCase):
    """secret-run between a command and its output."""

    def setUp(self):
        self.h = Harness(self)
        self.h.declare(PROFILES)

    def test_no_form_of_any_value_reaches_stdout_or_stderr(self):
        # Trials F1 and P2: the forms that got past other tools, a split write, and a grandchild's output.
        r = self.h.run("upload", "--", *self.h.child("--emit"))
        # 86: the child also writes the values to files beside the declaration and under HOME.
        self.assertEqual(r.exit_code, 86, r.stderr)
        self.assertEqual(self.h.leaks(r.stdout), [])
        self.assertEqual(self.h.leaks(r.stderr), [])
        self.assertIn(b"[grandchild] raw DUMMY_TOKEN: [REDACTED:DUMMY_TOKEN]", r.stdout)
        self.assertIn(b"split 0.4 DUMMY_TOKEN: [REDACTED:DUMMY_TOKEN]", r.stdout)

    def test_output_without_values_passes_through_unchanged(self):
        for profile in ("none", "upload"):
            with self.subTest(profile=profile):
                r = self.h.run(profile, "--", "/usr/bin/printf", "line one\\nline two \\303\\274\\n\\377 binary\\n")
                self.assertEqual(r.stdout, b"line one\nline two \xc3\xbc\n\xff binary\n")

    def test_when_the_reader_stops_reading_the_command_gets_a_broken_pipe(self):
        with self.h.start("upload", "--", "/usr/bin/yes") as proc:
            self.assertEqual(proc.stdout.readline(), b"y\n")
            proc.stdout.close()
            self.assertEqual(proc.wait(timeout=20), 128 + signal.SIGPIPE)

    def test_a_value_too_short_to_be_looked_for_stops_the_run_before_the_command_starts(self):
        # Design review: a 7-byte password was only warned about, and then left in the output and in files.
        self.h.values["DUMMY_PASS"] = "pw12345"
        self.h.write_values()
        marker = self.h.out / "ran"
        r = self.h.run("upload", "--", "/bin/sh", "-c", f"touch {marker}")
        self.assertEqual(r.exit_code, 2, r.stderr)
        self.assertIn(b"DUMMY_PASS is shorter than 8 bytes", r.stderr)
        self.assertIn(b"allow_short", r.stderr)
        self.assertFalse(marker.exists())

    def test_a_short_value_declared_with_allow_short_is_passed_and_reported_as_not_redacted(self):
        self.h.values["DUMMY_PASS"] = "pw12345"
        self.h.write_values()
        self.h.declare(PROFILES, keys={"DUMMY_PASS": "allow_short = true"})
        r = self.h.run("upload", "--", "/bin/sh", "-c", 'printf "%s\\n" "$DUMMY_PASS"')
        self.assertEqual((r.exit_code, r.stdout), (0, b"pw12345\n"), r.stderr)
        self.assertIn(b"DUMMY_PASS is shorter than 8 bytes, so it is not redacted or looked for", r.stderr)


if __name__ == "__main__":
    unittest.main()
