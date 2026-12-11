"""Comparing data with the forms of a value once both are normalized, in the relay and in the scan."""

import base64
import io
import itertools
import secrets
import unittest
from unittest import mock

from secret_run import scan
from secret_run.matching import Finder, View, forms, normalize, unfinished
from secret_run.redact import Redactor

TRICKY = [
    b"",
    b"plain",
    b"a b\tc\r\nd:e",
    b"&amp;&lt;&gt;&quot;&apos;&#65;&#x41;&#x3a;&#32;",
    b"&amp &bogus; &#999; &#x; & ;",
    b"\\n\\t\\:\\=\\ \\\\\\x",
    b"\\&amp;",
    b"\\\\&amp;",
    b"end with \\",
    b"cut &am",
    b"cut &#x4",
]


class NormalizeTest(unittest.TestCase):
    def test_the_view_holds_the_normalized_data(self):
        for data in TRICKY:
            with self.subTest(data=data):
                self.assertEqual(View(data).normalized, normalize(data))

    def test_each_normalized_byte_comes_from_the_bytes_that_the_view_points_at(self):
        for data in TRICKY:
            view = View(data)
            for i in range(len(view.normalized)):
                with self.subTest(data=data, i=i):
                    self.assertEqual(normalize(data[view.start(i) : view.end(i)]), view.normalized[i : i + 1])

    def test_escapes_and_white_space_are_undone(self):
        self.assertEqual(normalize(b"64:6d \n &amp;&lt;\\=\\:\\ x"), b"646d&<=x")

    def test_the_length_of_an_escape_cut_at_the_end_is_known(self):
        cases = {b"x\\": 1, b"x\\\\": 0, b"x&am": 3, b"x&#x4": 4, b"x\\&am": 0, b"x\\\\&am": 3, b"x&amp;": 0, b"x": 0}
        for data, length in cases.items():
            with self.subTest(data=data):
                self.assertEqual(unfinished(data), length)


class NormalizedRelayTest(unittest.TestCase):
    """The relay, for forms that only compare equal once normalized."""

    def setUp(self):
        self.value = secrets.token_bytes(64)
        self.b64 = base64.b64encode(self.value)
        self.wrapped = b"\n".join(self.b64[i : i + 20] for i in range(0, len(self.b64), 20))
        self.colons = b":".join(b"%02x" % byte for byte in self.value)

    def redact(self, value: bytes, *chunks: bytes) -> bytes:
        redactor = Redactor({"KEY": forms(value)})
        return b"".join(redactor.feed(chunk) for chunk in chunks) + redactor.flush()

    def test_a_form_cut_into_lines_or_split_by_colons_is_redacted_whole(self):
        for form in (self.wrapped, self.colons):
            with self.subTest(form=form[:20]):
                self.assertEqual(self.redact(self.value, b"key:\n" + form + b"\nend\n"), b"key:\n[REDACTED:KEY]\nend\n")

    def test_a_form_cut_anywhere_between_two_chunks_is_redacted_but_for_three_bytes_before_a_break(self):
        for form in (self.wrapped, self.colons):
            data = b"key:\n" + form + b"\nend\n"
            for cut in range(1, len(data)):
                with self.subTest(form=form[:20], cut=cut):
                    before, marker, after = self.redact(self.value, data[:cut], data[cut:]).partition(b"[REDACTED:KEY]")
                    self.assertEqual((marker, after), (b"[REDACTED:KEY]", b"\nend\n"))
                    self.assertTrue(before.startswith(b"key:\n"))
                    self.assertLessEqual(len(normalize(before[len(b"key:\n") :])), 3)

    def test_a_form_arriving_a_few_bytes_at_a_time_leaves_at_most_three_bytes(self):
        for form, size in itertools.product((self.wrapped, self.colons), (1, 2, 3)):
            data = b"key:\n" + form + b"\nend\n"
            with self.subTest(form=form[:20], size=size):
                out = self.redact(self.value, *(data[i : i + size] for i in range(0, len(data), size)))
                before, marker, after = out.partition(b"[REDACTED:KEY]")
                self.assertEqual((marker, after), (b"[REDACTED:KEY]", b"\nend\n"))
                self.assertLessEqual(len(normalize(before[len(b"key:\n") :])), 3)

    def test_a_line_or_prompt_whose_end_could_start_a_form_is_not_held_back(self):
        # The value starts with d, as does its hex (64...): a line ending in d is a one-byte start of both.
        value = b"d" + secrets.token_hex(12).encode()
        redactor = Redactor({"KEY": forms(value)})
        for line in (b"build\n", b"Password: ", b"step 1: add\r\n"):
            with self.subTest(line=line):
                self.assertEqual(redactor.feed(line), line)

    def test_an_escape_cut_between_two_chunks_is_redacted(self):
        value = b"dmy_" + secrets.token_hex(12).encode() + b"&<x"
        escaped = value.replace(b"&", b"&amp;").replace(b"<", b"&lt;")
        data = b"v=" + escaped + b" done\n"
        for cut in range(1, len(data)):
            with self.subTest(cut=cut):
                self.assertEqual(self.redact(value, data[:cut], data[cut:]), b"v=[REDACTED:KEY] done\n")


class NormalizedScanTest(unittest.TestCase):
    def test_a_form_is_found_wherever_the_file_is_cut_into_chunks(self):
        value = b"dmy_" + secrets.token_hex(12).encode() + b"&<=: x"
        finder = Finder({"KEY": forms(value)})
        escaped = value.replace(b"&", b"&amp;").replace(b"<", b"&lt;").replace(b":", b"\\:").replace(b" ", b"\\ ")
        colons = b":".join(b"%02x" % byte for byte in value)
        for form in (escaped, colons):
            data = b"head\n" + form + b"\ntail\n"
            for size in range(1, len(data) + 1):
                with self.subTest(form=form[:12], size=size), mock.patch.object(scan, "CHUNK", size):
                    self.assertEqual(scan._search(io.BytesIO(data), finder), ["KEY"])


if __name__ == "__main__":
    unittest.main()
