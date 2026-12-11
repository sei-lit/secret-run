"""Stands in for a secret manager's command line tool.

Usage: fake_source.py VALUES_JSON CALL_LOG REF
Prints the dummy value stored under REF followed by a newline, as such tools do,
and appends REF to CALL_LOG so that tests can tell whether a secret was read.
A value stored as {"b64": ..., "end": ...} is printed as those bytes followed by the bytes in "end" (hexadecimal).
"""

import base64
import json
import sys

values_path, log_path, ref = sys.argv[1:]
with open(log_path, "a") as log:
    log.write(ref + "\n")
with open(values_path) as f:
    values = json.load(f)
if ref not in values:
    sys.stderr.write(f"fake source: nothing is stored under {ref}\n")
    sys.exit(1)
if isinstance(values[ref], dict):
    sys.stdout.buffer.write(base64.b64decode(values[ref]["b64"]) + bytes.fromhex(values[ref]["end"]))
else:
    sys.stdout.write(values[ref] + "\n")
