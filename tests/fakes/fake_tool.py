"""Stands in for a build or release tool that uses a secret in the ways the design review saw.

Usage: fake_tool.py BEHAVIOR ARGS...
Each VAR names an environment variable that holds a secret, or the path of a file that holds it.

json-field VAR FIELD   print one field of the JSON value
dump VAR PATH          print the value and write it to PATH
"""

import json
import os
import sys


def secret(var: str) -> bytes:
    value = os.environb[var.encode()]
    if os.path.isfile(value):
        with open(value, "rb") as f:
            return f.read()
    return value


def json_field(var: str, field: str) -> None:
    print(f"{field}: {json.loads(secret(var))[field]}")


def dump(var: str, path: str) -> None:
    sys.stdout.buffer.write(secret(var) + b"\n")
    with open(path, "wb") as f:
        f.write(secret(var))


BEHAVIORS = {"json-field": json_field, "dump": dump}

if __name__ == "__main__":
    BEHAVIORS[sys.argv[1]](*sys.argv[2:])
