"""Stands in for a build or release tool that uses a secret in the ways the design review saw.

Usage: fake_tool.py BEHAVIOR ARGS...
Each VAR names an environment variable that holds a secret, or the path of a file that holds it.

json-field VAR FIELD   print one field of the JSON value
dump VAR PATH          print the value and write it to PATH
forms VAR [DIR]        print the value in the forms of the design review's table, a labelled line each, or write each to DIR
"""

import base64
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


FORMS = {
    "raw": lambda v: v,
    "trimmed": lambda v: v.strip(),
    "base64-wrapped": lambda v: base64.encodebytes(v).rstrip(b"\n"),
    "hex-colon": lambda v: b":".join(b"%02x" % byte for byte in v),
    "xml-escaped": lambda v: v.replace(b"&", b"&amp;").replace(b"<", b"&lt;").replace(b">", b"&gt;").replace(b'"', b"&quot;"),
    "properties-escaped": lambda v: v.replace(b"\\", b"\\\\").replace(b":", b"\\:").replace(b"=", b"\\=").replace(b" ", b"\\ "),
    "base64-of-user-colon-value": lambda v: base64.b64encode(b"user:" + v),
    "hex-upper": lambda v: v.hex().upper().encode(),
    "utf16le": lambda v: v.decode("utf-8", "surrogateescape").encode("utf-16-le", "surrogatepass"),
    "base64-trimmed": lambda v: base64.b64encode(v.strip()),
    "base64-unpadded": lambda v: base64.b64encode(v).rstrip(b"="),
    "utf16be": lambda v: v.decode("utf-8", "surrogateescape").encode("utf-16-be", "surrogatepass"),
}


def forms(var: str, directory: str | None = None) -> None:
    for label, form in FORMS.items():
        if directory is None:
            sys.stdout.buffer.write(label.encode() + b": " + form(secret(var)) + b"\n")
        else:
            os.makedirs(directory, exist_ok=True)
            with open(os.path.join(directory, label + ".txt"), "wb") as f:
                f.write(form(secret(var)))


BEHAVIORS = {"json-field": json_field, "dump": dump, "forms": forms}

if __name__ == "__main__":
    BEHAVIORS[sys.argv[1]](*sys.argv[2:])
