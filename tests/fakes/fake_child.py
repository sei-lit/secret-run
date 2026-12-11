"""Stands in for a command started by secret-run.

--env-json PATH       write the environment it received to PATH
--emit                write every DUMMY_* value it received, in the forms that leaked in the trials,
                      to stdout, stderr, ./fake.log, ./fake.log.gz, ./fake.zip and
                      $HOME/fake-outside.log, and start a copy of itself that does the same
--mkfifo PATH         create a named pipe at PATH
--write-bytes PATH HEX
                      write the bytes given in hexadecimal to PATH
--copy-file SRC DEST  copy the file SRC to DEST
--record-env NAME OUT write the value of $NAME to OUT
--wait-for PATH       wait until PATH exists
--still-there NAME OUT
                      write "present" to OUT if the file named by $NAME can still be read, else "missing"
--kill-parent         kill the process that started it with SIGKILL
--background-write SECONDS PATH
                      leave a process running, with no stdout or stderr, that writes the value of
                      $DUMMY_TOKEN to PATH after SECONDS
--daemon-write SECONDS PATH LINGER PID_FILE
                      leave a process running in a new session, as a daemon, that writes its pid to
                      PID_FILE, the value of $DUMMY_TOKEN to PATH after SECONDS, and then runs LINGER more
--sleep SECONDS       sleep before exiting
--exit N              exit with status N
"""

import argparse
import base64
import gzip
import json
import os
import shlex
import shutil
import signal
import subprocess
import sys
import time
import urllib.parse
import zipfile

parser = argparse.ArgumentParser()
parser.add_argument("--env-json")
parser.add_argument("--emit", action="store_true")
parser.add_argument("--grandchild", action="store_true")
parser.add_argument("--copy-file", nargs=2)
parser.add_argument("--record-env", nargs=2)
parser.add_argument("--wait-for")
parser.add_argument("--still-there", nargs=2)
parser.add_argument("--kill-parent", action="store_true")
parser.add_argument("--mkfifo")
parser.add_argument("--write-bytes", nargs=2)
parser.add_argument("--background-write", nargs=2)
parser.add_argument("--daemon-write", nargs=4)
parser.add_argument("--sleep", type=float, default=0)
parser.add_argument("--exit", type=int, default=0)
args = parser.parse_args()
role = "grandchild" if args.grandchild else "child"


def forms(value: str) -> list[tuple[str, str]]:
    raw = value.encode()
    escaped = value.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")
    found = [
        ("export", f'export NAME="{escaped}"'),
        ("raw", value),
        ("json", json.dumps({"value": value})),
        ("b64", base64.b64encode(raw).decode()),
        ("b64url", base64.urlsafe_b64encode(raw).decode().rstrip("=")),
        ("url", urllib.parse.quote(value, safe="")),
        ("shq", shlex.quote(value)),
        ("hex", raw.hex()),
    ]
    # Each line on its own, splitting at real newlines and at the two characters backslash and n.
    found += [(f"line{i}", line) for i, line in enumerate(value.replace("\\n", "\n").split("\n"))]
    return found


def emit(write) -> None:
    for name in sorted(n for n in os.environ if n.startswith("DUMMY_")):
        for form, text in forms(os.environ[name]):
            write(f"[{role}] {form} {name}: {text}\n")


def split_write(stream) -> None:
    value = os.environ.get("DUMMY_TOKEN")
    if value is None:
        return
    half = len(value) // 2
    for pause in (0.4, 0):
        stream.write(f"[{role}] split {pause} DUMMY_TOKEN: {value[:half]}")
        stream.flush()
        time.sleep(pause)
        stream.write(f"{value[half:]}\n")
        stream.flush()


if args.env_json:
    with open(args.env_json, "w") as f:
        json.dump(dict(os.environ), f)
if args.copy_file:
    shutil.copyfile(*args.copy_file)
if args.record_env:
    name, out = args.record_env
    with open(out, "w") as f:
        f.write(os.environ[name])
if args.wait_for:
    while not os.path.exists(args.wait_for):
        time.sleep(0.05)
if args.still_there:
    name, out = args.still_there
    try:
        with open(os.environ[name]) as f:
            f.read()
        state = "present"
    except OSError:
        state = "missing"
    with open(out, "w") as f:
        f.write(state)
if args.emit:
    emit(sys.stdout.write)
    sys.stdout.flush()
    split_write(sys.stdout)
    emit(sys.stderr.write)
    sys.stderr.flush()
    with open("fake.log", "a") as f:
        emit(f.write)
    with gzip.open("fake.log.gz", "at") as f:
        emit(f.write)
    lines = []
    emit(lines.append)
    with zipfile.ZipFile("fake.zip", "a") as z:
        z.writestr(f"{role}.log", "".join(lines))
    with open(os.path.join(os.environ.get("HOME", "/nonexistent"), "fake-outside.log"), "a") as f:
        emit(f.write)
    if not args.grandchild:
        subprocess.run([sys.executable, os.path.abspath(__file__), "--emit", "--grandchild"], check=False)
if args.mkfifo:
    os.mkfifo(args.mkfifo)
if args.write_bytes:
    path, data = args.write_bytes
    with open(path, "wb") as f:
        f.write(bytes.fromhex(data))
if args.background_write:
    seconds, path = args.background_write
    writer = f"import os, time; time.sleep({float(seconds)}); open({path!r}, 'w').write(os.environ['DUMMY_TOKEN'])"
    subprocess.Popen([sys.executable, "-c", writer], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
if args.daemon_write:
    seconds, path, linger, pid_file = args.daemon_write
    daemon = "import os, sys, time\nopen(sys.argv[1], 'w').write(str(os.getpid()))\ntime.sleep(float(sys.argv[2]))\n"
    daemon += "open(sys.argv[3], 'a').write(os.environ['DUMMY_TOKEN'])\ntime.sleep(float(sys.argv[4]))\n"
    quiet = subprocess.DEVNULL
    subprocess.Popen(
        [sys.executable, "-c", daemon, pid_file, seconds, path, linger], stdin=quiet, stdout=quiet, stderr=quiet, start_new_session=True
    )
    while not os.path.exists(pid_file):
        time.sleep(0.05)
if args.kill_parent:
    os.kill(os.getppid(), signal.SIGKILL)
    time.sleep(0.5)
time.sleep(args.sleep)
sys.exit(args.exit)
