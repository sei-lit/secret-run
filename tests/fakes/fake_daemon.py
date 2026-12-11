"""Stands in for a build tool that keeps a daemon between builds and hands it work over a socket.

Usage: fake_daemon.py DIR ACTION
DIR is where the daemon keeps its socket and logs; "~" means $HOME/.fake-daemon, as tools find their daemon.
The command starts the daemon, in a new session with its own environment, if none answers, and sends it ACTION
with every DUMMY_* variable of its own environment:
  build   the daemon logs the DUMMY_TOKEN it was sent to DIR/daemon.log, and remembers it
  status  the daemon prints the DUMMY_TOKEN of the last build and the one in its own environment
  stop    the daemon exits
"""

import json
import os
import socket
import subprocess
import sys
import time


def client(directory: str, action: str) -> None:
    if directory == "~":
        directory = os.path.join(os.environ["HOME"], ".fake-daemon")
    os.makedirs(directory, exist_ok=True)
    # Not an absolute path: the path of a socket is limited to about 100 bytes, and test folders are deep.
    os.chdir(directory)
    conn = _connect()
    if conn is None:
        quiet = subprocess.DEVNULL
        script = os.path.abspath(__file__)
        subprocess.Popen([sys.executable, script, directory, "serve"], stdin=quiet, stdout=quiet, stderr=quiet, start_new_session=True)
        deadline = time.monotonic() + 20
        while conn is None and time.monotonic() < deadline:
            time.sleep(0.05)
            conn = _connect()
    request = {"action": action, "env": {k: v for k, v in os.environ.items() if k.startswith("DUMMY_")}}
    conn.sendall(json.dumps(request).encode() + b"\n")
    sys.stdout.write(conn.makefile().readline())


def _connect() -> socket.socket | None:
    s = socket.socket(socket.AF_UNIX)
    try:
        s.connect("sock")
        return s
    except OSError:
        s.close()
        return None


def serve(directory: str) -> None:
    os.chdir(directory)
    with open("pid", "w") as f:
        f.write(str(os.getpid()))
    if os.path.exists("sock"):
        os.unlink("sock")
    server = socket.socket(socket.AF_UNIX)
    server.bind("sock")
    server.listen()
    server.settimeout(60)
    last = {}
    try:
        while True:
            conn, _ = server.accept()
            request = json.loads(conn.makefile().readline())
            if request["action"] == "build":
                last = request["env"]
                with open("daemon.log", "a") as f:
                    f.write(f"build with {last.get('DUMMY_TOKEN', '-')}\n")
                answer = "built"
            elif request["action"] == "status":
                answer = f"last build {last.get('DUMMY_TOKEN', '-')}; own environment {os.environ.get('DUMMY_TOKEN', '-')}"
            else:
                answer = "stopping"
            conn.sendall(answer.encode() + b"\n")
            conn.close()
            if request["action"] == "stop":
                break
    except socket.timeout:
        pass
    finally:
        os.unlink("sock")


if __name__ == "__main__":
    if sys.argv[2] == "serve":
        serve(sys.argv[1])
    else:
        client(sys.argv[1], sys.argv[2])
