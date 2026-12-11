"""After a run, the files of yours that changed under your home, in the temporary folder and beside the declaration are looked at, without scan."""

import contextlib
import io
import os
import shutil
import subprocess
import sys
import unittest
from pathlib import Path
from unittest import mock

from secret_run import changes, processes
from tests.harness import COMMANDS, Harness

PROFILES = f"""
[profiles.tool]
secrets = ["DUMMY_TOKEN"]
commands = {COMMANDS}

[profiles.own]
secrets = ["DUMMY_TOKEN"]
commands = {COMMANDS}
own_home = true
"""
WRITE = 'mkdir -p "$(dirname "$1")" && printf %s "$DUMMY_TOKEN" > "$1"'
# A daemon that a run without secrets started earlier: it keeps its log open and writes what it is sent to it.
DAEMON = """
import sys
log = open(sys.argv[1], "a")
log.write("started\\n")
log.flush()
while True:
    with open(sys.argv[2]) as requests:
        for line in requests:
            log.write("request: " + line)
            log.flush()
            open(sys.argv[3], "w").close()
"""


class ChangedFilesTest(unittest.TestCase):
    def setUp(self):
        self.h = Harness(self)
        self.h.declare(PROFILES)

    def write(self, profile: str, path: Path, cwd: Path | None = None):
        return self.h.run(profile, "--", "/bin/sh", "-c", WRITE, "sh", str(path), cwd=cwd)

    def assertFound(self, r, path: Path):
        self.assertEqual(r.exit_code, 86, r.stderr)
        self.assertIn(f"DUMMY_TOKEN was written to {path}\n".encode(), r.stderr)

    def test_a_value_written_under_your_home_in_the_temporary_folder_or_beside_the_declaration_is_found(self):
        places = {
            "a folder of the tool under your home": self.h.home / ".dummy-tool" / "logs" / "run.log",
            "the logs of your account": self.h.home / "Library" / "Logs" / "dummy-tool" / "run.log",
            "the temporary folder": self.h.tmp / "dummy-tool-1234" / "trace.log",
            "the folder of the declaration": self.h.work / "dummy-tool-debug.log",
        }
        for where, path in places.items():
            with self.subTest(where):
                self.assertFound(self.write("tool", path), path)

    def test_a_tool_that_finds_your_home_without_HOME_is_looked_at_there(self):
        # The command's HOME is the profile's; the tool writes to your own home by its absolute path.
        path = self.h.home / ".dummy-tool" / "daemon" / "daemon-1.out.log"
        self.assertFound(self.write("own", path), path)

    def test_a_log_that_a_daemon_opened_before_the_run_and_writes_to_during_it_is_looked_at(self):
        log, requests, done = self.h.home / ".dummy-tool" / "daemon.log", self.h.out / "requests", self.h.out / "done"
        log.parent.mkdir()
        os.mkfifo(requests)
        daemon = subprocess.Popen([sys.executable, "-c", DAEMON, str(log), str(requests), str(done)])
        self.addCleanup(daemon.wait)
        self.addCleanup(daemon.kill)
        self.h.wait_for_file(log)
        send = f'printf "%s\\n" "$DUMMY_TOKEN" > {requests} && while [ ! -e {done} ]; do sleep 0.05; done'
        r = self.h.run("tool", "--", "/bin/sh", "-c", send)
        self.assertFound(r, log)

    def test_a_file_elsewhere_is_looked_at_only_when_scan_names_its_folder(self):
        r = self.write("tool", self.h.out / "elsewhere.log")
        self.assertEqual(r.exit_code, 0, r.stderr)

    def test_a_file_under_your_home_that_changed_before_the_run_is_not_reported(self):
        (self.h.home / "earlier.log").write_text(self.h.values["DUMMY_TOKEN"])
        r = self.h.run("tool", "--", "true")
        self.assertEqual(r.exit_code, 0, r.stderr)

    @unittest.skipUnless(sys.platform == "darwin", "macOS asks before a program reads these folders")
    def test_folders_that_macos_asks_about_or_keeps_its_search_index_in_are_left_out_unless_they_hold_the_declaration(self):
        for folder in ("Documents", "Library/Metadata"):
            with self.subTest(folder):
                r = self.write("tool", self.h.home / folder / "notes.log")
                self.assertEqual(r.exit_code, 0, r.stderr)
        project = self.h.home / "Documents" / "project"
        project.mkdir()
        shutil.copy(self.h.work / "secrets.toml", project)
        path = project / "build" / "run.log"
        self.assertFound(self.write("tool", path, cwd=project), path)



class IncompleteRecordTest(unittest.TestCase):
    def test_a_folder_whose_changes_the_system_did_not_all_record_is_named_once(self):
        record = "lost\0/home/a\0path\0/home/a/x.log\0lost\0/home/a\0lost\0/tmp/b\0lost\0/home/a\0"
        stderr = io.StringIO()
        with (
            mock.patch.object(changes, "_ask_the_system", return_value=record),
            mock.patch.object(processes, "open_for_writing", return_value=set()),
            contextlib.redirect_stderr(stderr),
        ):
            paths = changes._recorded(["/home/a", "/tmp/b"], changes.Mark(0.0, 1))
        self.assertEqual(paths, {"/home/a/x.log"})
        self.assertEqual(
            stderr.getvalue(),
            "secret-run: the system did not record every change in /home/a, /tmp/b, so files there may not have been looked at\n",
        )


if __name__ == "__main__":
    unittest.main()
