"""After a run, the files of yours that changed under your home, in the temporary folder and beside the declaration are looked at, without scan."""

import contextlib
import gc
import io
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest
import weakref
from pathlib import Path
from unittest import mock

from secret_run import changes, fsevents, processes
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



DROPPED_HERE, DROPPED_BY_THE_KERNEL, LOOK_AGAIN, IDS_WRAPPED, HISTORY_DONE = 0x3, 0x5, 0x1, 0x8, 0x10


class IncompleteRecordTest(unittest.TestCase):
    END = 1000

    def recorded(self, *changes_heard: tuple[str, int, int], finished: bool = True, end: int | None = END, end_again: int | None = END):
        """What is looked at and said when the system tells of these changes.

        The file made as the command ends has the id end when it is made, and end_again in the record; None is for not told.
        """
        end_files = []

        def listen(_libraries, roots, _since, heard, _done, _seconds):
            if roots != ["/"]:  # the folder in which the time of the end is learned
                end_files.append(f"{roots[0]}/end".encode())
                if end is not None:
                    heard(end_files[0], 0, end)
                return end is not None
            for path, flags, change in changes_heard:
                heard(path.encode(), flags, change)
            if end_again is not None:
                heard(end_files[0], 0, end_again)
            heard(b"/", HISTORY_DONE, 0)
            return finished

        def ask(args, timeout):
            out = io.TextIOWrapper(io.BytesIO())
            with mock.patch.object(fsevents, "_load", return_value=(mock.MagicMock(**services), None, None)), contextlib.redirect_stdout(out):
                self.assertEqual(fsevents.main(args), 0)
            return out.buffer.getvalue().decode()

        services = {"FSEventsGetLastEventIdForDeviceBeforeTime.return_value": 0, "FSEventsGetCurrentEventId.return_value": 900}
        stderr = io.StringIO()
        with (
            mock.patch.object(fsevents, "_listen", listen),
            mock.patch.object(changes, "_ask_the_system", ask),
            mock.patch.object(processes, "open_for_writing", return_value=set()),
            contextlib.redirect_stderr(stderr),
        ):
            paths = changes._recorded(["/"], changes.Mark(0.0, 1))
        for file in end_files:
            self.assertFalse(Path(file.decode()).parent.exists())
        return paths - {file.decode() for file in end_files}, stderr.getvalue()

    def test_changes_dropped_while_the_record_is_read_after_the_command_are_not_reported(self):
        paths, said = self.recorded(("/a/x.log", 0, 990), ("/", DROPPED_HERE, 1001), ("/a/later.log", 0, 1002), ("/", DROPPED_HERE, 5000))
        self.assertEqual(paths, {"/a/x.log", "/a/later.log"})
        self.assertEqual(said, "")

    def test_changes_that_may_have_been_dropped_while_the_command_ran_are_reported(self):
        for what, lost in {
            "dropped before the end": ("/", DROPPED_HERE, 999),
            "dropped by the kernel, before the system gave it an id": ("/", DROPPED_BY_THE_KERNEL, 5000),
            "dropped by both": ("/", DROPPED_HERE | DROPPED_BY_THE_KERNEL, 5000),
            "a folder to look through again for a reason not given": ("/", LOOK_AGAIN, 5000),
            "ids that started again": ("/", IDS_WRAPPED, 5000),
        }.items():
            with self.subTest(what):
                paths, said = self.recorded(("/a/x.log", 0, 990), lost, ("/", DROPPED_HERE, 5001))
                self.assertEqual(paths, {"/a/x.log"})
                self.assertIn("the system did not record every change in /, so", said)

    def test_a_drop_that_may_have_begun_before_the_end_is_reported(self):
        for what, end_again in {"the file made at the end was dropped too": None, "only a later change to it was told": 1002}.items():
            with self.subTest(what):
                _, said = self.recorded(("/a/x.log", 0, 990), ("/", DROPPED_HERE, 1001), end_again=end_again)
                self.assertEqual(said, "secret-run: the system did not record every change in /, so files there may not have been looked at\n")

    def test_a_drop_is_reported_when_the_time_of_the_end_is_not_known(self):
        _, said = self.recorded(("/", DROPPED_HERE, 5000), end=None)
        self.assertIn("so any that the system dropped are reported: the system did not tell of a new file in 5 seconds\n", said)
        self.assertIn("the system did not record every change in /, so", said)

    def test_a_drop_is_reported_when_the_file_that_tells_the_end_cannot_be_made(self):
        with mock.patch.object(tempfile, "mkdtemp", side_effect=OSError(28, "No space left on device")):
            _, said = self.recorded(("/", DROPPED_HERE, 5000), end_again=None)
        self.assertIn("so any that the system dropped are reported: [Errno 28] No space left on device\n", said)
        self.assertIn("the system did not record every change in /, so", said)

    def test_what_the_reader_of_the_record_says_is_shown(self):
        stderr = io.StringIO()
        with (
            mock.patch.object(changes.subprocess, "run", return_value=subprocess.CompletedProcess([], 0, b"", b"secret-run: a reason\n")),
            contextlib.redirect_stderr(stderr),
        ):
            changes._ask_the_system(["now"], timeout=1)
        self.assertEqual(stderr.getvalue(), "secret-run: a reason\n")

    def test_a_record_that_took_too_long_to_read_is_reported(self):
        paths, said = self.recorded(("/a/x.log", 0, 990), finished=False)
        self.assertEqual(paths, {"/a/x.log"})
        self.assertIn("the system did not record every change in /, so", said)

    def test_a_file_that_is_closed_while_the_record_is_read_is_looked_at(self):
        is_open = {"/home/a/daemon.log"}

        def ask(_args, timeout):
            is_open.clear()
            return ""

        with (
            mock.patch.object(changes, "_ask_the_system", ask),
            mock.patch.object(processes, "open_for_writing", lambda: set(is_open)),
        ):
            self.assertEqual(changes._recorded(["/home/a"], changes.Mark(0.0, 1)), {"/home/a/daemon.log"})

    @unittest.skipUnless(sys.platform == "darwin", "FSEvents is a part of macOS")
    def test_what_the_system_calls_is_still_there_when_it_calls_late(self):
        def heard(_path, _flags, _change):
            pass

        kept, done = weakref.ref(heard), threading.Event()
        done.set()
        fsevents._listen(fsevents._load(), [os.path.realpath(tempfile.gettempdir())], 2**64 - 1, heard, done, 1)
        del heard
        gc.collect()
        self.assertIsNotNone(kept())

    @unittest.skipUnless(sys.platform == "darwin", "FSEvents is a part of macOS")
    def test_the_system_gives_a_change_before_the_end_a_smaller_id_and_one_after_it_a_larger_one(self):
        libraries, ids, done = fsevents._load(), {}, threading.Event()

        def heard(path, flags, change):
            if flags & HISTORY_DONE:
                done.set()
            else:
                ids.setdefault(os.path.basename(path).decode(), change)

        with tempfile.TemporaryDirectory() as folder:
            start = libraries[0].FSEventsGetCurrentEventId()
            before = [f"before-{i}" for i in range(500)]
            for name in before:
                Path(folder, name).touch()
            with tempfile.TemporaryDirectory(dir=folder) as a, tempfile.TemporaryDirectory() as b:
                _, end = fsevents._mark_the_end(libraries, a)
                Path(folder, "after").touch()
                fsevents._mark_the_end(libraries, b)  # so that the system has the change by the time that the record is read
                self.assertTrue(fsevents._listen(libraries, [os.path.realpath(folder)], start, heard, done, 60))
        self.assertLess(max(ids[name] for name in before), end)
        self.assertEqual(ids["end"], end)
        self.assertGreater(ids["after"], end)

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
