"""A profile with own_home: a HOME and TMPDIR of its own, looked at after each run, and files placed in that HOME."""

import hashlib
import json
import os
import signal
import subprocess
import sys
import time
import unittest
from pathlib import Path

from tests.harness import FAKES, Harness
from tests.test_hook import bash_event

PLACE = 'place = "~/.config/dummy-tool/credentials.json"'
PROFILES = f"""
[profiles.none]

[profiles.tool]
secrets = ["DUMMY_PEM", "DUMMY_TOKEN"]
commands = ["{sys.executable}"]
own_home = true

[profiles.outer]
secrets = ["DUMMY_TOKEN"]
commands = ["{sys.executable}"]
passthrough = ["PYTHONPATH"]
own_home = true

[profiles.inner]
secrets = ["DUMMY_PASS"]
commands = ["{sys.executable}"]
"""


class OwnHomeTest(unittest.TestCase):
    def setUp(self):
        self.h = Harness(self)
        self.h.declare(PROFILES, keys={"DUMMY_PEM": PLACE})
        self.state = self.h.home / ".local" / "state" / "secret-run"

    def python(self, profile: str, code: str, **kwargs):
        return self.h.run(profile, "--", sys.executable, "-c", code, **kwargs)

    def profile_home(self, profile: str) -> Path:
        [home] = (self.state / "profiles").glob(f"{profile}-*/home")
        return home

    def test_a_tool_reads_its_credentials_from_a_fixed_path_under_home_and_they_are_gone_after_the_run(self):
        read = "import hashlib, pathlib\nprint(hashlib.sha256((pathlib.Path.home() / '.config/dummy-tool/credentials.json').read_bytes()).hexdigest())"
        r = self.python("tool", read)
        self.assertEqual(r.exit_code, 0, r.stderr)
        self.assertEqual(r.stdout.decode().strip(), hashlib.sha256(self.h.values["DUMMY_PEM"].encode()).hexdigest())
        self.assertFalse((self.profile_home("tool") / ".config" / "dummy-tool" / "credentials.json").exists())
        self.assertFalse((self.h.home / ".config").exists())

    def test_a_value_written_under_its_home_its_tmpdir_or_the_declaration_folder_is_found_without_scan(self):
        places = {
            "home": "pathlib.Path.home() / 'Library/Logs/dummy-tool/run.log'",
            "tmpdir": "pathlib.Path(os.environ['TMPDIR']) / 'dummy-tool.log'",
            "declaration folder": "pathlib.Path('build/run.log')",
        }
        for where, path in places.items():
            with self.subTest(where):
                write = f"import os, pathlib\np = {path}\np.parent.mkdir(parents=True, exist_ok=True)\np.write_text(os.environ['DUMMY_TOKEN'])"
                r = self.python("tool", write)
                self.assertEqual(r.exit_code, 86, r.stderr)
                self.assertIn(b"DUMMY_TOKEN was written to", r.stderr)

    def test_the_home_is_not_the_users_and_is_kept_from_run_to_run(self):
        write = "import pathlib\n(pathlib.Path.home() / 'cache').write_text('built')\nprint(pathlib.Path.home())"
        first = self.python("tool", write)
        self.assertEqual(first.exit_code, 0, first.stderr)
        self.assertNotEqual(Path(first.stdout.decode().strip()), self.h.home)
        second = self.python("tool", "import pathlib\nprint((pathlib.Path.home() / 'cache').read_text())")
        self.assertEqual(second.stdout, b"built\n", second.stderr)

    def test_a_run_inside_a_command_with_its_own_home_records_its_index_where_the_hook_looks(self):
        inner = [sys.executable, "-m", "secret_run", "inner", "--", sys.executable, "-c", "pass"]
        r = self.python("outer", f"import subprocess\nsubprocess.run({inner!r}, check=True)")
        self.assertEqual(r.exit_code, 0, r.stderr)
        self.assertEqual(list(self.profile_home("outer").rglob("*.index.json")), [])
        event = bash_event(f"password: {self.h.values['DUMMY_PASS']}\n")
        hook = self.h.run("hook", input=json.dumps(event).encode(), cwd=self.h.out)
        self.assertEqual(hook.exit_code, 0, hook.stderr)
        self.assertIn("[REDACTED:DUMMY_PASS]", json.loads(hook.stdout)["hookSpecificOutput"]["updatedToolOutput"]["stdout"])

    def test_an_old_index_is_removed_beside_the_folder_of_profile_homes(self):
        self.assertEqual(self.python("tool", "pass").exit_code, 0)
        old = self.state / "0123456789abcdef.index.json"
        old.write_text("{}")
        month_ago = time.time() - 31 * 24 * 60 * 60
        for path in (old, self.state / "profiles"):
            os.utime(path, (month_ago, month_ago))
        r = self.python("tool", "pass")
        self.assertEqual(r.exit_code, 0, r.stderr)
        self.assertEqual(r.stderr, b"")
        self.assertFalse(old.exists())
        self.assertTrue(self.profile_home("tool").is_dir())

    def test_a_file_is_not_placed_through_a_symlink_that_a_command_left(self):
        outside = self.h.out / "elsewhere"
        outside.mkdir()
        swap = f"import os, pathlib, shutil\nd = pathlib.Path.home() / '.config/dummy-tool'\nshutil.rmtree(d)\nos.symlink({str(outside)!r}, d)"
        self.assertEqual(self.python("tool", swap).exit_code, 0)
        r = self.python("tool", "pass")
        self.assertEqual(r.exit_code, 2, r.stderr)
        self.assertIn(b"could not place a file", r.stderr)
        self.assertEqual(list(outside.iterdir()), [])

    def test_a_placed_file_is_removed_when_secret_run_is_killed(self):
        ready = self.h.out / "ready"
        run = self.h.start("tool", "--", sys.executable, "-c", f"import time\nopen({str(ready)!r}, 'w').close()\ntime.sleep(30)")
        self.h.wait_for_file(ready)
        placed = self.profile_home("tool") / ".config" / "dummy-tool" / "credentials.json"
        self.assertTrue(placed.exists())
        run.kill()
        run.communicate(timeout=30)
        self.assertFalse(placed.exists())

    def test_a_second_run_of_a_profile_that_places_files_does_not_start_while_the_first_one_runs(self):
        ready, go = self.h.out / "ready", self.h.out / "go"
        wait = f"import os, time\nopen({str(ready)!r}, 'w').close()\nwhile not os.path.exists({str(go)!r}):\n    time.sleep(0.1)"
        first = self.h.start("tool", "--", sys.executable, "-c", wait)
        self.h.wait_for_file(ready)
        second = self.python("tool", "pass")
        go.touch()
        first.communicate(timeout=30)
        self.assertEqual(second.exit_code, 2, second.stderr)
        self.assertIn(b"another run of profile 'tool' is going", second.stderr)
        self.assertEqual(first.returncode, 0)

    def test_a_daemon_started_without_secrets_never_learns_the_secret_of_a_later_run_with_its_own_home(self):
        # Bench "without secrets, then with secrets": the tool finds its daemon under HOME and sends it the value.
        daemon = [sys.executable, str(FAKES / "fake_daemon.py"), "~"]
        self.addCleanup(subprocess.run, [*daemon[:2], str(self.h.home / ".fake-daemon"), "stop"], capture_output=True)
        self.assertEqual(self.h.run("none", "--", *daemon, "status").exit_code, 0)
        built = self.h.run("tool", "--", *daemon, "build")
        self.assertIn(b"built", built.stdout, built.stderr)
        status = self.h.run("none", "--", *daemon, "status")
        self.assertIn(b"last build -; own environment -", status.stdout, status.stderr)
        self.assertEqual(self.h.leaks(status.stdout), [])

    def test_canary_follows_the_fake_value_into_the_home_of_the_profile(self):
        write = "import os, pathlib\n(pathlib.Path.home() / 'tool.log').write_text(os.environ['DUMMY_TOKEN'])"
        r = self.h.run("canary", "tool", "--", sys.executable, "-c", write)
        self.assertEqual(r.exit_code, 0, r.stderr)
        self.assertIn(b"canary: DUMMY_TOKEN was written to", r.stderr)
        self.assertIn(b"tool.log", r.stderr)

    def test_check_counts_the_declaration_folder_of_a_profile_with_its_own_home_as_looked_at(self):
        self.h.declare(f'[profiles.p]\nsecrets = ["DUMMY_TOKEN"]\ncommands = ["{sys.executable}"]\nown_home = true\nexpected = ["build/*.zip"]\n')
        r = self.h.run("check")
        self.assertEqual(r.exit_code, 0, r.stderr)
        self.assertNotIn(b"in no scan folder", r.stderr)


class VersionTwoTest(unittest.TestCase):
    """Version 2 is version 1 with own_home = true as the default of a profile with secrets."""

    def setUp(self):
        self.h = Harness(self)
        profiles = f"""
        [profiles.none]

        [profiles.tool]
        secrets = ["DUMMY_PEM", "DUMMY_TOKEN"]
        commands = ["{sys.executable}"]

        [profiles.shared]
        secrets = ["DUMMY_TOKEN"]
        commands = ["{sys.executable}"]
        own_home = false
        """
        self.h.declare(profiles, keys={"DUMMY_PEM": PLACE}, version=2)

    def home_of(self, profile: str) -> Path:
        r = self.h.run(profile, "--", sys.executable, "-c", "import pathlib\nprint(pathlib.Path.home())")
        self.assertEqual(r.exit_code, 0, r.stderr)
        return Path(r.stdout.decode().strip())

    def test_a_profile_with_secrets_gets_a_home_of_its_own_without_saying_so(self):
        self.assertNotEqual(self.home_of("tool"), self.h.home)
        write = "import os, pathlib\n(pathlib.Path.home() / 'tool.log').write_text(os.environ['DUMMY_TOKEN'])"
        r = self.h.run("tool", "--", sys.executable, "-c", write)
        self.assertEqual(r.exit_code, 86, r.stderr)
        self.assertIn(b"DUMMY_TOKEN was written to", r.stderr)

    def test_a_secret_is_placed_in_that_home_without_saying_own_home(self):
        read = "import pathlib\nprint((pathlib.Path.home() / '.config/dummy-tool/credentials.json').read_text())"
        r = self.h.run("tool", "--", sys.executable, "-c", read)
        self.assertEqual(r.exit_code, 0, r.stderr)
        self.assertEqual(self.h.leaks(r.stdout), [])

    def test_own_home_false_keeps_your_home_and_a_profile_without_secrets_keeps_it_too(self):
        self.assertEqual(self.home_of("shared"), self.h.home)
        self.assertEqual(self.home_of("none"), self.h.home)


class PlaceDeclarationTest(unittest.TestCase):
    def setUp(self):
        self.h = Harness(self)

    def check(self, profile: str, keys: dict[str, str]) -> bytes:
        self.h.declare(profile, keys=keys)
        r = self.h.run("check")
        self.assertEqual(r.exit_code, 2, r.stdout)
        return r.stderr

    def test_a_placed_secret_needs_a_profile_with_its_own_home(self):
        profile = f'[profiles.p]\nsecrets = ["DUMMY_PEM"]\ncommands = ["{sys.executable}"]\n'
        self.assertIn(b"must say own_home = true", self.check(profile, {"DUMMY_PEM": PLACE}))

    def test_place_is_a_path_under_the_home_and_goes_alone(self):
        profile = f'[profiles.p]\nsecrets = ["DUMMY_PEM", "DUMMY_TOKEN"]\ncommands = ["{sys.executable}"]\nown_home = true\n'
        cases = {
            'place = "/etc/dummy-tool/credentials.json"': b"must be a path under the home",
            'place = "~/../dummy-tool/credentials.json"': b"must be a path under the home",
            'place = "~/"': b"must be a path under the home",
            PLACE + '\nenv = "DUMMY_TOOL_KEY"': b"place does not go with",
            PLACE + "\nas_file = true": b"place does not go with",
        }
        for key, error in cases.items():
            with self.subTest(key):
                self.assertIn(error, self.check(profile, {"DUMMY_PEM": key}))
        self.assertIn(b"same path", self.check(profile, {"DUMMY_PEM": PLACE, "DUMMY_TOKEN": PLACE}))

    def test_a_placed_secret_cannot_be_named_by_file(self):
        self.h.declare(f'[profiles.p]\nsecrets = ["DUMMY_PEM"]\ncommands = ["{sys.executable}"]\nown_home = true\n', keys={"DUMMY_PEM": PLACE})
        r = self.h.run("p", "--file", "DUMMY_PEM", "--", sys.executable, "-c", "pass", "{DUMMY_PEM}")
        self.assertEqual(r.exit_code, 2)
        self.assertIn(b"is placed at ~/.config/dummy-tool/credentials.json", r.stderr)
