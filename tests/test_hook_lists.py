"""The hook before a Bash call: each command of a list goes through `secret-run redact`, and for a while after a
secret was used, a call whose output cannot go through it is refused."""

import json
import os
import shutil
import stat
import subprocess
import sys
import time
import unittest

from tests.harness import REPO, SYSTEM_PATH, Harness
from tests.test_hook_before import PROFILES, before

F = "2>&1 | secret-run redact"
NO_REFUSE = "--no-refuse"
SHELLS = [shell for shell in (shutil.which(name, path=SYSTEM_PATH) for name in ("bash", "zsh")) if shell]
CANNOT_BE_FILTERED = [
    "make build | tail -5",
    "make build && make test | tail -5",
    "make build > build.log",
    "make build 2>/dev/null",
    "make build &",
    "make build & make test",
    "echo $(date) && make build",
    "echo `date`",
    "make build # the long one",
    "make build\nmake test",
    "echo 'unclosed",
    "make build &&",
    "; make build",
    "make build;; make test",
    "if true; then make build; fi",
    "for name in a b; do echo $name; done",
    "[[ -f build.log ]] && make build",
    "{ make build; }",
    "(make build)",
    "! make build",
    "echo $'a\\'b' && make build",
    "make build | secret-run redact",
]


class HookTest(unittest.TestCase):
    def setUp(self):
        self.h = Harness(self)
        self.h.declare(PROFILES)

    def hook(self, tool: str, command: str, *flags: str) -> dict | None:
        r = self.h.run("hook", *flags, input=json.dumps(before(tool, {"command": command})).encode(), cwd=self.h.out)
        self.assertEqual(r.exit_code, 0, r.stderr)
        return json.loads(r.stdout)["hookSpecificOutput"] if r.stdout else None

    def rewritten(self, command: str, *flags: str) -> str | None:
        output = self.hook("Bash", command, *flags)
        return output["updatedInput"]["command"] if output else None

    def use_a_secret(self):
        self.assertEqual(self.h.run("upload", "--", sys.executable, "-c", "pass").exit_code, 0)


class ListTest(HookTest):
    def test_each_command_of_a_list_is_sent_through_the_filter(self):
        cases = {
            "make build && make test": f"set -o pipefail; make build {F} && make test {F}",
            "make build; make test": f"set -o pipefail; make build {F}; make test {F}",
            "make test || echo failed": f"set -o pipefail; make test {F} || echo failed {F}",
            "make build 2>&1 && make test 2>&1": f"set -o pipefail; make build {F} && make test {F}",
            "NAME=1 make build": f"set -o pipefail; NAME=1 make build {F}",
            "echo 'a && b; c' && echo \"d || e\"": f"set -o pipefail; echo 'a && b; c' {F} && echo \"d || e\" {F}",
            "./build.sh a\\;b && make": f"set -o pipefail; ./build.sh a\\;b {F} && make {F}",
            "grep -c '' build.log && sed -i '' s/a/b/ build.log": f"set -o pipefail; grep -c '' build.log {F} && sed -i '' s/a/b/ build.log {F}",
        }
        for command, changed in cases.items():
            with self.subTest(command):
                self.assertEqual(self.rewritten(command), changed)

    def test_commands_that_change_the_shell_or_are_filtered_already_are_kept_as_they_are(self):
        cases = {
            "cd sub && make build": f"set -o pipefail; cd sub && make build {F}",
            "export NAME=1; make build": f"set -o pipefail; export NAME=1; make build {F}",
            "NAME=1 && make build": f"set -o pipefail; NAME=1 && make build {F}",
            f"set -o pipefail; make build {F} && make test": f"set -o pipefail; set -o pipefail; make build {F} && make test {F}",
        }
        for command, changed in cases.items():
            with self.subTest(command):
                self.assertEqual(self.rewritten(command), changed)
        for command in ["cd sub && export NAME=1", f"set -o pipefail; make build {F}"]:
            with self.subTest(command):
                self.assertIsNone(self.rewritten(command))

    def test_a_list_that_has_a_part_the_filter_could_change_the_meaning_of_is_left_as_it_is(self):
        for command in CANNOT_BE_FILTERED:
            with self.subTest(command):
                self.assertIsNone(self.rewritten(command))

    @unittest.skipUnless(SHELLS, "no bash or zsh")
    def test_a_rewritten_list_prints_ends_and_leaves_the_shell_where_the_list_did(self):
        bin_dir = self.h.root / "bin"
        bin_dir.mkdir()
        (bin_dir / "secret-run").write_text(f'#!/bin/sh\nexec {sys.executable} -m secret_run "$@"\n')
        (bin_dir / "secret-run").chmod(0o755)
        work = self.h.out / "shell"
        (work / "sub").mkdir(parents=True)
        env = {"PATH": f"{bin_dir}:{SYSTEM_PATH}", "HOME": str(self.h.home), "PYTHONPATH": str(REPO)}

        def in_shell(shell: str, command: str) -> tuple[int, bytes]:
            script = f'{command}\nstatus=$?\necho "in $PWD"\nexit $status'
            r = subprocess.run([shell, "-c", script], cwd=work, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=60)
            return r.returncode, r.stdout

        for command in [
            "echo one && echo two",
            "false && echo not",
            "false || echo caught",
            "echo first; false",
            "cd sub && echo in",
            'export NAME=1 && echo "$NAME"',
            "printf 'a;b&&c\\n' && echo done",
            "sh -c 'echo failed >&2; exit 4' || echo after",
            "sh -c 'exit 3'; sh -c 'exit 5'",
            "NAME=2 sh -c 'echo $NAME'",
        ]:
            changed = self.rewritten(command)
            for shell in SHELLS:
                with self.subTest(shell=os.path.basename(shell), command=command):
                    self.assertEqual(in_shell(shell, changed), in_shell(shell, command))


class RefuseTest(HookTest):
    def assertRefused(self, tool: str, command: str):
        output = self.hook(tool, command)
        self.assertEqual(output["permissionDecision"], "deny", output)
        self.assertNotIn("updatedInput", output)
        self.assertIn("secret-run redact", output["permissionDecisionReason"])

    def test_after_a_run_with_secrets_a_call_that_cannot_be_filtered_is_refused(self):
        self.use_a_secret()
        for command in CANNOT_BE_FILTERED:
            with self.subTest(command):
                self.assertRefused("Bash", command)
        self.assertRefused("Monitor", "make build; tail -f build.log")

    def test_after_a_run_with_secrets_a_call_that_can_be_filtered_or_prints_nothing_runs(self):
        self.use_a_secret()
        self.assertEqual(self.rewritten("make build && make test"), f"set -o pipefail; make build {F} && make test {F}")
        for command in ["cd sub", "cd sub && export NAME=1", f"set -o pipefail; make build {F}"]:
            with self.subTest(command):
                self.assertIsNone(self.hook("Bash", command))
        self.assertIsNone(self.hook("Monitor", f"tail -f build.log {F}"))
        self.assertIsNone(self.hook("Read", "build.log"))

    def test_nothing_is_refused_before_any_run_with_secrets_or_with_no_refuse(self):
        self.assertIsNone(self.hook("Bash", "make build | tail -5"))
        self.use_a_secret()
        self.assertIsNone(self.hook("Bash", "make build | tail -5", NO_REFUSE))
        self.assertEqual(self.rewritten("make build && make test", NO_REFUSE), f"set -o pipefail; make build {F} && make test {F}")

    def test_a_call_is_refused_for_30_minutes_after_the_last_run_with_secrets(self):
        self.use_a_secret()
        used = self.h.home / ".local" / "state" / "secret-run" / "used"
        for minutes, refused in ((29, True), (31, False)):
            with self.subTest(minutes=minutes):
                then = time.time() - minutes * 60
                os.utime(used, (then, then))
                output = self.hook("Bash", "make build | tail -5")
                self.assertEqual(output is not None and output["permissionDecision"] == "deny", refused, output)

    def test_a_call_is_refused_while_a_run_with_secrets_is_going(self):
        started = self.h.out / "started"
        code = f"import time; open({str(started)!r}, 'w').close(); time.sleep(3)"
        with self.h.start("upload", "--", sys.executable, "-c", code) as run:
            self.h.wait_for_file(started)
            self.assertRefused("Bash", "make build | tail -5")
            run.communicate(timeout=60)

    def test_when_the_state_cannot_be_read_a_call_that_cannot_be_filtered_is_refused(self):
        self.use_a_secret()
        state = self.h.home / ".local" / "state" / "secret-run"
        state.chmod(stat.S_IRWXU | stat.S_IRGRP | stat.S_IXGRP)
        self.addCleanup(state.chmod, stat.S_IRWXU)
        self.assertRefused("Bash", "make build | tail -5")
        self.assertEqual(self.rewritten("make build"), f"set -o pipefail; make build {F}")


if __name__ == "__main__":
    unittest.main()
