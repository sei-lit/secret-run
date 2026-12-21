# secret-run
Pass secrets only to the commands that declare them, and redact them from output and written files

It has not yet been used with a real secret manager's command line or a real build tool. The
tests run with dummy values and fake commands only.

## Usage

```sh
secret-run <profile> [--file NAME]... -- <command> [args...]
secret-run canary <profile> [--file NAME]... [--look-in DIR]... -- <command> [args...]
secret-run check
secret-run hook [--no-refuse]
secret-run setup [--settings FILE] [--write]
<command> | secret-run redact
```

`secret-run <profile> -- <command>` reads the secrets of the profile and starts the command
in an environment built from nothing: only the names listed in `passthrough`, the
declaration's and the profile's, plus the profile's secrets. Nothing else from the parent
environment reaches the command.

`--file NAME` writes the secret `NAME` to a file and replaces `{NAME}` in the command's
arguments with the path of that file. The secret must be one of the profile's secrets, and it
is then left out of the environment:

```sh
secret-run sign --file SIGNING_KEY -- example-signer --key-file "{SIGNING_KEY}" build/app
```

While the command runs, `secret-run` relays its standard output and standard error and replaces
each secret with `[REDACTED:NAME]`: the value itself; its base64 and base64url (with and without
`=` padding), URL-encoded, hex (lower and upper case), UTF-16, shell-quoted, JSON-escaped and
backslash-escaped forms; the characters of its base64 that come from the value alone when it
follows other bytes, as in the base64 of `user:value`; the form with `\n` turned into newlines;
and the same forms of the value without the spaces and line breaks at its start and end. A value
cut in two between writes is still caught. With a profile that has no secrets, the output is not
relayed at all. A value that a command computes from a secret, such as a token it signs with a
key, a hash, or the value reversed, is not a form of the secret and is neither redacted nor
looked for.

A value is also cut into the parts that a program may write on their own, and the same forms of
each part are redacted:

- The body of a PEM key, joined into one line.
- Each line of 16 bytes or more of a multi-line text value, except armor lines
  (`-----BEGIN ...-----`).
- For a JSON object or array, its strings instead of its lines, at any depth and also inside a
  string that holds JSON. If some of them look made by a program (letters and digits alternate,
  as in a token, a key or an id), only those are parts; otherwise every string of 8 bytes or more
  is. So the lines that a credential file shares with every other of its kind,
  such as its type or the address of its service, are neither redacted nor reported. Numbers are
  not parts, and neither is a string without that mix of letters and digits, such as a name, an
  address or a passphrase of words, in a value that also holds a token or an id. Declare such a
  string as a secret of its own to have it redacted.

Forms are compared after leaving out spaces, tabs, line breaks and colons, and after undoing XML
character references (`&amp;`, `&lt;`, `&#65;`) and backslash escapes (`\=`, `\:`, `\ `), in both
the form and the output. So base64 wrapped into lines, hex with `:` between bytes, and a value
escaped for an XML or properties file are redacted too, as is a value that the command trims of
the space or carriage return that the source printed after it. A form that runs over several lines
is replaced by one `[REDACTED:NAME]`. When the output stops just after a line break or space that
may be inside such a form, up to 3 bytes of the form before it are let through, so that a line or a
prompt is not held back.

A value shorter than 8 bytes can be neither redacted nor told apart from other output, so
`secret-run` stops before it starts the command and exits with 2. Do not declare a value that is
not secret, such as the name of a key, as a secret. To pass a short secret anyway, declare
`allow_short = true` on it: it is then passed, but not redacted or looked for, and a warning says
so.

When the command has ended, `secret-run` looks for the same forms of each secret in the regular
files that changed while it ran, including the contents of gzip files and of each member of zip
files: the files of yours under your home folder (`HOME`), in the temporary folder (`TMPDIR`, or
`/tmp` when it is not set) and in the folder of the declaration, whichever program wrote them,
and the files in the folders listed in the profile's `scan`. So a log that a tool, or a daemon
that it talks to, writes under your home is found without anyone knowing where the tool keeps
its logs. For every secret it finds it prints the secret's name and the file (never the value)
and exits with 86, whatever the command's own exit code was, which it also prints. A file that
the profile lists in `expected` is reported too, but does not change the exit code. Files
elsewhere, such as under `/opt` or on another disk, are looked at only when `scan` names their
folder; so is `/tmp` when the temporary folder is another, as on macOS, where `TMPDIR` is a
folder of your own. Symbolic links and the files of other `secret-run` runs are not looked at.
Neither is a file that had changed before the command started and has not changed since, such
as one that the run before wrote. A `scan` folder that does not exist when the command ends is
reported.

Every folder in `scan` is walked after each run, even when nothing in it changed; only the files
that changed are read. In one trial, walking a build cache of 300,000 files took 11 to 17 seconds
on every run. List the folders that the command writes to outside your home and the temporary
folder, not shared caches. When runs overlap, a value that one of them writes is reported by
each of them.

How `secret-run` learns which files changed under your home and in the temporary folder:

- On macOS, from the record of file changes that the system keeps (FSEvents), read from two
  minutes before the command started, and from the files that processes of yours have open for
  writing when it ends, as the record has a change to a file that is kept open only once it is
  closed. So the folders are not walked. On a Mac with 6.8 million files under the home, walking
  it took 5.5 minutes; reading the record took 2 seconds after a run that wrote 100,000 files,
  and 12 seconds after one that wrote 300,000. A run that writes nothing takes about half a
  second longer than without it.
- macOS asks you before a program reads some folders, or fetches their files from a cloud, so
  these are left out unless the declaration is in one of them: `~/Desktop`, `~/Documents`,
  `~/Downloads`, `~/Movies`, `~/Music`, `~/Pictures`, `~/.Trash`, `~/Library/Containers`,
  `~/Library/Group Containers`, `~/Library/CloudStorage`, `~/Library/Mobile Documents`, and the
  keychains in `~/Library/Keychains`. So is the system's search index in `~/Library/Metadata`,
  which the record did not have the changes of.
- When changes made in a folder while the command ran may be missing from the record,
  `secret-run` says so, once per run: when the system says that it dropped some, or when reading
  the record takes more than two minutes. The exit code stays the same.
- What the system drops while the record is read, after the command has ended, is not reported, as
  that happens in most runs on a busy Mac. To tell the two apart, `secret-run` makes a file when
  the command ends: a drop is left out only when it comes after that file and the record has the
  file. So what a program writes only after the command has ended may not be looked at, and
  `secret-run` does not say so.
- Elsewhere, such as on Linux, it walks those folders, without going into another file system.
  That takes as long as walking a `scan` folder of the same size (above), on every run.
- Every file of yours that changed there while the command ran is read, whichever program wrote
  it. So programs that write much at the same time, such as a browser or another build, make the
  end of the run slower. On a Mac where several builds ran at once, files that are not left out
  changed by about 3 GB in 4.5 minutes. Reading 3 GB of such files added 34 seconds to a run.

A profile with secrets must list its `commands`, and the command given to `secret-run` must be
one of them; otherwise nothing is read and the exit code is 2. This keeps a shell, which could
print a value in a form that is not redacted, from getting the secrets. It does not stop a
listed command from running other programs.

- An entry written as a path (with a `/`) names a file, relative to the folder of the
  declaration; `~/` at its start is your account's home folder, whatever `HOME` says. The
  command given matches when it leads to that file from where the run starts:
  `scripts/deploy`, `./scripts/deploy`, `../scripts/deploy` from a subfolder, an absolute path,
  or a name that the caller's `PATH` finds there, as the file itself or a link to it under the
  same name. The run then executes the declared file itself. A `scripts/deploy` in another
  folder does not match.
- An entry without a `/` is compared exactly as written (`example-deploy` does not match
  `/usr/local/bin/example-deploy`), and runs whatever program the `PATH` that the command gets
  finds first, which the caller sets. Write a path to pin the program.

When the command ends, `secret-run` waits up to 5 seconds for what the command left running: every
process in its process group, unless a terminal has `secret-run` in the foreground, and every
process of yours that the command started elsewhere, such as a daemon in a new session, whose
arguments or environment hold a form of a secret. It then stops what is still running (SIGTERM,
and SIGKILL 2 seconds later), says which processes it stopped, and only then looks at the files.
So a daemon does not keep a secret after the run, where a later command without secrets could ask
it for the value or read it with `ps`. With `linger = "keep"` in a profile, `secret-run` leaves
them running and says which ones still run; files they write after that are not looked at. With a
profile that has no secrets, `secret-run` does not wait.

- A process outside the group counts as started by the command when it holds a form of a secret
  and either has no parent left but the first process of the system (pid 1) and started after the
  command, or, on Linux, was left to `secret-run`, which takes in what the command's processes
  leave behind. The command of another run, whose parent is its own `secret-run`, is not stopped,
  and neither is a command that started this run. A daemon that another run of the same secrets
  starts while this one runs can be.
- A process that got a secret through a socket, a pipe or a file, and not in its environment or
  arguments, shows nothing that can be found.
- macOS does not show the environment of its own programs, such as those in `/bin`, so such a
  program in a new session is not found; `ps` cannot show it either.
- Processes outside the group are looked for on macOS and Linux only.

While the command runs, SIGINT, SIGTERM, SIGHUP and SIGQUIT do not stop `secret-run`. It passes
them on to the command's process group; in a terminal's foreground, where the terminal already
sends its own signals to the command, it passes on only SIGTERM. Then it removes its files and
looks at the files as usual.

SIGKILL cannot be caught, so with a profile that has secrets, `secret-run` starts a small process
of its own, in its own session, that waits for the run to end. If `secret-run` is killed before
the command ends, that process stops the command and what it left running, whatever `linger`
says, removes the files of the run and looks at the files, and writes what it found to the same
standard error. The caller still sees the exit status of a killed process, not 86. A caller
that kills every process `secret-run` started, and not only its process group, kills that
process too.

`secret-run check` reads the declaration and reports mistakes without reading any secret. It
also warns about a `scan` folder that does not exist, about an entry in `commands` written as a
path that is not a program, and about one without a `/` that is not found on the `PATH` that the
commands get, any of which may be misspelled. For an entry without a `/` that is found, it says
which program that `PATH` finds now. It still exits with 0.

The declaration is the file `secrets.toml` in the current directory or the nearest parent
directory that has one.

## Declaration

```toml
version = 2                                          # see "Versions" below
passthrough = ["PATH", "HOME", "TMPDIR", "LANG"]   # parent variables any command may see
default_source = "vault"

[sources.vault]
command = ["example-cli", "read", "{ref}"]          # prints the value of {ref}

[secrets.API_TOKEN]
ref = "example-vault/api/token"
# source = "vault"                                   # defaults to default_source

[secrets.SIGNING_KEY]
ref = "example-vault/signing/private-key"
as_file = true                                       # the environment gets a path, not the value

[secrets.UPLOAD_CREDENTIALS]
ref = "example-vault/upload/credentials"
as_file = true
env = "TOOL_CREDENTIALS"                             # the variable, when not named after the secret
suffix = ".json"                                     # added to the name of the file

[secrets.KEYSTORE]
ref = "example-vault/signing/keystore"
as_file = true
decode = "base64"                                    # the source prints it in base64

[secrets.ARCHIVE_PASSWORD]
ref = "example-vault/archive/password"
stdin = true                                         # written to the command's standard input

[secrets.TOOL_LOGIN]
ref = "example-vault/tool/login"
place = "~/.config/example-tool/credentials.json"    # a file in the home of a profile with own_home

[profiles.none]                                      # no secrets: just the closed environment

[profiles.deploy]
secrets = ["API_TOKEN"]
commands = ["example-deploy"]                        # the only commands that may get these secrets
scan = ["./build", "~/.cache/example-tool"]          # relative to this file; ~ is your home

[profiles.sign]
secrets = ["SIGNING_KEY", "KEYSTORE"]
commands = ["example-signer"]
own_home = false                                     # it reads settings that are only in your own home

[profiles.upload]
secrets = ["UPLOAD_CREDENTIALS", "ARCHIVE_PASSWORD"]
commands = ["example-uploader"]

[profiles.package]
secrets = ["API_TOKEN"]
commands = ["example-packager"]
passthrough = ["EXAMPLE_TOOL_HOME"]                  # more parent variables, for this profile only
scan = ["./build"]
expected = ["build/*.zip"]                           # where the value belongs: reported, not 86

[profiles.release]
secrets = ["API_TOKEN", "TOOL_LOGIN"]
commands = ["example-releaser"]                      # gets a HOME and TMPDIR of its own (own_home)
```

- Secrets are read each time `secret-run` starts, by running the source's `command` with
  `{ref}` replaced. One trailing newline is removed from what it prints, unless the secret says
  `binary = true` or `decode`.
- The source command runs with `secret-run`'s own environment, so that it can sign in.
- A secret with `as_file = true`, or named by `--file`, is written to a file that only you can
  read, under `$TMPDIR/secret-run-<uid>/`. The file is removed when the command ends, and also
  when `secret-run` is killed (see above). If that fails too, the next run removes it.
- Unknown keys are mistakes, so that a misspelled key does not silently do nothing.
- A secret cannot also be in `passthrough`.
- `require_hook = true` at the top level stops a run with secrets that Claude Code starts, when
  the hook has not run in the last 10 minutes (see [Claude Code hook](#claude-code-hook)).
- `allow_short = true` lets a secret be shorter than 8 bytes (see above).
- `env = "NAME"` puts the secret, or the path of its file, in the variable `NAME` instead of
  one named after the secret. Output still says `[REDACTED:SECRET]` with the secret's own name,
  and `--file` and `{SECRET}` use it too. Two secrets of a profile cannot be in the same
  variable, and the variable cannot be in `passthrough`.
- `suffix = ".json"` is added to the name of the file that holds the secret, with `as_file` or
  `--file`, for tools that tell a file's format by its name. It cannot contain `/`.
- `stdin = true` writes the value to the command's standard input and then closes it, instead of
  putting it in a variable. The command then does not get the standard input of `secret-run`.
  A profile can have one such secret. It cannot have `as_file`, `env` or `suffix`, or be named
  by `--file`.
- `binary = true` keeps all that the source prints, so a value that ends in a newline byte keeps
  it. Use it with a source that prints the value's bytes and nothing after them.
- `decode = "base64"` reads what the source prints as base64, leaving out line breaks and
  spaces, and the decoded value is the secret: the command gets it, and it is what is redacted
  and looked for, in all its forms. The base64 that the source printed is one of them, wrapped
  or not. Text that is not base64 as `base64` writes it (standard alphabet, `=` padding) stops
  the run with exit 2, without showing it. It cannot go with `binary`.
- `check`, `canary` and `hook` cannot be profile names.
- A profile's `passthrough` adds parent variables for its own commands to those of the
  declaration's `passthrough`. `check` looks for each command on the `PATH` that the profile
  passes. The variable of a secret cannot be in it.
- A profile's `linger = "keep"` leaves running what its commands leave behind (see above),
  instead of the default `"stop"`.
- A profile's `expected` lists files where a secret is right to be, such as a package that the
  command builds to hold it, relative to the folder of the declaration. `*` matches within a
  folder and `**` across folders. A secret found in such a file is reported as being where the
  profile expects it, and the run keeps the command's exit code. If it is found in any other file
  too, the run exits with 86 as before. A file in no place that is looked at (see above) is
  never looked at, and `check` warns of such a pattern.

### Versions

`version = 2` is `version = 1` with one change: a profile with secrets has `own_home = true` (see
below) unless it says `own_home = false`. A declaration with `version = 1` works as before, where
a profile has its own home only when it says `own_home = true`.

To move a declaration to version 2, change its `version` and run each profile once. A tool that
then misses a login or settings that it keeps in your own home either gets them set up in the
profile's home, or its profile says `own_home = false`. A `secret-run` from before version 2 stops
with exit 2 on such a declaration, so install a newer one wherever the declaration is used.

### A home of its own

A profile with `own_home = true`, the default for a profile with secrets in version 2, gives its
commands a `HOME` and a `TMPDIR` of their own, which `secret-run` makes under
`~/.local/state/secret-run/profiles/` (mode 700) and keeps from run to run, so what a tool keeps in
its home, such as a cache, is there the next time. They are set even when `passthrough` names
`HOME` or `TMPDIR`. After each run, `secret-run` looks at the files
that changed in both, and in the folder of the declaration, as well as in the profile's `scan`
folders. So a value that a tool writes to a log of its own under its home is found without
knowing where the tool keeps its logs.

A secret with `place = "~/path"` is written, for each run of such a profile, to that path under
the profile's home, for a tool that reads its login from a fixed file. The file is readable only
by you, and is removed when the command ends, before the files are looked at, and when
`secret-run` is killed.

- Only a profile with `own_home = true` can have a secret with `place`. It cannot go with
  `as_file`, `stdin`, `env`, `suffix` or `--file`, and two secrets of a profile cannot have the
  same `place`.
- The folders on the way are made (mode 700). A symlink on the way stops the run with exit 2
  instead of being followed, as it could lead out of the home.
- Two runs of a profile that places files do not run at once: the second exits with 2.
- A tool that finds the home another way than `HOME`, such as from the system's list of users,
  or that is given an absolute path, writes where it always does, such as your own home, which is
  looked at as for any profile (see above). So does one led elsewhere by a variable in
  `passthrough`, such as `XDG_CONFIG_HOME`.
- A tool that keeps a login or settings in your own home does not find them in the profile's
  home until it is set up there.
- The first run of a tool that fills its home with a large cache is slower: the cache is made
  again there, and each new file of it is read once when the run ends. In one trial on a Mac, a
  command that wrote 50,000 files (2 GB) took 26 seconds alone and 99 seconds in a profile's own
  home; the next run, which wrote nothing, took 5 seconds.

## Canary runs

`secret-run canary <profile> -- <command>` runs the command as `secret-run <profile>` would,
but gives it a fake value, made for this run, for each of the profile's secrets. It then
records where the command wrote each fake value: standard output, standard error, and the
files that changed while it ran, including the contents of gzip and zip files. Run it when you
add a profile or a command, and again when the command changes, to learn which folders the
profile should `scan`.

```sh
secret-run canary deploy --look-in ~ -- example-deploy --dry-run
```

- It looks in the profile's `scan` folders, the folder of the declaration and the temporary
  folder. Each `--look-in DIR` adds a folder; `--look-in ~` adds your home folder, which can
  take a while.
- The record is `secrets.canary.json` next to the declaration, with one entry per profile:
  the command, its exit code, the places it looked in, and where each secret was written.
  Paths under the declaration's folder start with `.`, and paths under your home with `~`.
  It says nothing about places that are not in `looked_in`.
- It reads each secret, only to learn its shape, and never passes the real value on. Each fake
  value has the shape of the real one and none of its content. A JSON value keeps its structure
  and keys, and each string and whole number in it is replaced. A PEM key keeps its armor lines
  and the length of each line. Letters and digits are replaced with random ones of the same kind,
  and other characters are kept. A value that is not text becomes random bytes of the same
  length.
- A P-256 private key in PKCS #8 form becomes another P-256 key, which key parsers read, so a
  command that reads its key goes on to write what it writes. It has no public key part, which
  parsers compute, and its private number starts with the bytes `canary--`, so that it can be
  told apart as fake.
- It does not write the hook's index. Its exit code is the command's: a value found in a file is
  what a canary run is for, so it never exits with 86.
- A command that checks the value, for example by checking the key's signature or signing in to a
  server with the token, may fail before it writes anything; the record then shows only what it
  wrote before that.

## Claude Code hook

Output that `secret-run` relays is redacted, but a value can still reach an AI agent later, when
the agent reads a log or a file that a command wrote. `secret-run hook` is a hook for Claude Code
that replaces such values before Claude reads them: in a tool's result (`PostToolUse`), and in
the output of `Bash` and `Monitor` commands, which it sends through `secret-run redact` before
they run (`PreToolUse`).

Each run with secrets records an index of the forms that `secret-run` redacts, under
`~/.local/state/secret-run/`. For each form, as it is and as it is compared (see above), it holds
the HMAC-SHA256, under a random key made once for you, of the whole form and of its first 8 bytes,
but never the value or a form of it. An index that an earlier version wrote finds only the forms
as they are, until a run records the secret again. A run inside a command of a profile with
`own_home` records its index there too, and not under that profile's home.
The folder is readable only by you (mode 700, files 600), and an index that no run has written
for 30 days is removed.

The hook reads the event that Claude Code passes on standard input. When the tool's result
contains a whole form of a recorded secret, it prints the same result with each form replaced by
`[REDACTED:NAME]`, as `updatedToolOutput`, which Claude Code gives to Claude instead of the
original. Otherwise it prints nothing.

`secret-run redact` does the same to a stream: it copies its standard input to its standard
output with each form of a recorded secret replaced. It lets the output through as soon as no
form can still be arriving in it, so the lines of a long-running command go out as they come. A
part that may be the start of a form is held until the rest arrives, or until nothing has come
for 0.2 seconds if fewer than 8 bytes of it have come. When a run records an index, it reads the
indexes again. If it cannot read them, it shows nothing more, says so on standard error, and
exits with 1. To keep the command's exit code, use it as
`set -o pipefail; COMMAND 2>&1 | secret-run redact`. Each byte is compared with the index by
HMAC, so a command that prints many megabytes takes seconds longer.

Before a `Bash` command runs, the hook sends the output of each simple command in it through
`secret-run redact`: `make build && make test` becomes
`set -o pipefail; make build 2>&1 | secret-run redact && make test 2>&1 | secret-run redact`.
A `Monitor` command `COMMAND` becomes `COMMAND 2>&1 | secret-run redact`. So the output of a
call that fails, which `PostToolUse` cannot replace, and the lines of a `Monitor` are redacted
too, and a `Bash` call keeps its exit code. Standard error comes out with standard output.

- For `Bash` it rewrites a list of simple commands joined by `&&`, `||` or `;`, each of which may
  end with `2>&1`. `cd`, `export`, `source`, assignments and the other builtins that change the
  shell are kept as they are, as a pipeline would lose their change; so is a command that ends
  with `2>&1 | secret-run redact` already.
- It leaves as it is a command with a pipe, another redirection, `&`, `$(...)` or backquotes, a
  loop or other compound command, a group in braces or parentheses, a comment, or more than one
  line. Not a pipeline: `pipefail` would make the failure of an earlier part the call's, such as
  that of a command before `head`. Not a group around the whole command: Claude Code 2.1.345
  refuses to run a group in braces or parentheses that it cannot check before it runs, and asks
  before it runs `bash -c '...'`.
- **For 30 minutes after a run with secrets, and while one goes on, it refuses a `Bash` or
  `Monitor` call that it cannot rewrite**, with a reason that tells Claude how to send it instead:
  as simple commands joined by `&&`, `||` or `;`, or in a script. A run notes the time when it
  starts, every minute while it goes on, and when it ends. When the hook cannot read its folder,
  it takes a secret to have just been used. A call that prints nothing, such as `cd sub`, is not
  refused. `secret-run hook --no-refuse` lets such calls run as they are.
- In trials with Claude Code 2.1.345 (`claude -p`), Claude rewrote every refused call in the next
  one: 13 refused calls in 24 sessions of four small tasks, with two models, no call refused
  twice and no task given up. A list that failed with a value in its output, which reached
  Claude as it was before this, reached it redacted, with its exit code. The same held with
  `--permission-mode auto`, and for a `Monitor` command.
- It never asks for a permission. Claude Code checks the rewritten command against its rules, so
  allow the two parts that it adds (below), or every `Bash` call asks first.
- Each time it runs before a tool, it notes the time. A run with secrets that Claude Code starts
  (`CLAUDECODE` is set) warns when the hook has not run in the last 10 minutes, and with
  `require_hook = true` at the top of the declaration it stops with exit 2 instead, before it
  reads any secret.

`secret-run setup` lists what your Claude Code user settings, `~/.claude/settings.json` (or
`$CLAUDE_CONFIG_DIR/settings.json`), lack of the hooks and rules below, and what each is for. It
writes nothing. For settings with only the `PostToolUse` hook and the deny rule, it prints:

```text
3 of 5 entries are missing in ~/.claude/settings.json:

  PreToolUse hook                redacts Bash and Monitor output
  allow Bash(set -o pipefail)    so rewritten Bash calls do not ask
  allow Bash(secret-run redact)  so rewritten Bash calls do not ask

Nothing was written. To add them, run in your own terminal:

  secret-run setup --write
```

On a terminal, the first line and the command are in bold, unless `NO_COLOR` is set.

`secret-run setup --write` adds what they lack, after it copies the file as it was to
`settings.json.<date>-<time>.bak` beside it:

- It adds entries and changes or removes none. A hook that runs `secret-run hook` in another
  form, such as `"command": "secret-run hook"`, a path to `secret-run` or `--no-refuse`, counts
  as there. When nothing is missing, it does not touch the file.
- It keeps the file's indentation, but writes every list with one item on each line.
- It stops with exit 2 and changes nothing when the file is not JSON, or when `hooks`,
  `permissions` or one of their lists has another shape.
- It does not write when a Claude Code tool runs it (`CLAUDE_CODE_CHILD_SESSION` is set), as it
  adds permission rules. Run it in your own terminal.

`--settings FILE` names another file, such as a project's `.claude/settings.local.json`. Claude
Code runs the hooks of a project's shared `.claude/settings.json` for everyone who works in it,
so put them there only when everyone has `secret-run`.

It also starts the `secret-run` that the hooks name, in a home of its own, with an event before
the `Bash` command `true && true`, and lists a problem when it is not found or does not rewrite
it, as one older than this README does not. It exits with 0 when the file has every entry and
that `secret-run` works, with 1 when something is missing or does not work, and with 2 when it
cannot read the file. An older `secret-run` does not know `setup` and answers `put -- between
the profile and the command`: install it again.

To do it by hand, add this to a Claude Code settings file, such as
`~/.claude/settings.json`. With no `matcher`
the hook runs for every tool, not only `Bash`, and returns each result in the shape it got.
It has been tried with Claude Code 2.1.340 on `Bash` and `Read` results; the documentation
does not give the shapes of the other tools' results. The rewriting and the refusing were tried
with Claude Code 2.1.345 (see above). `secret-run` must be on the `PATH` that Claude Code starts
hooks with, and on the `PATH` of its `Bash` tool.

```json
{
  "hooks": {
    "PreToolUse": [
      {
        "hooks": [
          { "type": "command", "command": "secret-run", "args": ["hook"] }
        ]
      }
    ],
    "PostToolUse": [
      {
        "hooks": [
          { "type": "command", "command": "secret-run", "args": ["hook"] }
        ]
      }
    ]
  },
  "permissions": {
    "allow": ["Bash(set -o pipefail)", "Bash(secret-run redact)"]
  }
}
```

The key is readable by you, and so by an agent that runs as you. With the key, the index can be
checked against guesses, which finds a short value. To keep Claude Code's tools away from the
key, also add a deny rule (a check on paths, which a command can get around):

```json
{
  "permissions": {
    "deny": ["Read(~/.local/state/secret-run/**)"]
  }
}
```

What the hook does not cover, according to Claude Code's hooks documentation:

- A tool call that fails, such as a `Bash` command that exits with a code other than 0
  (including 86), runs `PostToolUseFailure` hooks instead, which cannot replace the result. Only
  a command that the hook rewrote before it ran is redacted then. Such a call that the hook
  could not rewrite is refused only in the 30 minutes after a run with secrets (or with
  `--no-refuse`, never); after that a value that a run left in a file can reach Claude through
  it.
- Lines that the `Monitor` tool feeds to Claude are redacted only when the hook rewrote the
  command. The documentation describes no hook that can replace them afterwards.
- The documentation describes limits on `updatedInput` in auto mode. The rewriting worked there
  with `claude -p`; it was not tried in an interactive session.
- It changes only what Claude reads. Files the tool wrote and telemetry such as OpenTelemetry
  keep the original.
- A value cut in two, for example where a long result is shortened, is not found: only whole
  forms are.
- When a `Bash` result is too long, Claude gets the path of a file that holds it and a preview.
  When Claude reads that file with `Read`, the hook replaces the values in it.

## Exit codes

| Code | Meaning |
| --- | --- |
| the command's code | the command ran; 128 + N when it was killed by signal N |
| 86 | the command ran, and a secret was found in a file it wrote |
| 2 | the command did not start: a mistake in the arguments or the declaration, or a secret could not be read; or a canary run could not write its record |
| 126, 127 | the command could not be executed, or was not found |

Many commands exit with 2 themselves. When `secret-run` exits with 2, it says why on standard
error, in a line that starts with `secret-run:`.

## Install with Nix

The repository is a flake whose default package is `secret-run`, built with Python 3.12:

```sh
nix run . -- check          # from a clone, without installing
nix profile add .           # put secret-run on your PATH (nix profile install . on older Nix)
```

Then run `secret-run setup` to see what Claude Code needs for the [hook](#claude-code-hook).

## Development

Requires Python 3.12 or later and nothing outside the standard library.

```sh
python3 -m unittest discover -s tests -t .
```
