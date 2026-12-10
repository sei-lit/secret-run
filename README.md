# secret-run
Pass secrets only to the commands that declare them, and redact them from output and written files

It has been tried once in the field, by a software factory that releases iOS apps (see
[Field notes](#field-notes)). The tests run with dummy values and fake commands only.

## Usage

```sh
secret-run <profile> [--file NAME]... -- <command> [args...]
secret-run canary <profile> [--file NAME]... [--look-in DIR]... -- <command> [args...]
secret-run check
secret-run hook
```

`secret-run <profile> -- <command>` reads the secrets of the profile and starts the command
in an environment built from nothing: only the names listed in `passthrough`, plus the
profile's secrets. Nothing else from the parent environment reaches the command.

`--file NAME` writes the secret `NAME` to a file and replaces `{NAME}` in the command's
arguments with the path of that file. The secret must be one of the profile's secrets, and it
is then left out of the environment:

```sh
secret-run sign --file SIGNING_KEY -- example-signer --key-file "{SIGNING_KEY}" build/app
```

While the command runs, `secret-run` relays its standard output and standard error and replaces
each secret with `[REDACTED:NAME]`: the value itself; its base64, base64url, URL-encoded, hex,
shell-quoted, JSON-escaped and backslash-escaped forms; the form with `\n` turned into newlines;
and each line of a multi-line value. A value cut in two between writes is still caught. Values
shorter than 8 bytes are not redacted (a warning says so). With a profile that has no secrets,
the output is not relayed at all.

When the command has ended, `secret-run` looks through the folders listed in the profile's
`scan` for regular files that changed while it ran, including the contents of gzip files and
of each member of zip files, for the same forms of each secret. For every secret it finds it
prints the secret's name and the file (never the value) and exits with 86, whatever the
command's own exit code was. Files outside `scan`, symbolic links and the files of other
`secret-run` runs are not looked at.

A profile with secrets must list its `commands`. The command given to `secret-run` must be
one of them, compared exactly as written (`example-deploy` does not match
`/usr/local/bin/example-deploy`); otherwise nothing is read and the exit code is 2. This keeps
a shell, which could print a value in a form that is not redacted, from getting the secrets.
It does not stop a listed command from running other programs.

`secret-run` waits for the command and, unless a terminal has `secret-run` in the
foreground, for every process the command left running in its process group, for up to 5
seconds, before it looks at the files. While the command runs, SIGINT, SIGTERM, SIGHUP and
SIGQUIT do not stop `secret-run`. It passes them on to the command's process group; in a
terminal's foreground, where the terminal already sends its own signals to the command, it
passes on only SIGTERM. Then it removes its files and looks at the files as usual.

`secret-run check` reads the declaration and reports mistakes without reading any secret.

The declaration is the file `secrets.toml` in the current directory or the nearest parent
directory that has one.

## Declaration

```toml
version = 1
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

[profiles.none]                                      # no secrets: just the closed environment

[profiles.deploy]
secrets = ["API_TOKEN"]
commands = ["example-deploy"]                        # the only commands that may get these secrets
scan = ["./build", "~/.cache/example-tool"]          # relative to this file; ~ is your home

[profiles.sign]
secrets = ["SIGNING_KEY"]
commands = ["example-signer"]
```

- Secrets are read each time `secret-run` starts, by running the source's `command` with
  `{ref}` replaced. One trailing newline is removed from what it prints.
- The source command runs with `secret-run`'s own environment, so that it can sign in.
- A secret with `as_file = true`, or named by `--file`, is written to a file that only you can
  read, under `$TMPDIR/secret-run-<uid>/`. The file is removed when the command ends. If
  `secret-run` itself is killed before it can remove the file, the next run removes it.
- Unknown keys are mistakes, so that a misspelled key does not silently do nothing.
- A secret cannot also be in `passthrough`.
- `check`, `canary` and `hook` cannot be profile names.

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
- It does not run the source commands or write the hook's index. Its exit code is the
  command's: a value found in a file is what a canary run is for, so it never exits with 86.
- A fake value is a random token, or for a secret passed as a file, a private key in PEM form
  that is not a valid key. A command that checks the value, for example by parsing the key or
  signing in to a server with the token, may fail before it writes anything; the record then
  shows only what it wrote before that.

## Claude Code hook

Output that `secret-run` relays is redacted, but a value can still reach an AI agent later, when
the agent reads a log or a file that a command wrote. `secret-run hook` is a `PostToolUse` hook
for Claude Code that replaces such values in a tool's result before Claude reads it.

Each run with secrets records an index of the forms that `secret-run` redacts, under
`~/.local/state/secret-run/`. For each form it holds the HMAC-SHA256, under a random key made
once for you, of the whole form and of its first 8 bytes, but never the value or a form of it.
The folder is readable only by you (mode 700, files 600), and an index that no run has written
for 30 days is removed.

The hook reads the event that Claude Code passes on standard input. When the tool's result
contains a whole form of a recorded secret, it prints the same result with each form replaced by
`[REDACTED:NAME]`, as `updatedToolOutput`, which Claude Code gives to Claude instead of the
original. Otherwise it prints nothing.

Add this to a Claude Code settings file, such as `~/.claude/settings.json`. With no `matcher`
the hook runs after every tool, not only `Bash`, and returns each result in the shape it got.
It has been tried with Claude Code 2.1.340 on `Bash` and `Read` results; the documentation
does not give the shapes of the other tools' results. `secret-run` must be on the `PATH` that
Claude Code starts hooks with.

```json
{
  "hooks": {
    "PostToolUse": [
      {
        "hooks": [
          { "type": "command", "command": "secret-run", "args": ["hook"] }
        ]
      }
    ]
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
  (including 86), runs `PostToolUseFailure` hooks instead, which cannot replace the result.
- It changes only what Claude reads. Files the tool wrote and telemetry such as OpenTelemetry
  keep the original.
- Lines that the `Monitor` tool feeds to Claude from a command running in the background. The
  documentation describes no hook that can replace them.
- A value cut in two, for example where a long result is shortened, is not found: only whole
  forms are.
- When a `Bash` result is too long, Claude gets the path of a file that holds it and a preview.
  When Claude reads that file with `Read`, the hook replaces the values in it.

## Field notes

From the first field trial, on macOS, where agents start release tools without a person at
the Mac.

- **macOS Keychain** (`/usr/bin/security find-generic-password -s {ref} -w`): an item whose
  access list trusts `/usr/bin/security` is read with no prompt, in about 0.02 s. That is what
  makes unattended runs work, and it also means any process of the same user can read the item
  the same way; `secret-run` limits which commands get the value and where it may appear, not
  who can read the store.
- **1Password** (`op read` with the desktop app integration): the first read took 7 s (the app
  asks for approval when it is not yet authorized), the next ones 2 to 4 s each with no wait.
  The authorization ends after a while without use, so a run at night may wait for a person.
  A service account token avoids that, but the token is then in the environment of whatever
  starts `secret-run`, since sources run with its environment.
- **xcodebuild** with `-authenticationKeyPath {KEY}` and `--file KEY`: it accepts the file name
  `secret-run` gives, and a canary run found the key written nowhere under `~/Library`, the
  temporary folder or the declaration's folder. It writes distribution logs to
  `$TMPDIR/<scheme>_<date>.xcdistributionlogs`.
- **Scan cost**: the files are read only when they changed, but every folder in `scan` is
  walked. Walking Xcode's DerivedData (15 GB, 300,000 files) took 11 to 17 s on every run,
  even when nothing in it changed; reading a 1 GiB file that did change took under 1 s. Scan
  the folders the command writes to (a per-run `-derivedDataPath`), not shared caches.
- **Parallel runs**: runs share nothing but the temporary folder's lock files and the index,
  and eight at once worked. A secret written to a `scan` folder that several runs share is
  reported by every run that scans it, not only by the one that wrote it.
- **Values a command derives** from a secret, such as a JWT signed with a key, are not forms of
  the secret and are not redacted.
- **Exit code 2** for "did not start" is also a common exit code of commands themselves; the
  message on standard error, which starts with `secret-run:`, tells them apart.

## Exit codes

| Code | Meaning |
| --- | --- |
| the command's code | the command ran; 128 + N when it was killed by signal N |
| 86 | the command ran, and a secret was found in a file it wrote |
| 2 | the command did not start: a mistake in the arguments or the declaration, or a secret could not be read; or a canary run could not write its record |
| 126, 127 | the command could not be executed, or was not found |

## Install with Nix

The repository is a flake whose default package is `secret-run`, built with Python 3.12:

```sh
nix run . -- check          # from a clone, without installing
nix profile add .           # put secret-run on your PATH (nix profile install . on older Nix)
```

## Development

Requires Python 3.12 or later and nothing outside the standard library.

```sh
python3 -m unittest discover -s tests -t .
```
