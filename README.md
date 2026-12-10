# secret-run
Pass secrets only to the commands that declare them, and redact them from output and written files

## Usage

```sh
secret-run <profile> -- <command> [args...]
secret-run check
```

`secret-run <profile> -- <command>` reads the secrets of the profile and starts the command
in an environment built from nothing: only the names listed in `passthrough`, plus the
profile's secrets. Nothing else from the parent environment reaches the command.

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

[profiles.none]                                      # no secrets: just the closed environment

[profiles.deploy]
secrets = ["API_TOKEN"]
```

- Secrets are read each time `secret-run` starts, by running the source's `command` with
  `{ref}` replaced. One trailing newline is removed from what it prints.
- The source command runs with `secret-run`'s own environment, so that it can sign in.
- Unknown keys are mistakes, so that a misspelled key does not silently do nothing.
- A secret cannot also be in `passthrough`.
- `check` and `canary` cannot be profile names.

## Exit codes

| Code | Meaning |
| --- | --- |
| the command's code | the command ran; 128 + N when it was killed by signal N |
| 2 | the command did not start: a mistake in the arguments or the declaration, or a secret could not be read |
| 126, 127 | the command could not be executed, or was not found |

## Development

Requires Python 3.12 or later and nothing outside the standard library.

```sh
python3 -m unittest discover -s tests -t .
```
