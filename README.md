# GSeal

**Let AI assistants and scripts *use* credentials without *seeing* them.**

*Produced under the supervision of [VanePulse](https://github.com/VanePulse) ·
implemented by Claude (Anthropic) · reviewed automatically by ReviewCli
(a VanePulse product). See [Credits](#credits).*

`with-secrets` runs a command with credentials from a local store injected as
environment variables, and masks their values in everything the command
prints. Secret values are encrypted at rest.

```sh
with-secrets redis.dev -- 'redis-cli -h "$REDIS_DEV_HOST" -p "$REDIS_DEV_PORT" ping'
```

Linux and macOS. MIT licensed. See [SECURITY.md](SECURITY.md) for what it
does and does not protect against.

Windows is not supported yet. Pull requests that add it are welcome: a key
backend (for example DPAPI), a locking and terminal implementation, and an
installer would be needed — open an issue first to discuss the design.

## Install

From a release archive (`gseal-<version>-<os>-<arch>.tar.gz`, checked against
`SHA256SUMS`):

```sh
tar xzf gseal-0.3.1-linux-amd64.tar.gz && cd gseal-0.3.1-linux-amd64
./install.sh                          # /usr/local as root, else ~/.local
./install.sh --prefix ~/.local --store /srv/secrets
```

From source (Go 1.24 or newer, no network needed: dependencies are vendored):

```sh
./install.sh --prefix ~/.local        # builds with go, version from VERSION
```

`install.sh` keeps every version side by side and switches atomically:

```
<prefix>/lib/gseal/<version>/with-secrets
<prefix>/lib/gseal/current  -> <version>
<prefix>/bin/with-secrets   -> ../lib/gseal/current/with-secrets   (also bin/gseal)
```

| Option | |
|---|---|
| `--prefix DIR` | default `/usr/local` when writable, else `~/.local` |
| `--binary FILE` | install this executable instead of building |
| `--store DIR` | written as `[store] path` into a new config file |
| `--link-store-bin` | make `<store>/bin/with-secrets` a link to the new entry (old scripts keep working; `<store>/bin` is copied to `bin.bak-<time>` first) |
| `--check` | verify the installation (exit 1 if anything is wrong) |
| `--rollback` | switch back to the previous version |

The first install writes `~/.config/gseal/config.ini`; an existing config is
never changed (the differences from the template are shown).
`uninstall.sh [--prefix DIR]` removes the program and its links; it never
removes the store, the config or any backup, and puts a backed-up
`<store>/bin` back.

Quick start (the same on every machine; `--init` chooses how the data key is
protected, see [Key backends](#key-backends)):

```sh
with-secrets --init
with-secrets --new redis dev              # template in <store>/env/_import/redis.ini
$EDITOR ~/.local/share/gseal/env/_import/redis.ini
with-secrets --import redis               # encrypt and store; the import file is shredded
with-secrets --backup /mnt/usb/gseal      # set a backup passphrase
with-secrets redis.dev -- 'redis-cli -h "$REDIS_DEV_HOST" ping'
with-secrets doctor
```

## How it works

- Credentials live in INI files, one per facility: `<store>/env/<facility>.ini`.
  Each `[section]` is a node; `<facility>.<section>` is its logical name.
- `with-secrets <facility>.<section> -- <command>` injects every key of that
  section as `<FACILITY>_<SECTION>_<KEY>` (upper case), e.g. `redis.dev` +
  `PSWD` → `REDIS_DEV_PSWD`. `[DEFAULT]` keys are inherited. Several logical
  names can be combined.
- A single argument after `--` is run by `bash -c`, so quote it with single
  quotes: variables then expand only inside the child, after injection.
- Output (stdout and stderr) is streamed through a redactor: every secret value
  (also URL-encoded and base64) becomes `***`. Values of non-secret keys
  (`HOST`, `PORT`, `USER`, ... — see `[redact] plain`) stay readable.
- Every call is appended to `<store>/logs/audit.log` (names, command with
  secrets masked, exit code; never values). Runs of `--remove`, `--rename`
  and `--desc` are recorded too, with fewer fields and one exception: names
  of existing nodes are written as they are (see "Nodes and descriptions").

## Documenting credentials

Docs live in the INI files themselves, Javadoc style:

```ini
; @desc Redis cache
; Keys:
;   HOST  server address
;   PSWD  password (use REDISCLI_AUTH)

[dev]
; @desc Development instance
HOST = redis-dev.example.invalid
PSWD = ...
```

```sh
with-secrets --list              # files
with-secrets --list redis        # nodes of a file
with-secrets --list redis.dev    # variables of a node, with key meanings
with-secrets --list 'ssh.office*'   # logical names matching a pattern
```

A `--list` argument containing `*` or `?` is a pattern (Go `path.Match`
syntax) matched against whole logical names `<file>.<node>`: matching names
are listed one per line with the first line of their description, as the
nodes of a file are; no variables or values. `*` matches any run of
characters and `?` one character, both including `.`, so `*` may span the
file and node parts (`*uat` matches `redis.uat` and `ssh.dev_uat`). Examples:
`'ssh.office*'`, `'*.dayend_*'`, `'ssh.*uat*'`. Quote the pattern with single
quotes, or the shell expands it against the current directory first. When
nothing matches, the error lists the available names and the exit code is 2,
as for an unknown name. An argument without `*` or `?` behaves as before.

Commented-out assignments (`; PSWD = old`) are never shown. Secrets pasted into
doc text are masked as whole tokens.

## Store location

The first of these that is set decides; if it does not point to a store, that
is an error (there is no fallback to the next one):

1. `--store <dir>` (before the other arguments)
2. `GSEAL_STORE`
3. `WITH_SECRETS_ROOT` (compatibility)
4. `[store] path` in the config file
5. `~/.local/share/gseal` (fixed; `XDG_DATA_HOME` is not consulted)

`with-secrets --where` shows the store in use and where it came from.

## Configuration

`$XDG_CONFIG_HOME/gseal/config.ini` (default `~/.config/gseal/config.ini`, or
`GSEAL_CONFIG`). Unknown sections or keys are errors.

```ini
[store]
path = /srv/secrets           ; store root (contains env/ and logs/)

[encrypt]
keys = @mask                  ; empty = encrypt every key
                              ; @mask = keys not on the plain list (default)
                              ; or names / patterns: PSWD, TOKEN, *_SECRET

[redact]
plain = HOST, PORT, DB, DATABASE, USER, USERNAME, NAME, SCHEMA, ENDPOINT, BUCKET, BUCKETNAME

[backup]
dir = /mnt/backup/gseal

[audit]
enabled = true
```

- A key is *plain* if it equals a word of `[redact] plain` or ends in
  `_<word>` (`SRC_HOST` counts as `HOST`). Plain values are shown in output.
- A value stored encrypted is **always** masked: also under a plain key, and
  also where it appears inside a longer plain value (an unencrypted secret
  inside a plain value is shown, as before).
- A file can override the encryption policy with a file-level
  `; @encrypt <spec>` line (same syntax as `keys`).
- `with-secrets --policy [<file>]` shows, per key, what the policy wants and how
  the value is stored now — without showing any value.

## Managing credentials

Management commands are run by you, in your own terminal. A backup passphrase
is only ever read from the terminal (no echo); it is never taken from
arguments or environment variables.

```sh
with-secrets --init                    # create the data key (first use)
with-secrets --new mail [alert]        # template env/_import/mail.ini with <fill>
with-secrets --export redis            # env/_import/redis.ini, secrets as <hold>
with-secrets --import redis            # validate, merge, encrypt, shred the import file
```

In an import file, `<hold>` keeps the stored value, `<delete>` removes the
key, `<fill>` must be replaced, anything else is the new value. Keys and
sections missing from the import file are kept. Key names are matched without
regard to case. Nothing is written unless the whole file validates; the import
file is overwritten with zeros and deleted afterwards. An import never decrypts
a stored ciphertext; new values are encrypted by the encryption policy.

### Nodes and descriptions

```sh
with-secrets --remove redis.dev                # delete node [dev] with its description
with-secrets --rename redis.dev staging        # redis.dev -> redis.staging (REDIS_STAGING_*)
with-secrets --desc redis.dev 'Dev instance'   # set / replace the node's @desc
with-secrets --desc redis $'Redis cache\nKeys:\n  PSWD  password'   # file doc, several lines
with-secrets --desc redis.dev ''               # remove the node's @desc
```

`--rename` re-encrypts the node's encrypted values for the new name (a
ciphertext is bound to file, node and key), so nothing has to be typed
again; descriptions, `@remark`, comments and key order stay as they are. It
refuses a name that exists, is invalid, or would inject the same variables as
another logical name: names are upper-cased and every run of characters
other than letters `A`-`Z` and digits becomes one `_`, so `redis.dev_1`,
`redis-dev.1` and `redis.dev__1` all give `REDIS_DEV_1_*`. A file in `env/`
that cannot be checked (unreadable, not a regular file, or with a name that
is not a valid file name, such as `bad name.ini`) refuses the rename.

`--desc` never takes values: text containing a stored secret (the values
`--list` would mask), a line shaped like `KEY = value`, or a line starting
with a `@tag` is refused, and so is text with a control character (Tab
excepted; also CR) or with nothing visible in it (white space or invisible
characters such as U+200B only): only `''` removes a description.
`[DEFAULT]` is not a node: use `--desc <file>` for the file doc.

These commands read only regular files (a symbolic link is followed, as
everywhere in the store; a FIFO, device or directory named `*.ini` is
refused, never waited on; at most 16 MiB), and never write a file larger
than that: a rename or a description that would make the file exceed
16 MiB is refused (exit 1, `node-result-too-large`) before anything is
backed up or written. They take the lock, refuse while
an import file of the same file is waiting in `env/_import/`, check the
result before writing, keep the
previous file in `env/.backup/`, and end with one automatic backup once
automatic backups are set up (`with-secrets --backup <dir>`). Until then
they behave like `--import`: the change is made (exit 0), a warning says
automatic backup is not set up, and only the local copy of the previous file
in `env/.backup/` exists.

The audit record of these commands is written without masking and without
decrypting anything (it never asks for a passphrase). It holds fixed values
from the code, the names of nodes confirmed to exist, counts and times; no
argument that was not confirmed (see `names`), no stored value:

- `op` and `cmd`: the command name (`--remove`, `--rename`, `--desc`), never
  its arguments. `error`: the error category, a message ID from the code
  (`3`: `changed-pending`; an error without an ID: `error`). Both are fixed
  values, written as they are (not masked).
- `names`: only nodes that exist before the run (`--desc <file>`: a file
  that exists): the target file is read as the command reads it and parsed,
  and only its section names are used (no value is decrypted); `[DEFAULT]`
  never counts as a node. For `--rename` the new name only once the rename
  succeeded. Every other name argument (missing node or file, invalid name,
  `[DEFAULT]`, a file that cannot be read or is not a regular file, the new
  name of a failed rename) is only counted in `unknownNames`. A run the
  command refuses before it reads the file (wrong arguments, `[DEFAULT]`, an
  invalid new name, a refused `--desc` text, a waiting import file) is
  recorded without reading anything: its names are only counted. So is a
  run that fails before it holds the lock or before the store is known to be
  complete (busy lock, interrupted operation that cannot be completed).
- Exception: a recorded node name is structural information, written as it
  is, the same as `--list` shows it. It is not compared with the stored
  values: if a node is named like a protected value (for example renamed to
  it), that name appears in the record unmasked. Do not use secrets as node
  names.
- `exit`, `ms` and `ts`. No working directory (`cwd` is empty), no `--desc`
  text, no stored value, no error text.

Limits: a record is written once the command has reached the management
part of the program; a run refused before that (bad arguments to the
launcher, a store that is not writable) leaves none. `[audit] enabled =
false` turns it off. If the log cannot be written the command still runs
and a warning names only the kind of failure. A process killed by a signal
writes no record.

### Single values, policy changes, key rotation

```sh
with-secrets --set redis.dev PSWD           # type the value (no echo); encrypted by the policy
with-secrets --set redis.dev TOKEN --create # also create a missing key / node / file
with-secrets --apply-policy --dry-run       # per file: how many values would be encrypted / decrypted
with-secrets --apply-policy                 # rewrite every file by the policy (never decrypts ...)
with-secrets --apply-policy --allow-decrypt # (... unless you allow it)
with-secrets --rotate-datakey               # new data key; every encrypted value re-encrypted
```

`--apply-policy` and `--rotate-datakey` replace all affected files (and the
data key) together through the same journal as a restore: a failure leaves the
store unchanged, an interruption is completed by the next management command.
Each change ends with one automatic backup.

### Checking the setup

```sh
with-secrets doctor
```

One `OK` / `WARN` / `FAIL` line per item: config, store path and permissions,
key backend, data key, whether every encrypted value decrypts, whether the
store matches the policy, backup key and directory, the latest backup (is it
restorable with the current passphrase?), interrupted operations, pending
import files, the audit log. It never prints a value and changes nothing.
Exit code 1 if anything is `FAIL`.

### Backups

```sh
with-secrets --backup /mnt/usb/gseal   # first time: set a passphrase (>= 12 characters)
with-secrets --backup [--new-password] # later: no prompt (stored key), or a new passphrase
with-secrets --verify-backup <bundle>  # passphrase right, every value decrypts
with-secrets --restore <bundle>        # new machine / disaster; re-binds the data key
with-secrets --undo-restore            # put back the store the last restore moved aside
```

- A bundle (`secrets-<kind>-<time>.wsbk`) holds every file and the data key,
  encrypted with AES-256-GCM under `scrypt(NFC(passphrase))`. The format is the
  same as VaneSecret's, in both directions.
- Once a backup passphrase is set, every `--import` (and every other change:
  `--set`, `--remove`, `--rename`, `--desc`, ...) makes an automatic backup.
  The first bundle in a directory is the permanent *base*; the newest 19
  *auto* bundles are kept; *manual* bundles are never deleted. Damaged bundles
  and bundles made with another passphrase are reported and never counted or
  deleted.
- Backup directory: `--backup <dir>` (remembered for automatic backups) >
  the remembered directory > `[backup] dir` > `$TMPDIR/with-secrets-backup`
  (a temporary directory is wiped on reboot: a warning tells you so).

### Consistency

Management commands hold an exclusive lock (`flock` on `<store>/env/.lock`),
publish files atomically (temp file, fsync, rename), and replace the store on
restore in two journaled phases, so an interruption at any point is either
rolled back or completed by the next management command.

| Exit code | Meaning |
|---|---|
| 0 | done |
| 1 | failed; the store is unchanged |
| 3 | the store changed (committed), but a follow-up step (shredding, automatic backup, saving a setting) did not complete; the message says what to run |
| 5 | a restore / undo was interrupted; the next management command completes it |

## Key backends

The data key (and the backup key) are wrapped by a key backend. `--init` and
`--restore` try these in order and use the first one that works; none of them
prompts. Afterwards the credential files themselves tell which one it is
(`with-secrets doctor` shows it).

| Backend | Needs | A copy of the files elsewhere |
|---|---|---|
| `systemd-creds` | systemd 256 or newer (`systemd-creds --user`) | does not open: bound to this machine and user (a copy of the whole disk can, if the machine has no TPM: the host key is on it) |
| `tpm2` | a TPM 2.0 this user may open (`/dev/tpmrm0`, usually group `tss`) | does not open, not even with the whole disk |
| `machine` | hardware identifiers (most servers and VPS; not containers) | does not open just by copying; see below |

The `machine` backend derives its key from a random key file,
`~/.config/gseal/app.key` (mode 600, created when needed), your uid and the
hardware: network card address, system disk serial, CPU model, machine model
and machine id. Three of the five must match, and one of them must be the
network card or the disk, because the others are equal on clones of a virtual
machine. When some of them change, the next command that uses the data key
updates the binding by itself; an identifier that is only unavailable keeps
its old value. If too much changes at once, or `app.key` is lost, restore a
backup. Hardware identifiers are not secret: someone with the store, `app.key`
and the identifiers can derive the key (see [SECURITY.md](SECURITY.md)).

A store passphrase is available on request, for machines where nothing else
works or where unattended use is not wanted: `--init --backend passphrase` (or
`--restore <bundle> --backend passphrase`). It is asked for on the terminal
once per command that needs the data key. `--backend` also accepts the names
above.

To move a store to a better backend (after a systemd upgrade, say), make a
backup and restore it: the restore chooses again.

## Encryption at rest

Secret values are stored as `ENC:v1:<base64url(nonce | ciphertext | tag)>`,
AES-256-GCM with the facility, section and key as associated data (a
ciphertext moved to another key does not decrypt). The 32-byte data key is
wrapped by the key backend in `<store>/env/.datakey.cred`.

## Building and testing

Go 1.24 or newer, no network needed:

```sh
CGO_ENABLED=0 go build -mod=vendor -trimpath -o with-secrets ./cmd/with-secrets
go test ./...                                   # needs systemd-creds --user for some suites
GSEAL_TEST_BACKEND=testfile go test ./test/     # anywhere (test-only key backend)
tools/release.sh dist                           # release archives + SHA256SUMS
```

Tests run against fake stores only. See [test/BASELINE.md](test/BASELINE.md)
for how the tests map to the behaviour of the previous implementation, and
[CHANGELOG.md](CHANGELOG.md) for what changed.

## Credits

GSeal was produced under the supervision of [VanePulse](https://github.com/VanePulse)
throughout, implemented by Claude (Anthropic), and reviewed automatically by
ReviewCli, a VanePulse product.

## License

MIT
