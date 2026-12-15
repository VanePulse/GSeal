# Changelog

All notable changes are listed here. Versions follow semantic versioning.

## 0.3.1 (2026-12-15)

- `--list '<pattern>'`: an argument containing `*` or `?` lists the logical
  names (`<file>.<node>`) it matches, with the first line of their
  description (no variables or values), e.g. `--list 'ssh.office*'`,
  `--list '*.dayend_*'`. `*` and `?` also match `.`. No match is an error
  listing the available names, exit code 2. Arguments without `*` or `?` are
  unchanged.

## 0.3.0 (2026-12-15)

- `--remove <file>.<node>` deletes a node with its description.
- `--rename <file>.<node> <new node>` renames a node; encrypted values are
  re-encrypted for the new name (nothing to type again); descriptions,
  `@remark`, comments and key order are kept. Refused when the new name
  exists, is invalid, or would produce the same variables as another logical
  name (names are upper-cased and every run of characters other than letters
  and digits becomes one `_`), and when another file in `env/` cannot be
  checked (unreadable, not a regular file, invalid file name).
- `--desc <file>[.<node>] '<text>'` sets or replaces the `@desc` of a file or a
  node (several lines allowed; `''` removes it). Text that contains a stored
  secret value, looks like `KEY = value`, starts a line with a `@tag`, holds a
  control character (Tab is allowed; CR is refused), or holds nothing visible
  (white space or invisible characters only) is refused.
- These three commands read only regular files (links followed; a FIFO or
  device is refused at once, never waited on; at most 16 MiB) and never
  write a larger file (a rename or description that would exceed 16 MiB is
  refused, nothing written), take the management lock, refuse while an
  import file
  of the same file is waiting, keep the previous file in `env/.backup/`, end
  with one automatic backup (when set up, as for `--import`) and use the
  usual exit codes (0/1/3/5).
- Runs of these three commands, also failed or refused ones, append an audit
  record with a new `op` field. It holds only fixed values and the names of
  nodes that exist (`[DEFAULT]` is not one; a run refused before the file is
  read records no name). No unconfirmed argument (only counted), no working
  directory, no `--desc` text, no stored value; it is written without
  masking and never decrypts or asks for a passphrase. Exception: a node
  name confirmed to exist is structural information and written as it is,
  as `--list` shows it, even when it equals a protected value. A
  record is written only once the command reaches the management part of the
  program (not for a store that is not writable), not when `[audit] enabled =
  false`, and not when the process is killed by a signal; a failed write only
  warns. Injection records are unchanged.

## 0.2.0 (2026-12-08)

Works without prompts on machines with systemd older than 256 (Ubuntu 24.04,
Debian 12, ...).

- `--init` and `--restore` choose the key backend themselves: `systemd-creds`
  (systemd 256 or newer), `tpm2`, else `machine`. `--backend` is no longer
  needed; `--backend passphrase` is still available.
- New backend `tpm2`: the data key is sealed by the machine's TPM 2.0.
- New backend `machine`: the data key is bound to a per-user key file
  (`~/.config/gseal/app.key`) and hardware identifiers; the binding is updated
  when hardware changes. See SECURITY.md for its limits.
- `--restore` over an existing store chooses the backend again, unless that
  store uses a passphrase.
- `doctor` shows whether the hardware still matches.

Existing stores work unchanged. 0.1.0 and the previous implementation cannot
open a store with the `tpm2` or `machine` backend (after `install.sh --rollback`, for example);
backup bundles work in every version.

## 0.1.0 (2026-11-25)

First release of GSeal, a Go rewrite of the Node.js `with-secrets` tool.
Stores and backup bundles of the previous implementation are used as they
are, in both directions.

Produced under the supervision of VanePulse throughout, implemented by
Claude (Anthropic), and reviewed automatically by ReviewCli, a VanePulse
product.

### Kept from the previous implementation

- Injection of `<FACILITY>_<NODE>_<KEY>` variables, streaming output
  redaction (also URL-encoded and base64 forms), `@desc` docs and `--list`,
  audit log.
- `--init`, `--new`, `--export`, `--import`, `--backup`, `--verify-backup`,
  `--restore`, `--undo-restore`, automatic backups with rotation, the
  management lock, journaled restore and crash recovery; exit codes 0/1/3/5.

### New

- A single static executable; no runtime to install.
- Configuration file (`config.ini`): store path, encryption policy, plain-key
  list, backup directory, audit switch. Store location: `--store`,
  `GSEAL_STORE`, `WITH_SECRETS_ROOT`, the config, `~/.local/share/gseal`.
- Encryption policy (`[encrypt] keys`, file-level `@encrypt`) separate from
  output masking; encrypted values are always masked.
- `--policy`, `--apply-policy [--dry-run] [--allow-decrypt]`, `--set`,
  `--rotate-datakey`, `doctor`, `--where`, `--version`.
- Key backends: `systemd-creds` (default) and `passphrase`.
- Backup passphrases are NFC-normalized (precomposed and decomposed input open
  the same bundle).
- `install.sh` / `uninstall.sh` with side-by-side versions, atomic switching,
  `--check`, `--rollback` and `--link-store-bin`.
- English messages.
