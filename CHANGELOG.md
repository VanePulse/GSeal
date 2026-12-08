# Changelog

All notable changes are listed here. Versions follow semantic versioning.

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
