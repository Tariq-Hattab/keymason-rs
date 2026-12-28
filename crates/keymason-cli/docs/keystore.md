# Keystore commands

See [how to pass secrets](getting-started.md#secrets) and
[choose a token or cloud provider](getting-started.md#build).

## `keystore`

Before creating a keystore, choose a [private directory](../../keymason-keystore/docs/storage.md#the-token-directory).

```sh
keymason crypto keystore --create --keystore app.keystore --alias admin
keymason crypto keystore --add-slot --keystore app.keystore \
    --new-slot-kind recovery-key --alias recovery
keymason crypto keystore --list --keystore app.keystore
```

For `--create` and `--salvage --output`, choose a first slot you can
open without reading the command's output. Add the recovery key later
with `--add-slot`. A broken pipe then cannot lose the only credential.

### Open a keystore

| Option | Meaning |
| --- | --- |
| `--keystore KEYSTORE` | The keystore file. |
| `--wrapping-key SPEC` | The source of the passphrase, recovery key or PIN. |
| `--slot-kind KIND` | `password`, `recovery-key`, `cloud`, `pkcs11` or `yubikey`. The default is `password`, or `cloud` for a cloud key identifier. |
| `--open-index INDEX` | Tries one slot. Without it, every slot of the kind is tried. |
| `--open-token-serial SERIAL` | Chooses the token that receives the PIN. Required when several tokens are present. |
| `--pkcs11-module PATH` | Absolute path to the Public-Key Cryptography Standards (PKCS) #11 module. |
| `--token-module PATH` | Absolute path to a SoftHSM2 module built by `keymason-sys`. Defaults to the bundled module. |
| `--witness FILE` | Detects [rollback or substitution][identity]. Keep this file outside keystore backups. |
| `--expect-identity ID` | Requires the store ID and master key commitment printed by `--create`. Use `ID:COMMITMENT` in hex. |
| `--restore` | Allows recovery when the file differs from the recorded version. |
| `--lock-timeout SECONDS` | How long a change waits for another program's change. The default is 30. |
| `--allow-network-storage` | Allows changes on network or cloud-sync storage, for a single writer. |
| `--reason TEXT` | The reason for a change, recorded in the audit trail. |

### New slots

| Option | Meaning |
| --- | --- |
| `--new-slot-kind KIND` | The kind of the new slot, with the same values and default as `--slot-kind`. |
| `--alias NAME` | The name of the slot: 1 to 64 printable ASCII characters. |
| `--new-wrapping-key SPEC` | The source of the new passphrase or the PIN, or the cloud key identifier. |
| `--token-serial SERIAL` | The serial number of the token or the YubiKey. |
| `--token-key-id HEX` | The ID of the key pair on a PKCS #11 token. |
| `--piv-slot HEX` | Personal Identity Verification (PIV) slot holding the key. Choose `9a`, `9c`, `9d`, `9e` or `82` to `95`. |

### Keystore operations

| Action | Effect |
| --- | --- |
| `--create` | Creates a keystore with one slot. |
| `--inspect` | Prints unauthenticated metadata without unlocking the keystore. |
| `--list` | Lists the slots. The first slot has index 1. |
| `--add-slot` | Adds another way to unlock the keystore. |
| `--remove-slot` | Removes the slot that `--alias` or `--index` selects. `--allow-self` lets it remove the slot that opened the keystore. |
| `--change-passphrase` | Changes the passphrase of the selected password slot to the one from `--new-wrapping-key`. |
| `--check-slot` | Checks whether the credential can unlock a slot without rewriting the keystore. |
| `--change-key` | Makes a new master key. |
| `--upgrade` | Rewrites the file in the newest format. |
| `--accept-restore` | Accepts a restored file as the newest state. It needs `--restore`. |
| `--salvage` | Reads what a damaged keystore still holds. With `--output PATH`, it writes a new keystore with the slot from the new slot options. |
| `--audit` | Prints the audit trail. |
| `--archive-audit` | Moves the audit trail to the new file in `--output PATH`. |

### Replacing the master key

An old credential can still unlock a backup made before you removed the
slot or changed its passphrase. `--change-key` protects future writes.
It cannot revoke access to backups. Rotate any [named keys](keys.md)
that someone could have copied.

Account for each existing slot exactly once.

- `--keep-slot INDEX=same` keeps a slot with the credential that opened the
  keystore.
- `--keep-slot INDEX=SPEC` keeps a slot and reads its credential from
  `SPEC`.
- `--keep-slot INDEX` keeps a token slot without a credential.
- `--drop-slot INDEX` removes a slot.
- `--alias` and the new slot options add one slot.

```sh
keymason crypto keystore --change-key --keystore app.keystore \
    --keep-slot 1=same --drop-slot 2 --reason "laptop lost"
```

## `verify`

```sh
keymason crypto verify --keystore app.keystore
```

`verify` uses the [options for opening a keystore](#open-a-keystore). It checks every key,
every token object and the audit chain. It prints the generation, the
counts and warnings such as `one-slot` or `no-recovery-key`.

[identity]: ../../../docs/GLOSSARY.md#detecting-a-rollback
