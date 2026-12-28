# Manage named keys

## `key`

Use the [keystore options](keystore.md#open-a-keystore) to unlock the store.

| Option | Meaning |
| --- | --- |
| `--name NAME` | Select a named key in the open store. |
| `--key-version NUMBER` | One version of the key. |
| `--algorithm NAME` | `aes-256-gcm`, `hmac-sha-384` or `ml-dsa-65-ecdsa-p-384`. |
| `--key-file KEY_FILE` | Key material to import. Without it, the token generates the material. |
| `--state STATE` | `active`, `deactivated`, `compromised` or `destroyed`. |
| `--confirm NAME/VERSION` | Confirms `--destroy`. |
| `--input FILE` | Read input bytes or a JSON record for `--import-version`. |
| `--aad HEX` | Associated data for `--encrypt` and `--decrypt`. |
| `--tag HEX` | The tag for `--verify-mac`. |

| Action | Effect |
| --- | --- |
| `--list` | Lists every version of every key. |
| `--create` | Creates the key `--name` with `--algorithm`. |
| `--rotate` | [Rotates the named key][rotation] by adding a new active version. Requires `--reason`. |
| `--import-version` | Adds a version from another keystore. |
| `--set-state` | Sets the state of `--key-version` to `--state`. |
| `--destroy` | Marks a version as destroyed and requests removal of its token objects. Earlier backups may still contain the key. |
| `--public-key` | Prints the public key of `--key-version` of a signing key. |
| `--encrypt` | Encrypts the input under the active version. |
| `--decrypt` | Uses the key version ID stored in the ciphertext. |
| `--mac` | Computes the HMAC-SHA-384 tag of the input. |
| `--verify-mac` | Checks `--tag` against the input. |
| `--sign` | Signs the input with the active version. |

```sh
keymason crypto key --create --keystore app.keystore \
    --name records --algorithm aes-256-gcm
keymason crypto key --encrypt --keystore app.keystore \
    --name records --input notes.txt
keymason crypto key --rotate --keystore app.keystore --name records \
    --reason "yearly rotation"
```

- `--encrypt` and `--decrypt` print hex in the `output` field.
- `--sign` prints the signature in base64. `pkeyutl --verify` checks it
  against the key that `--public-key` prints.
- A tag that does not match prints `"valid":false` and exits with 1.

## Import a key version

`--import-version` reads one JSON object.

| Field | Meaning |
| --- | --- |
| `version` | The version number. |
| `version_id_hex` | The 16-byte version ID. Optional. |
| `algorithm` | One of the names accepted by `--algorithm`. |
| `state` | The state of the version. |
| `created` | The creation time, as the source keystore records it. |
| `deactivated` | The deactivation time. Optional. |
| `superseded_by` | The number of the version that replaces it. Optional. |
| `external_id` | The ID of the version in the source system. |
| `source_store_id` | The store ID of the source keystore. |
| `source_audit_head` | The last entry in the source [audit chain][audit], identified by its head value. |
| `material_hex` | The key material. Absent for a destroyed version. |

[rotation]: ../../../docs/GLOSSARY.md#wrapping-and-rotation
[audit]: ../../../docs/GLOSSARY.md#audit-chain
