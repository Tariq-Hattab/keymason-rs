# keymason-keystore

Keymason stores named AES, HMAC and [composite signing keys][signatures]
in a local [SoftHSM2 token][tokens]. The keystore file holds
[unlock slots][slots] and an encrypted audit trail.

[Create a keystore](docs/getting-started.md)

## Storage and recovery

Back up the keystore, its `.secondary` copy and the [token directory](docs/storage.md#the-token-directory)
in one snapshot. The keystore file alone cannot restore your keys.

| Task | Guide |
| --- | --- |
| Set up a store | [Choose a directory and create the first key](docs/getting-started.md) |
| Recover data | [Reopen a store after a crash](docs/storage.md#recovery) |
| Revoke access | [Replace the master key](docs/storage.md#revoking-access) |

## Features

| Feature | Slot type | Default |
| --- | --- | --- |
| `yubikey` | YubiKey | On |
| `pkcs11` | External token | Off |
| `cloud` | Cloud key | Off |

Disable default features for password and recovery slots only.
On Linux, `yubikey` needs the `pcsc-lite` development libraries to build
and the smart card service to run.

[Build instructions](../../docs/building.md) | [Changelog](../../CHANGELOG.md)

[signatures]: https://datatracker.ietf.org/doc/html/rfc10073#section-3.2
[slots]: ../../docs/GLOSSARY.md#keys-and-access
[tokens]: ../../docs/GLOSSARY.md#tokens
