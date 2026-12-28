# keymason-cli

Generate keys, sign data and manage keystores from the shell.

[Build and run the command-line tool](docs/getting-started.md)

## Commands

| Task | Commands |
| --- | --- |
| Show build details or run startup checks | `version`, `selftest` |
| [Hash files or verify a digest](docs/crypto.md#dgst) | `dgst` |
| [Encrypt and decrypt data](docs/crypto.md#enc) | `enc` |
| [Generate random bytes](docs/crypto.md#rand) | `rand` |
| [Create a key pair, sign and verify](docs/crypto.md#genpkey-and-pkeyutl) | `genpkey`, `pkeyutl` |
| [Run a provider operation from JSON](docs/crypto.md#provider) | `provider` |
| [Manage access and check a keystore](docs/keystore.md) | `keystore`, `verify` |
| [Rotate or retire a named key](docs/keys.md) | `key` |

`selftest` checks the provider version, default settings and selected
cryptographic operations. The `fips_certificate` field identifies the
[OpenSSL provider certificate](../keymason/docs/providers.md#approved-mode).
A passing result does not certify the installation.

Run `keymason crypto COMMAND --help` to list the options for a command.

## Documentation

- [Pass secrets to a command](docs/getting-started.md#secrets)
- [Global options](docs/getting-started.md#global-options)
- [Read JSON output and exit codes](docs/getting-started.md#run-a-command)
- [Changelog](../../CHANGELOG.md)
