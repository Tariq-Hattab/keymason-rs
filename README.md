# Keymason

Keymason is a Rust toolkit for cryptography, TLS and key management.

> **Project status**
> I started Keymason in early 2026 as a personal learning project.
> I don't work in cybersecurity. Keymason is experimental and has
> not undergone an independent security audit.

## Features

| Crate | Purpose |
| --- | --- |
| [keymason] | Hashing, encryption, [key wrapping][wrap], authentication and signatures |
| [keymason-tls] | Tokio TLS clients with [hybrid post-quantum key exchange][key-exchange] |
| [keymason-cloud] | [Key wrapping, signing and message authentication](crates/keymason-cloud/README.md#providers) |
| [keymason-keystore] | SoftHSM2 key storage, [unlock slots][slots] and an audit trail |
| [keymason-cli] | Generate keys, sign data and check keystores from the shell |
| [keymason-sys] | Builds and verifies OpenSSL, its FIPS provider and SoftHSM2 |

## Getting started

Keymason requires Rust 1.95 or newer. The build targets x86-64 and AArch64
on Linux and Windows. Support for [macOS on Apple silicon](docs/ci.md#build-and-test-jobs)
is experimental.

1. [Build OpenSSL and SoftHSM2][build].
2. Set the environment variables printed by `keymason-sys`.
3. Build the core crate with `cargo build --locked --release -p keymason`.

## Cryptographic providers

**Local keys.** Keymason uses the OpenSSL FIPS Provider 3.5.9 by default.
[Certificate #5586][certificate] covers only the provider in
[approved mode][approved-mode].

**Cloud keys.** The service named in the [key identifier][cloud] wraps
[data keys][data-key] and signs messages.

- [Amazon Web Services (AWS) Key Management Service (KMS)][aws]
- [Google Cloud KMS][google]
- [Azure Key Vault][azure]

## Usage

- [Authenticate a message](crates/keymason/docs/getting-started.md#authenticate-a-message),
  [wrap a data key](crates/keymason/docs/getting-started.md#wrap-a-data-key) or
  [verify a signature](crates/keymason/docs/getting-started.md#verify-a-signature).
- [Open a TLS connection](crates/keymason-tls/docs/getting-started.md).
- [Use a cloud key](crates/keymason-cloud/docs/getting-started.md).
- [Create a keystore](crates/keymason-keystore/docs/getting-started.md).
- [Run a command from a shell](crates/keymason-cli/docs/getting-started.md).

## Documentation

- [Glossary](docs/GLOSSARY.md)
- [Continuous integration (CI) results](https://github.com/Tariq-Hattab/keymason-rs/actions)
- [Git hooks](docs/pre-commit.md)
- [Release instructions](docs/releases.md)
- [Contributing](.github/CONTRIBUTING.md)
- [Changelog](CHANGELOG.md)

## License

You may use Keymason under either the [Apache License 2.0](LICENSES/Apache-2.0.txt)
or the [MIT License](LICENSES/MIT.txt).
See [COPYRIGHT](COPYRIGHT) for third-party notices.

[wrap]: https://csrc.nist.gov/glossary/term/key_wrapping
[slots]: docs/GLOSSARY.md#keys-and-access
[keymason]: crates/keymason/README.md
[keymason-tls]: crates/keymason-tls/README.md
[key-exchange]: crates/keymason-tls/docs/getting-started.md#key-exchange
[keymason-cloud]: crates/keymason-cloud/README.md
[cloud]: crates/keymason-cloud/docs/getting-started.md
[data-key]: docs/GLOSSARY.md#data-key
[aws]: https://docs.aws.amazon.com/kms/latest/cryptographic-details/intro.html
[google]: https://docs.cloud.google.com/kms/docs/protection-levels
[azure]: https://learn.microsoft.com/en-us/azure/key-vault/keys/about-keys
[keymason-keystore]: crates/keymason-keystore/README.md
[keymason-cli]: crates/keymason-cli/README.md
[keymason-sys]: crates/keymason-sys/README.md
[certificate]: https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/5586
[approved-mode]: crates/keymason/docs/providers.md#approved-mode
[build]: docs/building.md
