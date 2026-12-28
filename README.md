# Keymason

[![Continuous integration](https://github.com/Tariq-Hattab/keymason-rs/actions/workflows/ci.yml/badge.svg?branch=master)](https://github.com/Tariq-Hattab/keymason-rs/actions/workflows/ci.yml)
[![Crate version](https://img.shields.io/crates/v/keymason.svg)](https://crates.io/crates/keymason)
[![docs.rs](https://docs.rs/keymason/badge.svg)](https://docs.rs/keymason/latest/keymason/)
[![Rust 1.95+](https://img.shields.io/badge/Rust-1.95%2B-b7410e)](Cargo.toml)
[![License](https://img.shields.io/badge/license-Apache--2.0%20OR%20MIT-blue)](#license)

Keymason is a Rust toolkit for cryptography, TLS and key management.

[Get started with Keymason](#getting-started)

> **Project status**
> I started Keymason in early 2026 as a personal learning project.
> I'm not a security professional. Keymason is experimental and has
> not undergone an independent security audit.

## Crates

| Crate | Content | Examples | Reference |
| --- | --- | --- | --- |
| [keymason] | Hashing, encryption, [key wrapping][wrap] and signatures | [Authenticate a message][authenticate], [wrap a data key][wrap-example], [verify a signature][verify] | [docs.rs](https://docs.rs/keymason/latest/keymason/) |
| [keymason-tls] | Tokio TLS clients with [hybrid key exchange][key-exchange] | [Open a TLS connection][connect] | [docs.rs](https://docs.rs/keymason-tls/latest/keymason_tls/) |
| [keymason-cloud] | Key wrapping, signing and message authentication | [Use a cloud key][cloud] | [docs.rs](https://docs.rs/keymason-cloud/latest/keymason_cloud/) |
| [keymason-keystore] | SoftHSM2 key storage, [unlock slots][slots] and an audit trail | [Create a keystore][create] | [docs.rs](https://docs.rs/keymason-keystore/latest/keymason_keystore/) |
| [keymason-cli] | File encryption, signatures and keystore commands | [Hash a file][hash], [sign a file][sign-cli] | [Commands](crates/keymason-cli/README.md#commands) |
| [keymason-sys] | Builds and verifies OpenSSL, its FIPS provider and SoftHSM2 | [Build from source][build] | [docs.rs](https://docs.rs/keymason-sys/latest/keymason_sys/) |

## Getting started

Keymason requires Rust 1.95 or newer. The build targets x86-64 and AArch64
on Linux and Windows. Support for [macOS on Apple silicon](docs/ci.md#build-and-test-jobs)
is experimental.

Keymason checks the OpenSSL build record before linking. Use the same
version of `keymason-sys` and `keymason`. Install the [prerequisites][build]
and run these commands in a private directory.

```sh
cargo install --locked keymason-sys@0.12.0
keymason-sys keymason-build
```

Set [the environment variables][link] printed by `keymason-sys`.

- To use the library in a Rust project, run `cargo add keymason@=0.12.0` in that project.
- To install the [command-line tool][cli], run `cargo install --locked keymason-cli@0.12.0`.

## Cryptographic providers

**Local keys.** Keymason uses the OpenSSL FIPS Provider 3.5.9 by default.
[Certificate #5586][certificate] covers only the provider in
[approved mode][approved-mode].

**Cloud keys.** The service named in the [key identifier][cloud] wraps
[data keys][data-key] and signs messages.

- [Amazon Web Services (AWS) Key Management Service (KMS)][aws]
- [Google Cloud KMS][google]
- [Azure Key Vault][azure]

## Documentation

- [Building][build] and [testing](docs/testing.md)
- [Glossary](docs/GLOSSARY.md)
- [Continuous integration (CI)](docs/ci.md)
- [Git hooks](docs/pre-commit.md)
- [Release instructions](docs/releases.md)
- [Contributing](.github/CONTRIBUTING.md)
- [Change log](CHANGELOG.md)

## License

You may use Keymason under either the [Apache License 2.0](LICENSES/Apache-2.0.txt)
or the [MIT License](LICENSES/MIT.txt).
See [COPYRIGHT](COPYRIGHT) for third-party notices.

[wrap]: https://csrc.nist.gov/glossary/term/key_wrapping
[slots]: docs/GLOSSARY.md#keys-and-access
[keymason]: crates/keymason/README.md
[authenticate]: crates/keymason/docs/getting-started.md#authenticate-a-message
[wrap-example]: crates/keymason/docs/getting-started.md#wrap-a-data-key
[verify]: crates/keymason/docs/getting-started.md#verify-a-signature
[keymason-tls]: crates/keymason-tls/README.md
[connect]: crates/keymason-tls/docs/getting-started.md#usage
[key-exchange]: crates/keymason-tls/docs/getting-started.md#key-exchange
[keymason-cloud]: crates/keymason-cloud/README.md
[cloud]: crates/keymason-cloud/docs/getting-started.md
[data-key]: docs/GLOSSARY.md#data-key
[aws]: https://docs.aws.amazon.com/kms/latest/cryptographic-details/intro.html
[google]: https://docs.cloud.google.com/kms/docs/protection-levels
[azure]: https://learn.microsoft.com/en-us/azure/key-vault/keys/about-keys
[keymason-keystore]: crates/keymason-keystore/README.md
[create]: crates/keymason-keystore/docs/getting-started.md
[keymason-cli]: crates/keymason-cli/README.md
[cli]: https://crates.io/crates/keymason-cli
[hash]: crates/keymason-cli/docs/crypto.md#dgst
[sign-cli]: crates/keymason-cli/docs/crypto.md#genpkey-and-pkeyutl
[keymason-sys]: crates/keymason-sys/README.md
[certificate]: https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/5586
[approved-mode]: crates/keymason/docs/providers.md#approved-mode
[build]: docs/building.md
[link]: docs/building.md#link-keymason-to-this-openssl-build
