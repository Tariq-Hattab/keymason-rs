# Changelog

Entries follow [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## Unreleased

### Added

- Added Rust libraries for [cryptography](crates/keymason/README.md),
  [TLS](crates/keymason-tls/README.md) and [cloud keys](crates/keymason-cloud/README.md).
- Added a [SoftHSM2 keystore](crates/keymason-keystore/README.md) for
  named encryption, authentication and signing keys. Each key can have
  multiple versions.
- Added [unlock slots](docs/GLOSSARY.md#keys-and-access) for passwords,
  recovery keys, cloud keys, YubiKeys and external tokens.
- Added [rollback detection](docs/GLOSSARY.md#detecting-a-rollback) and
  recovery from damaged keystores. Recovery reports which key versions
  it could not copy.
- Added [commands](crates/keymason-cli/README.md) to generate and rotate
  keys, sign data, verify keystores and export audit records.
- Added `X25519MLKEM768` to the TLS client's hybrid key exchange groups.
- Added six keystore fuzz targets and [cloud tests](docs/testing.md#cloud-tests)
  for key rotation, deletion and recovery.
- Added experimental macOS jobs for Apple silicon to
  [continuous integration](docs/ci.md).

### Changed

- Keystores now use format 2. The first write upgrades a format 1
  keystore. Back up the file, its `.secondary` copy and the token
  directory together before upgrading.
- **Breaking change.** In approved-only mode, `Library::cipher` now
  derives a key for each `AES-CCM` message. Save the returned derivation
  ID for decryption. Earlier ciphertexts cannot be decrypted in this mode.
- **Breaking change.** `Library::mac` returns an error if the supplied
  tag differs from the computed tag.
- Newly encrypted private-key files include a public-key fingerprint
  and an HMAC. Rewrite files that have only the fingerprint to add the HMAC.
- `genpkey` writes the public and private key files to the same new directory.
- [`keymason-sys`](crates/keymason-sys/README.md) checks source hashes,
  installed files and build tools before reusing an installation.
- Keymason is available under the [Apache License 2.0 or MIT license](README.md#license).

### Fixed

- Azure Key Vault decryption checks the returned key version and algorithm.
- The TLS client rejects algorithm and key-size restrictions it cannot enforce.
- Keystore writes check for rollback even when the file matches an open
  handle. Recovery checks the source again before writing a new store.
- Decrypting a message at the input limit now allows for the bytes
  added during encryption.

## 0.11.1 - 2026-12-03

### Added

- `genpkey --algorithm mldsa65-ecdsa-p384-sha512` generates a composite
  signing key. Verification fails if either the `ML-DSA-65` or the
  `ECDSA P-384` signature is invalid.
- `pkeyutl` reads the algorithm from the key file. Before signing,
  it checks that each private key matches its public key.

### Changed

- **Breaking change.** Under the strict policy, `genpkey` now generates
  composite keys by default. The general policy still defaults to
  `ecdsa-p384-sha384`.

## 0.11.0 - 2026-12-01

### Added

- Added key generation, signing and verification for `ML-DSA-44`,
  `ML-DSA-65`, `ML-DSA-87` and all twelve `SLH-DSA` parameter sets.
  Signers and verifiers can supply up to 255 bytes of context.
- Added key encapsulation and decapsulation with `ML-KEM-512`,
  `ML-KEM-768` and `ML-KEM-1024`.
- Added hybrid key exchange with `SecP256r1MLKEM768` and
  `SecP384r1MLKEM1024`. The general policy also accepts
  `X25519MLKEM768` and `X448MLKEM1024`.
- Added signing and verification with `Ed25519ph` and `Ed448ph`.
- Added `--entropy-source` to select the operating system or CPU timing
  as the random generator's seed source. If that source fails, key
  generation stops.

### Changed

- Switched to OpenSSL 3.5.9 and its FIPS provider.
- **Breaking change.** SQLCipher now encrypts the entire keystore.
  Back up the keystore and its `-unlock` file together. Earlier
  keystores no longer open.
- **Breaking change.** Keystore commands moved under `crypto keystore`.
  For example, `keystore init FILE` became `crypto keystore --create --keystore FILE`.
  `--list` replaces `dump` and `export`.
- **Breaking change.** `--config` replaces `--policy-file`.
  The `dgst` and `pkeyutl` commands now require `--input` before a filename.
- Keystore audit entries now record the outcome and the key identifiers
  for each operation. Verification reports the first invalid row by index.
- On Windows, Keymason uses `CryptProtectMemory` to protect keys and
  passwords between uses.

### Fixed

- Errors for missing passphrase files now omit the path to avoid
  displaying a passphrase entered as the filename.

## 0.10.0 - 2026-11-18

### Added

- Added keystore unlocking through Amazon Web Services (AWS) Key Management
  Service (KMS), Google Cloud KMS and Azure Key Vault. Use
  `keystore add-kms` to add a cloud key to an existing keystore.
- `keystore dump` lists passphrase and cloud key entries.
  `keystore change-passphrase` replaces one entry by alias or index.
- Added file encryption with `AES-256-GCM` and `ChaCha20-Poly1305`.
  The strict policy allows only `AES-256-GCM`.
- Added `dgst --key-file` to compute an HMAC for each input file.

### Changed

- **Breaking change.** All keystores now require encryption. Earlier
  keystores no longer open.
- **Breaking change.** Use `dgst` for checksums, `enc` for encryption,
  `genpkey` for key generation and `pkeyutl` to sign or verify files.
- **Breaking change.** Linux now requires `memfd_secret` for keys and
  passwords unless the policy disables `require_memfd_secret_linux`.
- Keystores now encrypt key history, retirement reasons and audit messages.

### Removed

- Removed passphrase input through environment variables. Use a file
  or standard input instead.
- Removed `key backup` and `key restore`. Back up the keystore file
  directly.

### Fixed

- Audit verification now checks the last row and the row count to detect
  missing entries at the end of the log.
- Keystores reject changes to a key's status or retirement record made
  outside Keymason.
- On Windows, audit records now identify the account from the process
  token. Changing `USERNAME` no longer changes the recorded account.

## 0.9.1 - 2026-11-14

### Changed

- Database migrations now write a log entry.

### Security

- Updated the bundled SQLite and SQLCipher builds to SQLite 3.54.1 to
  address [`CVE-2026-119375`](https://www.sqlite.org/cves.html).

## 0.9.0 - 2026-11-04

### Added

- `key recipients remove --recipient-id` removes one passphrase without
  replacing the other passphrases.
- `key replace-keystore-key` rotates the keystore key and the key that
  authenticates the audit trail.

### Changed

- **Breaking change.** The container now requires a locked memory limit
  of at least 512 KiB.

### Fixed

- Escaped cells in audit exports that spreadsheets could interpret as formulas.
- Fixed random generation failures when several threads started at once
  on Windows.

## 0.8.0 - 2026-10-19

### Changed

- Keymason now creates each keystore in a private directory before
  moving it to its final location.

## 0.7.0 - 2026-10-01

### Added

- `key backup` copies a keystore to a new file. `key restore` restores
  the copy to a new path.
- `key status` lists the base keys for `AES-GCM` and `GMAC` without
  reading their secret values.
- `key audit` displays the keystore's audit trail and can verify the
  chain of records.

### Changed

- The strict policy now derives a fresh key for each `AES-GCM` and
  `GMAC` operation.
- Passwords now use `PBKDF2-HMAC-SHA-512` with 600,000 iterations.
- JSON requests now include a format version. Keymason rejects keystores
  with unsupported versions.
- Keymason rejects policy files that another account can modify.
- The FIPS provider cache now requires local storage.

### Removed

- Removed `key migrate`. Migrate JSON keystores with an earlier version
  before upgrading.
- Removed per-command log files. Commands now write one JSON object
  per audit event to standard error.

## 0.6.0 - 2026-09-14

### Added

- Added file signing and verification with `ECDSA P-384` and SHA-384.
  Use `signature verify --expect-key-id` to require a particular key.
- `signature keygen` writes the private key in encrypted `PKCS #8` format.
- `provider capabilities` lists available algorithms. `provider run`
  accepts JSON requests for encryption, hashing, key derivation,
  key agreement and signatures.
- `key recipients add` lets several passphrases unlock the same keystore.
  Use `key recipients list` to see which entries exist.
- `checksum --files-from` reads a JSON list of paths from a file or
  standard input.

### Changed

- New keystores use encryption by default and wrap keys with `AES-KWP`.
- **Breaking change.** Policy files moved from JSON to `.toml` files.
  Use `config show` to see which settings apply and where they came from.
- `AES-128-ECB` encryption now requires `--allow-unauthenticated`.

### Removed

- Removed `--include-secrets` from keystore exports.
- Keymason no longer requires the OpenSSL executable at runtime.

### Fixed

- Fixed a failure to reopen keystores created under the strict policy.

## 0.5.0 - 2026-09-13

### Added

- `checksum --expected` compares the computed digest with a trusted value.
- `entropy check` tests the entropy source against the selected policy.
  The random generator stops if the CPU timing source fails its health checks.
- Added managed `GMAC` keys. The provider generates each initialization
  vector and tracks key usage across runs.

### Changed

- Checksums now fail if the file changes during a read.
- `provider run` rejects caller-supplied `GMAC` initialization vectors
  and requests to generate raw keys.

## 0.4.0 - 2026-08-03

### Added

- `keystore init` creates an empty database. `keystore export` writes
  JSON and omits secret keys unless given `--include-secrets`.
- `checksum --hex-stdin` hashes the bytes represented by a line of
  hexadecimal input.
- Added a warning for keystores on network drives and in synced folders.
- Added a container image with the OpenSSL FIPS provider.

### Changed

- **Breaking change.** Keystores moved from JSON to SQLite.
  Use `keystore migrate` to import an existing JSON keystore.
- The keystore now stores its audit trail. Use `--log` to copy events
  to a file and `--log-format json` to write one JSON object per line.
- Keymason can now run from a read-only installation directory.

### Fixed

- Provider startup no longer loads the system OpenSSL configuration.

## 0.3.0 - 2026-06-08

### Added

- Added `AES-128-ECB` encryption and decryption without padding.
- Added build scripts for OpenSSL and its FIPS provider on Windows
  and Linux.

## 0.2.0 - 2026-04-04

### Added

- Packaged the Windows executable with the OpenSSL FIPS provider.
  The first run extracts the provider to a cache for later runs.
  Use `--cache-dir` to choose the location.
- `verify` checks that FIPS mode is active and runs the provider's
  self-tests.
- `--profile` selects the strict or general policy. Use `--config`
  to load a custom profile.

### Changed

- Commands now return JSON by default. Use `--plain` for raw output.
  Batch keystore operations return one JSON object per result.

## 0.1.0 - 2026-03-31

### Added

- `rand` generates random keys in hexadecimal or Base64.
- `hmac` computes an HMAC over a file or standard input using SHA-256,
  SHA-384 or SHA-512.
- `checksum` computes SHA-256, SHA-384, SHA-512 and BLAKE3 file digests.
  Use `--threads` to process several files in parallel.
- Added a JSON keystore for HMAC keys. `keystore verify` checks the
  stored key records and reports missing fields.
